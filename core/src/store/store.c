// What every backend shares: opening with the product's rows, closing, the
// busy mark, the side read, and the admin console's collections.
#include "store.h"
#include "store_priv.h"

#include "cbase/app.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

int cb_store_open_named(const char *store, const char *fallback, const char *db_path, const char *table, cb_store **out) {
    const char *name = store && *store ? store : fallback;
    *out = NULL;
    for (int i = 0; name && cb_store_backends[i]; i++)
        if (strcmp(cb_store_backends[i]->name, name) == 0) return cb_store_backends[i]->open(db_path, table, out);
    return CB_E_NOTIMPL;
}

// ---- the thread's deadline, and the process's throttling (store.h) ------------------

static _Thread_local int64_t t_deadline;
static _Atomic uint64_t g_throttled, g_gave_up;

void cb_store_set_deadline(int64_t deadline_ms) { t_deadline = deadline_ms; }
int64_t cb_store_deadline(void) { return t_deadline; }

void cb_store_throttle_note(bool gave_up) {
    atomic_fetch_add_explicit(gave_up ? &g_gave_up : &g_throttled, 1, memory_order_relaxed);
}

void cb_store_throttles_get(cb_store_throttles *out) {
    out->throttled = atomic_load_explicit(&g_throttled, memory_order_relaxed);
    out->gave_up = atomic_load_explicit(&g_gave_up, memory_order_relaxed);
}

void cb_store_init(cb_store *s, const cb_store_ops *ops, void *impl) {
    s->ops = ops;
    s->impl = impl;
    s->app = cb_main_app ? cb_main_app->store : NULL;
    s->one_account = cb_main_app && cb_main_app->one_account;
}

int cb_store_settle(cb_store *s) { return s && s->app_settle ? s->app_settle(s) : CB_OK; }

typedef struct {
    cb_store       *s;
    const char     *stmt;
    cb_admin_row_fn fn;
    void           *ud;
} admin_write;

static int admin_write_run(void *ud) {
    admin_write *w = ud;
    return CB_STORE_CALL(w->s, admin_query, w->stmt, true, w->fn, w->ud);
}

int cb_store_admin_query(cb_store *s, const char *statement, bool allow_write, cb_admin_row_fn fn, void *ud) {
    if (!allow_write) {
        (void)cb_store_settle(s);   // a write-behind layer's writes are in the file first
        return CB_STORE_CALL(s, admin_query, statement, false, fn, ud);
    }
    admin_write w = { s, statement, fn, ud };
    return s->app_exclusive ? s->app_exclusive(s, admin_write_run, &w) : admin_write_run(&w);
}

// ---- busy: a throttle given up on (store.h CB_STORE_CALL) ----------------------

static _Thread_local int  t_depth;
static _Thread_local bool t_busy;

void cb_store_begin_(void) {
    if (t_depth++ == 0) t_busy = false;
}

int cb_store_end_(int rc) {
    if (t_depth > 0) t_depth--;
    return rc == CB_E_DB && t_busy ? CB_E_BUSY : rc;
}

void cb_store_mark_busy(void) { t_busy = true; }

static void *side_main(void *p) {
    cb_store_side *s = p;
    cb_store_set_deadline(s->deadline);
    s->fn(s->ud);
    return NULL;
}

void cb_store_side_start(cb_store_side *s, void (*fn)(void *ud), void *ud) {
    s->fn = fn;
    s->ud = ud;
    s->deadline = cb_store_deadline();
    s->started = pthread_create(&s->th, NULL, side_main, s) == 0;
    if (!s->started) fn(ud);
}

void cb_store_side_join(cb_store_side *s) {
    if (s->started) pthread_join(s->th, NULL);
    s->started = false;
}

void cb_store_close(cb_store *s) {
    if (s && s->ops->close) s->ops->close(s);
}

// ---- users_list's search (store_priv.h) -------------------------------------------

static bool contains_nocase(const char *hay, const char *needle) {
    size_t n = strlen(needle);
    for (; *hay; hay++)
        if (strncasecmp(hay, needle, n) == 0) return true;
    return n == 0;
}

bool cb_store_user_matches(const cb_user_row *u, const char *needle) {
    if (!needle || !*needle) return true;
    return contains_nocase(u->email, needle) || contains_nocase(u->username, needle);
}

// ---- the admin console's collections (store_priv.h) -------------------------------------

// The platform's own families (its accounts' items and the OAuth server's rows, rows_auth.c), then the
// linked product's. The OAuth families hold hashes and ids only (store.h cb_oauth_*_row), so browsing them
// shows no secret.
static const char *const FAMILIES[] = { "USER", "EMAIL", "REFRESH", "OAUTHCLIENT", "OAUTHCODE", "OAUTHGRANT" };
#define N_FAMILIES (int)(sizeof FAMILIES / sizeof FAMILIES[0])

const char *cb_store_collection(const cb_store_app *a, int i) {
    if (i < 0) return NULL;
    if (i < N_FAMILIES) return FAMILIES[i];
    return a && i - N_FAMILIES < a->n_families ? a->families[i - N_FAMILIES].name : NULL;
}

bool cb_store_collection_pk(const cb_store_app *a, const char *c, const char *prefix, char *out, size_t cap) {
    for (int i = 0; c && a && i < a->n_family_aliases; i++)
        if (strcmp(a->family_aliases[i].alias, c) == 0) c = a->family_aliases[i].family;
    for (int i = 0; c && cb_store_collection(a, i); i++)
        if (strcmp(cb_store_collection(a, i), c) == 0) {
            bool whole = i >= N_FAMILIES && a->families[i - N_FAMILIES].whole;
            int k = snprintf(out, cap, "%s%s%s", c, whole ? "" : "#", prefix ? prefix : "");
            return k > 0 && (size_t)k < cap;
        }
    return false;
}

// ---- the OAuth rows' validity (store_priv.h) ---------------------------------------------------

// A NUL-terminated text inside its array of cap bytes.
static bool text_in(const char *s, size_t cap) { return memchr(s, 0, cap) != NULL; }

bool cb_store_hash_ok(const char *hex) {
    if (!hex || strlen(hex) != 64) return false;
    for (int i = 0; i < 64; i++)
        if (!((hex[i] >= '0' && hex[i] <= '9') || (hex[i] >= 'a' && hex[i] <= 'f'))) return false;
    return true;
}

bool cb_store_client_id_ok(const char *id) {
    size_t n = id ? strnlen(id, CB_OAUTH_CLIENT_ID_MAX) : 0;
    if (n == 0 || n >= CB_OAUTH_CLIENT_ID_MAX) return false;
    for (size_t i = 0; i < n; i++) {
        char c = id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'))
            return false;
    }
    return true;
}

static bool uuid_ok(const char *s) { return text_in(s, sizeof(cb_uuid)) && cb_uuid_valid(s, strlen(s)); }

bool cb_oauth_client_ok(const cb_oauth_client_row *r) {
    if (!r || !cb_store_client_id_ok(r->client_id)) return false;
    if (!text_in(r->secret_hash, sizeof r->secret_hash) || (r->secret_hash[0] && !cb_store_hash_ok(r->secret_hash))) return false;
    if (!text_in(r->name, sizeof r->name) || !text_in(r->scope, sizeof r->scope)) return false;
    if (r->n_redirects < 0 || r->n_redirects > CB_OAUTH_REDIRECTS_MAX) return false;
    for (int i = 0; i < r->n_redirects; i++)
        if (!text_in(r->redirect_uris[i], CB_OAUTH_URI_MAX) || !r->redirect_uris[i][0] || strchr(r->redirect_uris[i], '\n'))
            return false;
    if (r->application_type < 0 || r->application_type > 1 || r->auth_method < 0 || r->auth_method > 2) return false;
    return r->expires_at > 0;
}

bool cb_oauth_code_ok(const cb_oauth_code_row *r) {
    if (!r || !cb_store_hash_ok(r->code_hash) || !cb_store_client_id_ok(r->client_id)) return false;
    if (!text_in(r->redirect_uri, sizeof r->redirect_uri) || !text_in(r->challenge, sizeof r->challenge) ||
        !text_in(r->resource, sizeof r->resource) || !text_in(r->scope, sizeof r->scope))
        return false;
    if (!uuid_ok(r->user_id) || (r->session_id[0] && !uuid_ok(r->session_id))) return false;
    return r->expires_at > 0;
}

bool cb_oauth_grant_ok(const cb_oauth_grant_row *r) {
    if (!r || !uuid_ok(r->session_id) || !cb_store_client_id_ok(r->client_id)) return false;
    if (!text_in(r->resource, sizeof r->resource) || !text_in(r->scope, sizeof r->scope)) return false;
    return r->expires_at > 0;
}
