// core_json.c - the core's JSON (core_json.h says what and why). With
// providers/aws/src/aws_json.c, the only files that include util/json.h.
#include "core_json.h"

#include "util/err.h"
#include "util/log.h"
#define NUM_PARSE_F64
#include "b64/b64.h"
#include "num_parse.h"
#include "util/clock.h"
#include "util/json.h"

#include <ctype.h>
#include <math.h>
#include <stdarg.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

// =====================================================================================
// The admin console's API.

struct cb_js_stream {
    cb_jw w;
};

static cb_js_stream *adm_open(cb_buf *out) {
    cb_js_stream *s = malloc(sizeof *s);
    if (!s) return NULL;
    cb_jw_init(&s->w, out);
    cb_jw_obj(&s->w);
    return s;
}

// Closes the document and frees the stream.
static int adm_close(cb_js_stream *s) {
    if (!s) return CB_E_NOMEM;
    cb_jw_end(&s->w);
    bool ok = cb_jw_ok(&s->w);
    free(s);
    return ok ? CB_OK : CB_E_NOMEM;
}

static void adm_kiso(cb_jw *w, const char *k, int64_t ms) {
    char t[40];
    if (ms <= 0 || cb_iso8601(ms, t, sizeof t) < 0) cb_jw_knull(w, k);
    else cb_jw_kstr(w, k, t);
}

static void adm_links(cb_jw *w, const cb_js_admin_links *l) {
    if (!l->lambda) { cb_jw_knull(w, "links"); return; }
    cb_jw_key(w, "links");
    cb_jw_obj(w);
    cb_jw_kstr(w, "lambda", l->lambda);
    cb_jw_kstr(w, "logs_insights", l->logs_insights);
    cb_jw_kstr(w, "dynamodb", l->dynamodb);
    cb_jw_kstr(w, "backups", l->backups);
    cb_jw_end(w);
}

static int adm_done(cb_jw *w) { return cb_jw_ok(w) ? CB_OK : CB_E_NOMEM; }

static void adm_kstr_or_null(cb_jw *w, const char *k, const char *v) {
    if (v) cb_jw_kstr(w, k, v);
    else cb_jw_knull(w, k);
}

int cb_js_admin_overview_write(cb_buf *out, const cb_js_admin_overview *o) {
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "version", o->version);
    cb_jw_kstr(&w, "mode", o->mode);
    cb_jw_kint(&w, "uptime_s", o->uptime_s);
    adm_kiso(&w, "started_at", o->started_ms);
    cb_jw_kstr(&w, "store", o->store);
    cb_jw_kstr(&w, "table", o->table);
    cb_jw_kstr(&w, "public_url", o->public_url);
    cb_jw_kint(&w, "requests", o->requests);
    cb_jw_kint(&w, "errors_5xx", o->errors_5xx);
    if (o->conns_known) {
        cb_jw_kint(&w, "http_conns", o->http_conns);
        cb_jw_kint(&w, "ws_conns", o->ws_conns);
    } else {
        cb_jw_knull(&w, "http_conns");
        cb_jw_knull(&w, "ws_conns");
    }
    if (o->app_count < 0) cb_jw_knull(&w, "app_count");
    else cb_jw_kint(&w, "app_count", o->app_count);
    adm_kstr_or_null(&w, "app_count_label", o->app_count_label);
    cb_jw_key(&w, "store_throttles");
    cb_jw_obj(&w);
    cb_jw_kint(&w, "throttled", (int64_t)o->throttled);
    cb_jw_kint(&w, "gave_up", (int64_t)o->gave_up);
    cb_jw_end(&w);
    if (o->continuous_backup) cb_jw_kstr(&w, "last_backup", "continuous (point-in-time recovery)");
    else if (o->last_backup_ms) adm_kiso(&w, "last_backup", o->last_backup_ms);
    else cb_jw_knull(&w, "last_backup");
    cb_jw_key(&w, "process");
    cb_jw_obj(&w);
    cb_jw_kint(&w, "pid", o->pid);
    cb_jw_kint(&w, "max_rss_kb", o->max_rss_kb);
    cb_jw_kint(&w, "cpu_user_ms", o->cpu_user_ms);
    cb_jw_kint(&w, "cpu_sys_ms", o->cpu_sys_ms);
    cb_jw_end(&w);
    adm_links(&w, &o->links);
    cb_jw_end(&w);
    return adm_done(&w);
}

cb_js_stream *cb_js_admin_collections_begin(cb_buf *out, const char *store) {
    cb_js_stream *s = adm_open(out);
    if (!s) return NULL;
    cb_jw_kstr(&s->w, "store", store);
    cb_jw_key(&s->w, "collections");
    cb_jw_arr(&s->w);
    return s;
}

void cb_js_admin_collections_add(cb_js_stream *s, const char *name) { cb_jw_str(&s->w, name); }

int cb_js_admin_collections_end(cb_js_stream *s) {
    if (s) cb_jw_end(&s->w);
    return adm_close(s);
}

void cb_js_admin_row(cb_js_stream *s, int n, const char *const *names, const char *const *values) {
    cb_jw_obj(&s->w);
    for (int i = 0; i < n; i++) {
        cb_jw_key(&s->w, names[i] ? names[i] : "?");
        cb_jw_str(&s->w, values[i]);   // NULL writes null
    }
    cb_jw_end(&s->w);
}

cb_js_stream *cb_js_admin_browse_begin(cb_buf *out, const char *collection) {
    cb_js_stream *s = adm_open(out);
    if (!s) return NULL;
    cb_jw_kstr(&s->w, "collection", collection);
    cb_jw_key(&s->w, "rows");
    cb_jw_arr(&s->w);
    return s;
}

int cb_js_admin_browse_end(cb_js_stream *s, const char *next) {
    if (s) {
        cb_jw_end(&s->w);
        cb_jw_kstr(&s->w, "next", next);
    }
    return adm_close(s);
}

cb_js_stream *cb_js_admin_query_begin(cb_buf *out, const char *dialect, bool write_allowed) {
    cb_js_stream *s = adm_open(out);
    if (!s) return NULL;
    cb_jw_kstr(&s->w, "dialect", dialect);
    cb_jw_kbool(&s->w, "write_allowed", write_allowed);
    cb_jw_key(&s->w, "rows");
    cb_jw_arr(&s->w);
    return s;
}

int cb_js_admin_query_end(cb_js_stream *s, bool truncated) {
    if (s) {
        cb_jw_end(&s->w);
        cb_jw_kbool(&s->w, "truncated", truncated);
    }
    return adm_close(s);
}

bool cb_js_admin_query_body(const char *body, size_t n, char *stmt, size_t stmt_cap, char *confirm, size_t confirm_cap) {
    if (!body || !cb_json_get_str(body, n, "statement", stmt, stmt_cap)) return false;
    if (!cb_json_get_str(body, n, "confirm", confirm, confirm_cap)) confirm[0] = 0;
    return true;
}

cb_js_stream *cb_js_admin_users_begin(cb_buf *out) {
    cb_js_stream *s = adm_open(out);
    if (!s) return NULL;
    cb_jw_key(&s->w, "users");
    cb_jw_arr(&s->w);
    return s;
}

void cb_js_admin_users_add(cb_js_stream *s, const cb_user_row *u) {
    cb_jw *w = &s->w;
    cb_jw_obj(w);
    cb_jw_kstr(w, "id", u->id);
    cb_jw_kstr(w, "email", u->email);
    cb_jw_kstr(w, "username", u->username);
    adm_kiso(w, "created_at", u->created_at);
    adm_kiso(w, "last_sign_in_at", u->last_sign_in_at);
    cb_jw_end(w);
}

int cb_js_admin_users_end(cb_js_stream *s, int64_t offset, int64_t next_offset) {
    if (s) {
        cb_jw_end(&s->w);
        cb_jw_kint(&s->w, "offset", offset);
        if (next_offset >= 0) cb_jw_kint(&s->w, "next_offset", next_offset);
        else cb_jw_knull(&s->w, "next_offset");
    }
    return adm_close(s);
}

bool cb_js_admin_id_body(const char *body, size_t n, char *id, size_t cap) {
    return body && cb_json_get_str(body, n, "id", id, cap);
}

static int adm_one(cb_buf *out, const char *key, const char *value) {
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, key, value);
    cb_jw_end(&w);
    return adm_done(&w);
}

bool cb_js_admin_invites_body(const char *body, size_t n, int64_t *count) {
    *count = 1;
    size_t i = 0;
    while (body && i < n && (body[i] == ' ' || body[i] == '\t' || body[i] == '\r' || body[i] == '\n')) i++;
    if (!body || i == n) return true;   // no body: one
    if (!cb_json_valid(body, n)) return false;
    // "n" absent is one; "n" present must be an integer.
    if (cb_json_find(body, n, "n", NULL) == CB_JSON_MISSING) return true;
    return cb_json_get_i64(body, n, "n", count);
}

int cb_js_admin_invites(cb_buf *out, const char *const *codes, int n, int64_t expires_at) {
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_key(&w, "invites");
    cb_jw_arr(&w);
    for (int i = 0; i < n; i++) cb_jw_str(&w, codes[i]);
    cb_jw_end(&w);
    cb_jw_kint(&w, "expires_at", expires_at);
    cb_jw_end(&w);
    return adm_done(&w);
}

int cb_js_admin_reset(cb_buf *out, const char *id, const char *one_time) {
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "id", id);
    cb_jw_kstr(&w, "one_time_password", one_time);
    cb_jw_end(&w);
    return adm_done(&w);
}

int cb_js_admin_deleted(cb_buf *out, const char *id) { return adm_one(out, "deleted", id); }
int cb_js_admin_written(cb_buf *out, const char *path) { return adm_one(out, "written", path); }

int cb_js_admin_panels_write(cb_buf *out, const cb_admin_panel *p, int n) {
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_key(&w, "panels");
    cb_jw_arr(&w);
    for (int i = 0; p && i < n; i++) {
        cb_jw_obj(&w);
        cb_jw_kstr(&w, "name", p[i].name);
        cb_jw_kstr(&w, "title", p[i].title ? p[i].title : p[i].name);
        adm_kstr_or_null(&w, "blurb", p[i].blurb);
        adm_kstr_or_null(&w, "list", p[i].list);
        adm_kstr_or_null(&w, "query", p[i].query);
        adm_kstr_or_null(&w, "next", p[i].next);
        adm_kstr_or_null(&w, "detail", p[i].detail);
        cb_jw_end(&w);
    }
    cb_jw_end(&w);
    cb_jw_end(&w);
    return adm_done(&w);
}

cb_js_stream *cb_js_admin_logs_begin(cb_buf *out, uint64_t last_seq) {
    cb_js_stream *s = adm_open(out);
    if (!s) return NULL;
    cb_jw_kint(&s->w, "last_seq", (int64_t)last_seq);
    cb_jw_key(&s->w, "entries");
    cb_jw_arr(&s->w);
    return s;
}

void cb_js_admin_logs_add(cb_js_stream *s, uint64_t seq, int64_t at_ms, const char *level, const char *module,
                          const char *msg) {
    cb_jw *w = &s->w;
    cb_jw_obj(w);
    cb_jw_kint(w, "seq", (int64_t)seq);
    adm_kiso(w, "at", at_ms);
    cb_jw_kstr(w, "level", level);
    cb_jw_kstr(w, "module", module);
    cb_jw_kstr(w, "msg", msg);
    cb_jw_end(w);
}

int cb_js_admin_logs_end(cb_js_stream *s, const cb_js_admin_links *links) {
    if (s) {
        cb_jw_end(&s->w);
        adm_links(&s->w, links);
    }
    return adm_close(s);
}

cb_js_stream *cb_js_admin_config_begin(cb_buf *out, const cb_js_admin_config *c) {
    cb_js_stream *s = adm_open(out);
    if (!s) return NULL;
    cb_jw_kstr(&s->w, "mode", c->mode);
    cb_jw_kstr(&s->w, "store", c->store);
    cb_jw_kstr(&s->w, "table", c->table);
    cb_jw_kstr(&s->w, "allowed_origins", c->allowed_origins);
    cb_jw_kstr(&s->w, "aws_region", c->aws_region);
    cb_jw_kstr(&s->w, "function_name", c->function_name);
    cb_jw_key(&s->w, "settings");
    cb_jw_arr(&s->w);
    return s;
}

void cb_js_admin_config_add(cb_js_stream *s, const char *name, const char *value, bool secret) {
    cb_jw *w = &s->w;
    cb_jw_obj(w);
    cb_jw_kstr(w, "name", name);
    cb_jw_kstr(w, "value", value);   // cb_config_each has already redacted a secret
    cb_jw_kbool(w, "secret", secret);
    cb_jw_end(w);
}

int cb_js_admin_config_end(cb_js_stream *s) {
    if (s) cb_jw_end(&s->w);
    return adm_close(s);
}

int cb_js_admin_backups_write(cb_buf *out, const cb_js_admin_backups *b) {
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "store", b->store);
    if (b->sqlite) {
        cb_jw_kstr(&w, "kind", "vacuum_into");
        cb_jw_kstr(&w, "dir", b->dir);
        cb_jw_key(&w, "files");
        cb_jw_arr(&w);
        for (int i = 0; i < b->n_files; i++) {
            cb_jw_obj(&w);
            cb_jw_kstr(&w, "name", b->files[i].name);
            cb_jw_kint(&w, "size", b->files[i].size);
            adm_kiso(&w, "at", b->files[i].mtime_ms);
            cb_jw_end(&w);
        }
        cb_jw_end(&w);
    } else {
        cb_jw_kstr(&w, "kind", "pitr");
        cb_jw_kstr(&w, "explain", b->explain);
    }
    adm_links(&w, &b->links);
    cb_jw_end(&w);
    return adm_done(&w);
}

// =====================================================================================
// OpenID Connect (core_json.h).

bool cb_js_oidc_header(const char *json, size_t n, char *alg, size_t alg_cap, char *kid, size_t kid_cap) {
    if (!json || !cb_json_valid(json, n) || cb_json_find(json, n, "", NULL) != CB_JSON_OBJ) return false;
    return cb_json_get_str(json, n, "alg", alg, alg_cap) && cb_json_get_str(json, n, "kid", kid, kid_cap);
}

// A claim that is true or the string "true" (a provider has sent both).
static bool oidc_true(const char *json, size_t n, const char *path) {
    bool b = false;
    if (cb_json_get_bool(json, n, path, &b)) return b;
    char s[8];
    return cb_json_get_str(json, n, path, s, sizeof s) && strcmp(s, "true") == 0;
}

// An optional string: absent is "", present must be a string that fits.
static bool oidc_opt_str(const char *json, size_t n, const char *path, char *out, size_t cap) {
    out[0] = 0;
    cb_json_type t = cb_json_find(json, n, path, NULL);
    if (t == CB_JSON_MISSING || t == CB_JSON_NULL) return true;
    return t == CB_JSON_STR && cb_json_get_str(json, n, path, out, cap);
}

// A time claim (exp, iat): an integer within [0, CB_OIDC_TIME_MAX]. This is the one place the bound
// is held, so every reader of the claims may add the skew and change to milliseconds unguarded.
static bool oidc_time(const char *json, size_t n, const char *path, int64_t *out) {
    return cb_json_get_i64(json, n, path, out) && *out >= 0 && *out <= CB_OIDC_TIME_MAX;
}

bool cb_js_oidc_claims(const char *json, size_t n, cb_oidc_claims *out) {
    memset(out, 0, sizeof *out);
    if (!json || !cb_json_valid(json, n) || cb_json_find(json, n, "", NULL) != CB_JSON_OBJ) return false;
    bool ok = cb_json_get_str(json, n, "iss", out->iss, sizeof out->iss) &&
              cb_json_get_str(json, n, "sub", out->sub, sizeof out->sub) && out->sub[0] &&
              oidc_time(json, n, "exp", &out->exp) && oidc_time(json, n, "iat", &out->iat) &&
              oidc_opt_str(json, n, "nonce", out->nonce, sizeof out->nonce) &&
              oidc_opt_str(json, n, "email", out->email, sizeof out->email);
    cb_json_type at = ok ? cb_json_find(json, n, "aud", NULL) : CB_JSON_ERR;
    if (at == CB_JSON_STR) {
        ok = cb_json_get_str(json, n, "aud", out->aud[0], sizeof out->aud[0]);
        out->n_aud = ok ? 1 : 0;
    } else if (at == CB_JSON_ARR) {
        int len = cb_json_array_len(json, n, "aud");
        for (int i = 0; ok && i < len && out->n_aud < CB_OIDC_AUD_MAX; i++) {
            char path[16];
            snprintf(path, sizeof path, "aud.%d", i);
            ok = cb_json_get_str(json, n, path, out->aud[out->n_aud], sizeof out->aud[0]);
            if (ok) out->n_aud++;
        }
        ok = ok && out->n_aud > 0;
    } else {
        ok = false;
    }
    if (ok) {
        out->email_verified = oidc_true(json, n, "email_verified");
        out->private_email = oidc_true(json, n, "is_private_email");
    } else {
        memset(out, 0, sizeof *out);
    }
    return ok;
}

int cb_js_jwks_each(const char *json, size_t n, cb_jwks_fn fn, void *ud) {
    if (!json || !cb_json_valid(json, n)) return -1;
    int len = cb_json_array_len(json, n, "keys");
    if (len < 0) return -1;
    int handed = 0;
    for (int i = 0; i < len; i++) {
        char path[48], kty[16], use[16], alg[16], kid[CB_JWKS_KID_MAX + 1], nb[CB_JWKS_N_MAX + 1], eb[16];
#define JWK_FIELD(name, buf) (snprintf(path, sizeof path, "keys.%d." name, i), cb_json_get_str(json, n, path, buf, sizeof buf))
        if (!JWK_FIELD("kty", kty) || strcmp(kty, "RSA") != 0) continue;
        if (!JWK_FIELD("kid", kid) || !JWK_FIELD("n", nb) || !JWK_FIELD("e", eb)) continue;
        if (JWK_FIELD("use", use) && strcmp(use, "sig") != 0) continue;
        if (JWK_FIELD("alg", alg) && strcmp(alg, "RS256") != 0) continue;
#undef JWK_FIELD
        handed++;
        if (!fn(kid, nb, eb, ud)) break;
    }
    return handed;
}

bool cb_js_oidc_token_reply(const char *json, size_t n, char *refresh, size_t refresh_cap, char *id_token, size_t id_cap,
                            char *error, size_t error_cap) {
    refresh[0] = id_token[0] = error[0] = 0;
    if (!json || !cb_json_valid(json, n) || cb_json_find(json, n, "", NULL) != CB_JSON_OBJ) return false;
    return oidc_opt_str(json, n, "refresh_token", refresh, refresh_cap) && oidc_opt_str(json, n, "id_token", id_token, id_cap) &&
           oidc_opt_str(json, n, "error", error, error_cap);
}

int cb_js_es256_header(cb_buf *out, const char *kid) {
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "alg", "ES256");
    cb_jw_kstr(&w, "kid", kid);
    cb_jw_end(&w);
    return adm_done(&w);
}

int cb_js_client_secret_claims(cb_buf *out, const char *iss, int64_t iat, int64_t exp, const char *aud, const char *sub) {
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "iss", iss);
    cb_jw_kint(&w, "iat", iat);
    cb_jw_kint(&w, "exp", exp);
    cb_jw_kstr(&w, "aud", aud);
    cb_jw_kstr(&w, "sub", sub);
    cb_jw_end(&w);
    return adm_done(&w);
}

// =====================================================================================
// OAuth 2.1 authorization server (core_json.h).

// `scopes` as a JSON array of its blank-separated tokens.
static void oauth_scope_array(cb_jw *w, const char *scopes) {
    cb_jw_arr(w);
    const char *p = scopes ? scopes : "";
    while (*p) {
        while (*p == ' ') p++;
        const char *e = p;
        while (*e && *e != ' ') e++;
        if (e > p) cb_jw_strn(w, p, (size_t)(e - p));
        p = e;
    }
    cb_jw_end(w);
}

static void oauth_str_array(cb_jw *w, const char *key, const char *const *v, int n) {
    cb_jw_key(w, key);
    cb_jw_arr(w);
    for (int i = 0; i < n; i++) cb_jw_str(w, v[i]);
    cb_jw_end(w);
}

static void oauth_opt_kstr(cb_jw *w, const char *k, const char *s) {
    if (s) cb_jw_kstr(w, k, s);
}

int cb_js_oauth_resource_metadata(cb_buf *out, const char *resource, const char *authorization_server, const char *scopes) {
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "resource", resource);
    oauth_str_array(&w, "authorization_servers", &authorization_server, 1);
    cb_jw_key(&w, "scopes_supported");
    oauth_scope_array(&w, scopes);
    static const char *const bearer[] = { "header" };
    oauth_str_array(&w, "bearer_methods_supported", bearer, 1);
    cb_jw_end(&w);
    return adm_done(&w);
}

int cb_js_oauth_server_metadata(cb_buf *out, const cb_js_oauth_server *m) {
    static const char *const response_types[] = { "code" };
    static const char *const grant_types[] = { "authorization_code", "refresh_token" };
    static const char *const challenge_methods[] = { "S256" };
    static const char *const auth_methods[] = { "none", "client_secret_post", "client_secret_basic" };
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "issuer", m->issuer);
    cb_jw_kstr(&w, "authorization_endpoint", m->authorization_endpoint);
    cb_jw_kstr(&w, "token_endpoint", m->token_endpoint);
    cb_jw_kstr(&w, "registration_endpoint", m->registration_endpoint);
    cb_jw_kstr(&w, "revocation_endpoint", m->revocation_endpoint);
    oauth_str_array(&w, "response_types_supported", response_types, 1);
    oauth_str_array(&w, "grant_types_supported", grant_types, 2);
    oauth_str_array(&w, "code_challenge_methods_supported", challenge_methods, 1);
    oauth_str_array(&w, "token_endpoint_auth_methods_supported", auth_methods, 3);
    oauth_str_array(&w, "revocation_endpoint_auth_methods_supported", auth_methods, 3);
    cb_jw_key(&w, "scopes_supported");
    oauth_scope_array(&w, m->scopes);
    cb_jw_kbool(&w, "authorization_response_iss_parameter_supported", true);
    cb_jw_end(&w);
    return adm_done(&w);
}

int cb_js_oauth_token(cb_buf *out, const char *access_token, int64_t expires_in_s, const char *refresh_token, const char *scope) {
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "access_token", access_token);
    cb_jw_kstr(&w, "token_type", "Bearer");
    cb_jw_kint(&w, "expires_in", expires_in_s);
    oauth_opt_kstr(&w, "refresh_token", refresh_token);
    oauth_opt_kstr(&w, "scope", scope);
    cb_jw_end(&w);
    return adm_done(&w);
}

int cb_js_oauth_error(cb_buf *out, const char *error, const char *description) {
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "error", error);
    oauth_opt_kstr(&w, "error_description", description);
    cb_jw_end(&w);
    return adm_done(&w);
}

int cb_js_oauth_registration(cb_buf *out, const cb_js_oauth_client *c) {
    static const char *const both[] = { "authorization_code", "refresh_token" };
    static const char *const code[] = { "code" };
    cb_jw w;
    cb_jw_init(&w, out);
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "client_id", c->client_id);
    cb_jw_kint(&w, "client_id_issued_at", c->issued_at_s);
    if (c->client_secret) {
        cb_jw_kstr(&w, "client_secret", c->client_secret);
        cb_jw_kint(&w, "client_secret_expires_at", 0);   // RFC 7591: 0 is "does not expire"
    }
    oauth_opt_kstr(&w, "client_name", c->client_name);
    oauth_str_array(&w, "redirect_uris", c->redirect_uris, c->n_redirect_uris);
    oauth_str_array(&w, "grant_types", both, c->refresh_token ? 2 : 1);
    oauth_str_array(&w, "response_types", code, 1);
    cb_jw_kstr(&w, "token_endpoint_auth_method", c->token_endpoint_auth_method);
    cb_jw_kstr(&w, "application_type", c->application_type);
    oauth_opt_kstr(&w, "scope", c->scope);
    cb_jw_end(&w);
    return adm_done(&w);
}

const char *cb_oauth_reg_err_name(cb_oauth_reg_err e) {
    return e == CB_OAUTH_REG_INVALID_REDIRECT_URI ? "invalid_redirect_uri" : "invalid_client_metadata";
}

// The members of a registration request that may appear once.
static const char *const REG_KEYS[] = { "redirect_uris", "client_name", "token_endpoint_auth_method", "grant_types",
                                        "response_types", "application_type", "scope" };
#define REG_KEYS_N ((int)(sizeof REG_KEYS / sizeof REG_KEYS[0]))

// Past the value that starts at json[*i] of a document cb_json_valid has passed.
static void oauth_skip_value(const char *json, size_t n, size_t *i) {
    int depth = 0;
    while (*i < n) {
        char c = json[*i];
        if (c == '"') {
            for ((*i)++; *i < n && json[*i] != '"'; (*i)++)
                if (json[*i] == '\\') (*i)++;
            (*i)++;
            if (depth == 0) return;
            continue;
        }
        if (c == '{' || c == '[') depth++;
        else if (c == '}' || c == ']') {
            if (depth == 0) return;   // the enclosing object's end: the scalar before it is done
            if (--depth == 0) { (*i)++; return; }
        } else if (c == ',' && depth == 0) {
            return;
        }
        (*i)++;
    }
}

// Does a REG_KEYS name appear twice among the top-level members of the validated object json? (A key
// is compared unescaped, so "redirect_uris" is the same member as "redirect_uris".)
static bool oauth_reg_dup_key(const char *json, size_t n) {
    bool seen[REG_KEYS_N] = { false };
    size_t i = 0;
    while (i < n && json[i] != '{') i++;
    for (i++; i < n;) {
        while (i < n && (json[i] == ' ' || json[i] == '\t' || json[i] == '\n' || json[i] == '\r' || json[i] == ',')) i++;
        if (i >= n || json[i] != '"') return false;   // the closing brace
        size_t ks = i;
        for (i++; i < n && json[i] != '"'; i++)
            if (json[i] == '\\') i++;
        i++;
        char key[32];   // the longest name is 26 bytes
        if (cb_json_unescape(cb_span_of(json + ks, i - ks), key, sizeof key) >= 0) {
            for (int k = 0; k < REG_KEYS_N; k++) {
                if (strcmp(key, REG_KEYS[k]) != 0) continue;
                if (seen[k]) return true;
                seen[k] = true;
            }
        }
        while (i < n && json[i] != ':') i++;
        i++;
        while (i < n && (json[i] == ' ' || json[i] == '\t' || json[i] == '\n' || json[i] == '\r')) i++;
        oauth_skip_value(json, n, &i);
    }
    return false;
}

// Is s[0..n) well-formed UTF-8 (no overlong form, no surrogate, nothing past U+10FFFF)?
static bool utf8_well_formed(const char *s, size_t n) {
    for (size_t i = 0; i < n;) {
        unsigned char c = (unsigned char)s[i];
        size_t k = c < 0x80 ? 1 : (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
        if (k == 0 || i + k > n) return false;
        for (size_t j = 1; j < k; j++)
            if (((unsigned char)s[i + j] & 0xC0) != 0x80) return false;
        unsigned char c1 = k > 1 ? (unsigned char)s[i + 1] : 0;
        if ((c == 0xE0 && c1 < 0xA0) || (c == 0xED && c1 > 0x9F) || (c == 0xF0 && c1 < 0x90) || (c == 0xF4 && c1 > 0x8F)) return false;
        i += k;
    }
    return true;
}

// A string member: 0 absent, 1 read into out (at most cap-1 bytes, no NUL or control byte inside, text
// when `text` is true also well-formed UTF-8), -1 of another type, too long or malformed.
static int oauth_reg_str(const char *json, size_t n, const char *path, char *out, size_t cap, bool text) {
    out[0] = 0;
    cb_span v;
    cb_json_type t = cb_json_find(json, n, path, &v);
    if (t == CB_JSON_MISSING) return 0;
    if (t != CB_JSON_STR) return -1;
    int len = cb_json_unescape(v, out, cap);
    if (len < 0) return -1;
    for (int i = 0; i < len; i++) {
        unsigned char c = (unsigned char)out[i];
        if (c < 0x20 || c == 0x7f) return -1;   // a NUL included
    }
    if (text && !utf8_well_formed(out, (size_t)len)) return -1;
    return 1;
}

static cb_oauth_reg_err oauth_reg_refuse(cb_oauth_register_req *out, cb_oauth_reg_err e, const char *why) {
    memset(out, 0, sizeof *out);
    out->why = why;
    return e;
}

cb_oauth_reg_err cb_js_oauth_register(const char *body, size_t n, cb_oauth_register_req *out) {
    memset(out, 0, sizeof *out);
#define REFUSE(e, why) return oauth_reg_refuse(out, e, why)
    if (!body || n == 0 || n > CB_OAUTH_REGISTER_BODY_MAX) REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "the body is empty or longer than 4096 bytes");
    if (!cb_json_valid(body, n) || cb_json_find(body, n, "", NULL) != CB_JSON_OBJ)
        REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "the body is not a JSON object");
    if (oauth_reg_dup_key(body, n)) REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "a member is given more than once");

    // redirect_uris
    int len = cb_json_array_len(body, n, "redirect_uris");
    if (len < 1 || len > CB_OAUTH_REDIRECT_URIS_MAX)
        REFUSE(CB_OAUTH_REG_INVALID_REDIRECT_URI, "redirect_uris must be an array of 1 to 5 strings");
    for (int i = 0; i < len; i++) {
        char path[32];
        snprintf(path, sizeof path, "redirect_uris.%d", i);
        if (oauth_reg_str(body, n, path, out->redirect_uris[i], sizeof out->redirect_uris[i], false) != 1 || !out->redirect_uris[i][0])
            REFUSE(CB_OAUTH_REG_INVALID_REDIRECT_URI, "each redirect_uris entry must be a string of 1 to 255 bytes without control characters");
        out->n_redirect_uris++;
    }

    if (oauth_reg_str(body, n, "client_name", out->client_name, sizeof out->client_name, true) < 0)
        REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "client_name must be text of at most 100 bytes without control characters");
    if (oauth_reg_str(body, n, "scope", out->scope, sizeof out->scope, true) < 0)
        REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "scope must be text of at most 256 bytes without control characters");

    int r = oauth_reg_str(body, n, "token_endpoint_auth_method", out->token_endpoint_auth_method, sizeof out->token_endpoint_auth_method, false);
    if (r == 0) strcpy(out->token_endpoint_auth_method, "none");
    else if (r < 0 || (strcmp(out->token_endpoint_auth_method, "none") != 0 && strcmp(out->token_endpoint_auth_method, "client_secret_post") != 0 &&
                       strcmp(out->token_endpoint_auth_method, "client_secret_basic") != 0))
        REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "token_endpoint_auth_method must be none, client_secret_post or client_secret_basic");

    r = oauth_reg_str(body, n, "application_type", out->application_type, sizeof out->application_type, false);
    if (r == 0) strcpy(out->application_type, "web");
    else if (r < 0 || (strcmp(out->application_type, "web") != 0 && strcmp(out->application_type, "native") != 0))
        REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "application_type must be web or native");

    out->refresh_token = true;
    cb_json_type gt = cb_json_find(body, n, "grant_types", NULL);
    if (gt != CB_JSON_MISSING) {
        len = cb_json_array_len(body, n, "grant_types");   // -1 when it is no array
        bool code = false, refresh = false;
        if (len < 1 || len > 4) REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "grant_types must be an array of authorization_code and refresh_token");
        for (int i = 0; i < len; i++) {
            char path[32], g[24];
            snprintf(path, sizeof path, "grant_types.%d", i);
            if (oauth_reg_str(body, n, path, g, sizeof g, false) != 1) REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "grant_types must be an array of authorization_code and refresh_token");
            if (strcmp(g, "authorization_code") == 0) code = true;
            else if (strcmp(g, "refresh_token") == 0) refresh = true;
            else REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "grant_types may hold only authorization_code and refresh_token");
        }
        if (!code) REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "grant_types must include authorization_code");
        out->refresh_token = refresh;
    }

    cb_json_type rt = cb_json_find(body, n, "response_types", NULL);
    if (rt != CB_JSON_MISSING) {
        char c[8];
        if (cb_json_array_len(body, n, "response_types") != 1 || oauth_reg_str(body, n, "response_types.0", c, sizeof c, false) != 1 ||
            strcmp(c, "code") != 0)
            REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "response_types must be [\"code\"]");
    }
#undef REFUSE
    return CB_OAUTH_REG_OK;
}

// =====================================================================================
// The Model Context Protocol (core_json.h, mcp/mcp.h).

static bool mcp_ws(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }

static bool mcp_hex4(const char *p, unsigned *out) {
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        char c = p[i];
        int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
        if (d < 0) return false;
        v = v << 4 | (unsigned)d;
    }
    *out = v;
    return true;
}

// The length of the one well-formed UTF-8 sequence at s[0..n) (Unicode's Table 3-7), or 0.
static size_t mcp_utf8_seq(const unsigned char *s, size_t n) {
    unsigned char c = s[0];
    if (c < 0x80) return 1;
    size_t k = (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
    if (k == 0 || k > n) return 0;
    for (size_t j = 1; j < k; j++)
        if ((s[j] & 0xC0) != 0x80) return 0;
    unsigned char c1 = s[1];
    if ((c == 0xE0 && c1 < 0xA0) || (c == 0xED && c1 > 0x9F) || (c == 0xF0 && c1 < 0x90) || (c == 0xF4 && c1 > 0x8F)) return 0;
    return k;
}

static size_t mcp_utf8_put(unsigned cp, unsigned char u[4]) {
    if (cp < 0x80) { u[0] = (unsigned char)cp; return 1; }
    if (cp < 0x800) { u[0] = (unsigned char)(0xC0 | cp >> 6); u[1] = (unsigned char)(0x80 | (cp & 0x3F)); return 2; }
    if (cp < 0x10000) {
        u[0] = (unsigned char)(0xE0 | cp >> 12);
        u[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        u[2] = (unsigned char)(0x80 | (cp & 0x3F));
        return 3;
    }
    u[0] = (unsigned char)(0xF0 | cp >> 18);
    u[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F));
    u[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
    u[3] = (unsigned char)(0x80 | (cp & 0x3F));
    return 4;
}

// THE ONE STRING SCANNER, for the edge's grammar and the getters' decoding alike. s[0] is the opening
// quote and s[0..n) the bytes there are. CB_OK when a whole string is there: `end` one past its
// closing quote, `dec` its decoded length, `nul` whether it holds a \u0000. CB_E_INVALID for a raw
// control byte, an unknown escape, a \u that is not four hex digits, a low surrogate first, a high one
// not followed by a low one, a raw byte that is not well-formed UTF-8, or no closing quote. When out
// is not NULL, the decoded bytes that fit in cap are written there (no NUL).
typedef struct {
    size_t end, dec;
    bool   nul;
} mcp_str_info;

static int mcp_scan_str(const char *s, size_t n, char *out, size_t cap, mcp_str_info *info) {
    size_t i = 1, d = 0;
    bool nul = false;
    if (n == 0 || s[0] != '"') return CB_E_INVALID;
    for (;;) {
        if (i >= n) return CB_E_INVALID;
        unsigned char c = (unsigned char)s[i];
        if (c == '"') break;
        if (c < 0x20) return CB_E_INVALID;
        unsigned char u[4];
        size_t k;
        if (c == '\\') {
            if (i + 1 >= n) return CB_E_INVALID;
            unsigned cp;
            switch (s[i + 1]) {
            case '"':  cp = '"'; break;
            case '\\': cp = '\\'; break;
            case '/':  cp = '/'; break;
            case 'b':  cp = '\b'; break;
            case 'f':  cp = '\f'; break;
            case 'n':  cp = '\n'; break;
            case 'r':  cp = '\r'; break;
            case 't':  cp = '\t'; break;
            case 'u':
                if (i + 6 > n || !mcp_hex4(s + i + 2, &cp)) return CB_E_INVALID;
                if (cp >= 0xDC00 && cp <= 0xDFFF) return CB_E_INVALID;   // a low surrogate with no high one before it
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    unsigned lo;
                    if (i + 12 > n || s[i + 6] != '\\' || s[i + 7] != 'u' || !mcp_hex4(s + i + 8, &lo) || lo < 0xDC00 || lo > 0xDFFF)
                        return CB_E_INVALID;
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    i += 6;
                }
                i += 4;   // the hex digits; the escape's two bytes below
                break;
            default:
                return CB_E_INVALID;
            }
            if (cp == 0) nul = true;
            k = mcp_utf8_put(cp, u);
            i += 2;
            if (out)
                for (size_t j = 0; j < k; j++)
                    if (d + j < cap) out[d + j] = (char)u[j];
            d += k;
            continue;
        }
        k = mcp_utf8_seq((const unsigned char *)s + i, n - i);
        if (k == 0) return CB_E_INVALID;
        if (out)
            for (size_t j = 0; j < k; j++)
                if (d + j < cap) out[d + j] = s[i + j];
        d += k;
        i += k;
    }
    info->end = i + 1;
    info->dec = d;
    info->nul = nul;
    return CB_OK;
}

// ---- the strict edge parse --------------------------------------------------------------------------

typedef struct {
    size_t off, len;   // an unescaped key, in the arena
} mcp_key;

typedef struct {
    const char *p;
    size_t      n, i;
    cb_buf      arena;   // the unescaped keys of the objects open, one after another
    cb_buf      keys;    // their mcp_key entries, a stack: each object's are contiguous at its top
} mcp_strict;

static _Thread_local const char *mcp_sort_base;

static int mcp_key_cmp(const void *a, const void *b) {
    const mcp_key *x = a, *y = b;
    size_t m = x->len < y->len ? x->len : y->len;
    int c = memcmp(mcp_sort_base + x->off, mcp_sort_base + y->off, m);
    return c ? c : (x->len > y->len) - (x->len < y->len);
}

static void sk_ws(mcp_strict *s) {
    while (s->i < s->n && mcp_ws(s->p[s->i])) s->i++;
}

static bool sk_digits(mcp_strict *s) {
    size_t at = s->i;
    while (s->i < s->n && s->p[s->i] >= '0' && s->p[s->i] <= '9') s->i++;
    return s->i > at;
}

// RFC 8259's number: -? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?
static int strict_number(mcp_strict *s) {
    if (s->p[s->i] == '-') s->i++;
    if (s->i >= s->n) return CB_E_INVALID;
    if (s->p[s->i] == '0') s->i++;
    else if (!sk_digits(s)) return CB_E_INVALID;
    if (s->i < s->n && s->p[s->i] == '.') {
        s->i++;
        if (!sk_digits(s)) return CB_E_INVALID;
    }
    if (s->i < s->n && (s->p[s->i] == 'e' || s->p[s->i] == 'E')) {
        s->i++;
        if (s->i < s->n && (s->p[s->i] == '+' || s->p[s->i] == '-')) s->i++;
        if (!sk_digits(s)) return CB_E_INVALID;
    }
    return CB_OK;
}

static int strict_lit(mcp_strict *s, const char *lit) {
    size_t k = strlen(lit);
    if (s->n - s->i < k || memcmp(s->p + s->i, lit, k) != 0) return CB_E_INVALID;
    s->i += k;
    return CB_OK;
}

static int strict_value(mcp_strict *s, int depth);

static int strict_array(mcp_strict *s, int depth) {
    if (depth > CB_MCP_DEPTH_MAX) return CB_E_INVALID;
    s->i++;
    sk_ws(s);
    if (s->i < s->n && s->p[s->i] == ']') { s->i++; return CB_OK; }
    for (;;) {
        int rc = strict_value(s, depth);
        if (rc != CB_OK) return rc;
        sk_ws(s);
        if (s->i >= s->n) return CB_E_INVALID;
        char c = s->p[s->i++];
        if (c == ']') return CB_OK;
        if (c != ',') return CB_E_INVALID;
    }
}

static int strict_object(mcp_strict *s, int depth) {
    if (depth > CB_MCP_DEPTH_MAX) return CB_E_INVALID;
    size_t amark = s->arena.len, kmark = s->keys.len;
    int rc = CB_OK;
    s->i++;
    sk_ws(s);
    if (s->i < s->n && s->p[s->i] == '}') { s->i++; return CB_OK; }
    for (;;) {
        sk_ws(s);
        if (s->i >= s->n || s->p[s->i] != '"') { rc = CB_E_INVALID; break; }
        // A key decodes to no more bytes than it takes, so the rest of the body is room enough; the
        // arena never holds more than the keys before this point, so it stays within the body's size.
        if (!cb_buf_reserve(&s->arena, s->n - s->i)) { rc = CB_E_NOMEM; break; }
        mcp_str_info info;
        if ((rc = mcp_scan_str(s->p + s->i, s->n - s->i, (char *)s->arena.p + s->arena.len, s->n - s->i, &info)) != CB_OK) break;
        mcp_key k = { s->arena.len, info.dec };
        s->arena.len += info.dec;
        cb_buf_append(&s->keys, &k, sizeof k);
        if (s->keys.oom) { rc = CB_E_NOMEM; break; }
        s->i += info.end;
        sk_ws(s);
        if (s->i >= s->n || s->p[s->i] != ':') { rc = CB_E_INVALID; break; }
        s->i++;
        if ((rc = strict_value(s, depth)) != CB_OK) break;
        sk_ws(s);
        if (s->i >= s->n) { rc = CB_E_INVALID; break; }
        char c = s->p[s->i++];
        if (c == '}') break;
        if (c != ',') { rc = CB_E_INVALID; break; }
    }
    if (rc == CB_OK) {
        // A key twice: sort this object's keys and compare neighbours, O(k log k).
        mcp_key *ks = (mcp_key *)(void *)(s->keys.p + kmark);
        size_t nk = (s->keys.len - kmark) / sizeof(mcp_key);
        if (nk > 1) {
            mcp_sort_base = (const char *)s->arena.p;
            qsort(ks, nk, sizeof *ks, mcp_key_cmp);
            for (size_t j = 1; j < nk && rc == CB_OK; j++)
                if (mcp_key_cmp(&ks[j - 1], &ks[j]) == 0) rc = CB_E_INVALID;
        }
    }
    s->arena.len = amark;
    s->keys.len = kmark;
    return rc;
}

// A value at s->i, inside `depth` containers.
static int strict_value(mcp_strict *s, int depth) {
    sk_ws(s);
    if (s->i >= s->n) return CB_E_INVALID;
    char c = s->p[s->i];
    if (c == '{') return strict_object(s, depth + 1);
    if (c == '[') return strict_array(s, depth + 1);
    if (c == '"') {
        mcp_str_info info;
        int rc = mcp_scan_str(s->p + s->i, s->n - s->i, NULL, 0, &info);
        if (rc == CB_OK) s->i += info.end;
        return rc;
    }
    if (c == 't') return strict_lit(s, "true");
    if (c == 'f') return strict_lit(s, "false");
    if (c == 'n') return strict_lit(s, "null");
    if (c == '-' || (c >= '0' && c <= '9')) return strict_number(s);
    return CB_E_INVALID;
}

int cb_js_mcp_strict(const char *p, size_t n) {
    if (!p) return CB_E_INVALID;
    mcp_strict s = { .p = p, .n = n };
    cb_buf_init(&s.arena);
    cb_buf_init(&s.keys);
    int rc = strict_value(&s, 0);
    if (rc == CB_OK) {
        sk_ws(&s);
        if (s.i != s.n) rc = CB_E_INVALID;   // something after the value
    }
    cb_buf_free(&s.arena);
    cb_buf_free(&s.keys);
    return rc;
}

// ---- walking a value the edge has passed --------------------------------------------------------------

// The bytes of the value at p[0..n): a string to its closing quote, a container to its close, a
// scalar to the next delimiter. Never past n, whatever the bytes are.
static size_t mcp_skip(const char *p, size_t n) {
    if (n == 0) return 0;
    if (p[0] == '"') {
        size_t i = 1;
        while (i < n && p[i] != '"') i += p[i] == '\\' ? 2 : 1;
        return i < n ? i + 1 : n;
    }
    if (p[0] == '{' || p[0] == '[') {
        int depth = 0;
        for (size_t i = 0; i < n;) {
            char c = p[i];
            if (c == '"') { i += mcp_skip(p + i, n - i); continue; }
            if (c == '{' || c == '[') depth++;
            else if ((c == '}' || c == ']') && --depth == 0) return i + 1;
            i++;
        }
        return n;
    }
    size_t i = 0;
    while (i < n && !mcp_ws(p[i]) && p[i] != ',' && p[i] != ']' && p[i] != '}' && p[i] != ':') i++;
    return i;
}

// An object's members in order: mcp_member answers the next key's token (quotes included) and value.
typedef struct {
    const char *p;
    size_t      n, i;
} mcp_members;

static mcp_members mcp_members_of(cb_mcp_val obj) {
    mcp_members m = { obj.p, obj.n, 1 };
    if (obj.n == 0 || obj.p[0] != '{') m.n = 0;
    return m;
}

static bool mcp_member(mcp_members *m, cb_span *key, cb_mcp_val *val) {
    while (m->i < m->n && (mcp_ws(m->p[m->i]) || m->p[m->i] == ',')) m->i++;
    if (m->i >= m->n || m->p[m->i] != '"') return false;
    size_t kl = mcp_skip(m->p + m->i, m->n - m->i);
    *key = cb_span_of(m->p + m->i, kl);
    m->i += kl;
    while (m->i < m->n && mcp_ws(m->p[m->i])) m->i++;
    if (m->i >= m->n || m->p[m->i] != ':') return false;
    m->i++;
    while (m->i < m->n && mcp_ws(m->p[m->i])) m->i++;
    size_t vl = mcp_skip(m->p + m->i, m->n - m->i);
    if (vl == 0) return false;
    val->p = m->p + m->i;
    val->n = vl;
    m->i += vl;
    return true;
}

// Is the key token `tok` the name key[0..klen), unescaped?
static bool mcp_key_is(cb_span tok, const char *key, size_t klen) {
    if (tok.n < 2) return false;
    if (!memchr(tok.p, '\\', tok.n)) return tok.n - 2 == klen && memcmp(tok.p + 1, key, klen) == 0;
    char stack[256];
    char *buf = klen <= sizeof stack ? stack : malloc(klen);
    if (!buf) return false;
    mcp_str_info info;
    bool eq = mcp_scan_str(tok.p, tok.n, buf, klen, &info) == CB_OK && info.dec == klen && memcmp(buf, key, klen) == 0;
    if (buf != stack) free(buf);
    return eq;
}

cb_mcp_val cb_mcp_get(cb_mcp_val obj, const char *key) {
    cb_mcp_val none = { NULL, 0 };
    if (!key) return none;
    size_t klen = strlen(key);
    mcp_members m = mcp_members_of(obj);
    cb_span k;
    cb_mcp_val v;
    while (mcp_member(&m, &k, &v))
        if (mcp_key_is(k, key, klen)) return v;
    return none;
}

static bool mcp_integral(cb_mcp_val v, int64_t *out) {
    for (size_t i = 0; i < v.n; i++)
        if (v.p[i] == '.' || v.p[i] == 'e' || v.p[i] == 'E') return false;
    return num_parse_i64(v.p, v.n, INT64_MIN, INT64_MAX, out);
}

unsigned cb_mcp_kind_of(cb_mcp_val v) {
    if (v.n == 0 || !v.p) return 0;
    char c = v.p[0];
    if (c == '"') return CB_MCP_STRING;
    if (c == '{') return CB_MCP_OBJECT;
    if (c == '[') return CB_MCP_ARRAY;
    if (c == 't' || c == 'f') return CB_MCP_BOOLEAN;
    if (c == 'n') return CB_MCP_NULL;
    if (c == '-' || (c >= '0' && c <= '9')) {
        int64_t x;
        return mcp_integral(v, &x) ? CB_MCP_INTEGER : CB_MCP_NUMBER;
    }
    return 0;
}

// The getters' answer for a value that is not of the kind asked for.
static int mcp_not(cb_mcp_val v) {
    unsigned k = cb_mcp_kind_of(v);
    return k == 0 ? CB_E_NOT_FOUND : k == CB_MCP_NULL ? CB_E_NULL : CB_E_INVALID;
}

int cb_mcp_str(cb_mcp_val v, char *out, size_t cap, size_t *len) {
    if (cb_mcp_kind_of(v) != CB_MCP_STRING) return mcp_not(v);
    mcp_str_info info;
    if (mcp_scan_str(v.p, v.n, NULL, 0, &info) != CB_OK || info.nul) return CB_E_INVALID;
    if (cap == 0 || info.dec > cap - 1) {
        if (cap > 0) out[0] = 0;
        return CB_E_FULL;
    }
    mcp_scan_str(v.p, v.n, out, cap - 1, &info);
    out[info.dec] = 0;
    if (len) *len = info.dec;
    return CB_OK;
}

int cb_js_mcp_str_len(cb_mcp_val v, size_t *len) {
    mcp_str_info info;
    if (cb_mcp_kind_of(v) != CB_MCP_STRING || mcp_scan_str(v.p, v.n, NULL, 0, &info) != CB_OK || info.nul) return CB_E_INVALID;
    *len = info.dec;
    return CB_OK;
}

int cb_mcp_i64(cb_mcp_val v, int64_t *out) {
    unsigned k = cb_mcp_kind_of(v);
    if (k == CB_MCP_NUMBER) return CB_E_INVALID;
    if (k != CB_MCP_INTEGER) return mcp_not(v);
    return mcp_integral(v, out) ? CB_OK : CB_E_INVALID;
}

int cb_mcp_f64(cb_mcp_val v, double *out) {
    unsigned k = cb_mcp_kind_of(v);
    if (k != CB_MCP_INTEGER && k != CB_MCP_NUMBER) return mcp_not(v);
    return num_parse_f64(v.p, v.n, out) ? CB_OK : CB_E_INVALID;   // too long or past the double range
}

int cb_mcp_bool(cb_mcp_val v, bool *out) {
    if (cb_mcp_kind_of(v) != CB_MCP_BOOLEAN) return mcp_not(v);
    *out = v.p[0] == 't';
    return CB_OK;
}

cb_mcp_iter cb_mcp_iter_of(cb_mcp_val arr) {
    cb_mcp_iter it = { NULL, NULL, CB_OK };
    if (cb_mcp_kind_of(arr) != CB_MCP_ARRAY) {
        it.err = mcp_not(arr);
        return it;
    }
    it.p = arr.p + 1;
    it.end = arr.p + arr.n - 1;   // the closing bracket
    return it;
}

bool cb_mcp_next(cb_mcp_iter *it, cb_mcp_val *el) {
    if (!it->p) return false;
    while (it->p < it->end && (mcp_ws(*it->p) || *it->p == ',')) it->p++;
    if (it->p >= it->end) return false;
    size_t n = mcp_skip(it->p, (size_t)(it->end - it->p));
    if (n == 0) return false;
    el->p = it->p;
    el->n = n;
    it->p += n;
    return true;
}

int cb_mcp_len(cb_mcp_val arr) {
    cb_mcp_iter it = cb_mcp_iter_of(arr);
    if (it.err != CB_OK) return it.err;
    int n = 0;
    cb_mcp_val el;
    while (cb_mcp_next(&it, &el)) n++;
    return n;
}

int cb_mcp_arg_str(cb_mcp_val args, const char *key, char *out, size_t cap, size_t *len) {
    return cb_mcp_str(cb_mcp_get(args, key), out, cap, len);
}
int cb_mcp_arg_i64(cb_mcp_val args, const char *key, int64_t *out) { return cb_mcp_i64(cb_mcp_get(args, key), out); }
int cb_mcp_arg_f64(cb_mcp_val args, const char *key, double *out) { return cb_mcp_f64(cb_mcp_get(args, key), out); }
int cb_mcp_arg_bool(cb_mcp_val args, const char *key, bool *out) { return cb_mcp_bool(cb_mcp_get(args, key), out); }

bool cb_js_mcp_first_unknown(cb_mcp_val obj, const cb_mcp_param *props, int n_props, char *name, size_t cap) {
    mcp_members m = mcp_members_of(obj);
    cb_span k;
    cb_mcp_val v;
    while (mcp_member(&m, &k, &v)) {
        bool known = false;
        for (int i = 0; !known && i < n_props; i++) known = props[i].name && mcp_key_is(k, props[i].name, strlen(props[i].name));
        if (known) continue;
        if (cap == 0) return true;
        mcp_str_info info;
        if (mcp_scan_str(k.p, k.n, name, cap - 1, &info) != CB_OK) info.dec = 0;
        size_t len = info.dec < cap - 1 ? info.dec : cap - 1;
        // Cut at a whole UTF-8 sequence, and at a NUL.
        size_t ok = 0;
        while (ok < len) {
            size_t q = mcp_utf8_seq((const unsigned char *)name + ok, len - ok);
            if (q == 0 || name[ok] == 0) break;
            ok += q;
        }
        name[ok] = 0;
        return true;
    }
    return false;
}

// ---- the parse of one message ---------------------------------------------------------------------------

int cb_js_mcp_parse(const char *body, size_t n, cb_js_mcp_msg *out) {
    memset(out, 0, sizeof *out);
    int rc = cb_js_mcp_strict(body, n);
    if (rc == CB_E_NOMEM) return rc;
    if (rc != CB_OK) {
        out->kind = CB_JS_MCP_BAD_JSON;
        return CB_OK;
    }
    out->kind = CB_JS_MCP_BAD_RPC;
    size_t s = 0;
    while (s < n && mcp_ws(body[s])) s++;
    cb_mcp_val root = { body + s, mcp_skip(body + s, n - s) };
    if (cb_mcp_kind_of(root) != CB_MCP_OBJECT) return CB_OK;   // a batch, or a scalar
    char ver[8];
    if (cb_mcp_arg_str(root, "jsonrpc", ver, sizeof ver, NULL) != CB_OK || strcmp(ver, "2.0") != 0) return CB_OK;
    cb_mcp_val id = cb_mcp_get(root, "id");
    unsigned ik = cb_mcp_kind_of(id);
    if (ik && !(ik & (CB_MCP_STRING | CB_MCP_INTEGER | CB_MCP_NUMBER))) return CB_OK;
    cb_mcp_val method = cb_mcp_get(root, "method");
    if (method.n) {
        if (cb_mcp_kind_of(method) != CB_MCP_STRING) return CB_OK;
        if (cb_mcp_str(method, out->method, sizeof out->method, NULL) != CB_OK) out->method[0] = 0;
        out->id = cb_span_of(id.p, id.n);
        out->params = cb_mcp_get(root, "params");
        out->kind = ik ? CB_JS_MCP_REQUEST : CB_JS_MCP_NOTIFICATION;
        return CB_OK;
    }
    if (cb_mcp_get(root, "result").n || cb_mcp_get(root, "error").n) {
        out->id = cb_span_of(id.p, id.n);
        out->kind = CB_JS_MCP_RESPONSE;
    }
    return CB_OK;
}

// ---- a tool's result ----------------------------------------------------------------------------------

struct cb_mcp_result {
    cb_buf  text;          // every text block's bytes, one after another
    cb_buf  starts;        // each block's start in text (size_t)
    cb_buf  sc;            // structuredContent as written so far
    cb_jw   w;             // its writer
    bool    sc_open;       // the top object was opened
    bool    misuse;        // a structured call out of place, or text that is not UTF-8
    bool    failed;        // cb_mcp_fail
    bool    too_large;     // past CB_MCP_RESULT_MAX
    char   *bad_args;      // cb_mcp_bad_args's message
    bool    oom;
};

cb_mcp_result *cb_js_mcp_result_new(void) {
    cb_mcp_result *r = calloc(1, sizeof *r);
    if (!r) return NULL;
    cb_buf_init(&r->text);
    cb_buf_init(&r->starts);
    cb_buf_init(&r->sc);
    return r;
}

void cb_js_mcp_result_free(cb_mcp_result *r) {
    if (!r) return;
    cb_buf_free(&r->text);
    cb_buf_free(&r->starts);
    cb_buf_free(&r->sc);
    free(r->bad_args);
    free(r);
}

const char *cb_js_mcp_result_bad_args(const cb_mcp_result *r) { return r->bad_args; }
bool cb_js_mcp_result_failed(const cb_mcp_result *r) { return r->failed; }

// Room for n more bytes within CB_MCP_RESULT_MAX; past it the result is too large and nothing more is kept.
static bool res_room(cb_mcp_result *r, size_t n) {
    if (r->too_large) return false;
    if (n > CB_MCP_RESULT_MAX || r->text.len + r->sc.len + n > CB_MCP_RESULT_MAX) {
        r->too_large = true;
        return false;
    }
    return true;
}

static bool res_utf8(cb_mcp_result *r, const char *s, size_t n) {
    for (size_t i = 0; i < n;) {
        size_t k = mcp_utf8_seq((const unsigned char *)s + i, n - i);
        if (k == 0) { r->misuse = true; return false; }
        i += k;
    }
    return true;
}

static void res_block(cb_mcp_result *r) {
    size_t at = r->text.len;
    cb_buf_append(&r->starts, &at, sizeof at);
}

void cb_mcp_text(cb_mcp_result *r, const char *s, size_t n) {
    if (!s) n = 0;
    if (!res_room(r, n) || !res_utf8(r, s, n)) return;
    res_block(r);
    cb_buf_append(&r->text, s, n);
}

void cb_mcp_textf(cb_mcp_result *r, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char stack[256];
    int k = vsnprintf(stack, sizeof stack, fmt, ap);
    va_end(ap);
    if (k < 0) { r->misuse = true; return; }
    char *s = stack;
    if ((size_t)k >= sizeof stack) {
        if (!res_room(r, (size_t)k)) return;
        s = malloc((size_t)k + 1);
        if (!s) { r->oom = true; return; }
        va_start(ap, fmt);
        vsnprintf(s, (size_t)k + 1, fmt, ap);
        va_end(ap);
    }
    if (res_room(r, (size_t)k) && res_utf8(r, s, (size_t)k)) {
        if (r->starts.len == 0) res_block(r);
        cb_buf_append(&r->text, s, (size_t)k);
    }
    if (s != stack) free(s);
}

void cb_mcp_fail(cb_mcp_result *r, const char *msg) {
    r->failed = true;
    if (msg) cb_mcp_text(r, msg, strlen(msg));
}

void cb_mcp_bad_args(cb_mcp_result *r, const char *msg) {
    if (r->bad_args) return;   // the first one says it
    msg = msg && msg[0] ? msg : "invalid arguments";
    // The message goes onto the wire as a JSON string, so text that is not UTF-8 is a misuse
    // (-32603, logged) like a result's, and no refusal is kept.
    if (!res_utf8(r, msg, strlen(msg))) return;
    r->bad_args = strdup(msg);
    if (!r->bad_args) r->oom = true;
}

// Before a structured value: the top object opened by the first call, the writer still taking
// values (a value after the top object closed is a misuse), and the member's key written.
static bool sc_begin(cb_mcp_result *r, const char *key, bool *first) {
    *first = !r->sc_open;
    if (!r->sc_open) {
        cb_jw_init(&r->w, &r->sc);
        cb_jw_obj(&r->w);
        r->sc_open = true;
    } else if (r->w.depth == 0) {
        r->misuse = true;
    }
    if (r->misuse || r->too_large) return false;
    if (key && !res_utf8(r, key, strlen(key))) return false;
    if (key) cb_jw_key(&r->w, key);
    return true;
}

// After one: the writer's refusal is a misuse, and the size is held.
static void sc_after(cb_mcp_result *r) {
    if (r->w.err) r->misuse = true;
    res_room(r, 0);
}

void cb_mcp_obj(cb_mcp_result *r, const char *key) {
    bool first;
    if (!sc_begin(r, key, &first)) return;
    if (!(first && !key)) cb_jw_obj(&r->w);   // the first cb_mcp_obj(r, NULL) is the top object itself
    sc_after(r);
}

void cb_mcp_arr(cb_mcp_result *r, const char *key) {
    bool first;
    if (!sc_begin(r, key, &first)) return;
    cb_jw_arr(&r->w);
    sc_after(r);
}

void cb_mcp_end(cb_mcp_result *r) {
    if (!r->sc_open) { r->misuse = true; return; }
    cb_jw_end(&r->w);
    sc_after(r);
}

void cb_mcp_kstr(cb_mcp_result *r, const char *key, const char *s, size_t n) {
    bool first;
    if (s && (!res_room(r, n) || !res_utf8(r, s, n))) return;
    if (!sc_begin(r, key, &first)) return;
    if (s) cb_jw_strn(&r->w, s, n);
    else cb_jw_null(&r->w);
    sc_after(r);
}

void cb_mcp_ki64(cb_mcp_result *r, const char *key, int64_t v) {
    bool first;
    if (!sc_begin(r, key, &first)) return;
    cb_jw_int(&r->w, v);
    sc_after(r);
}

void cb_mcp_kf64(cb_mcp_result *r, const char *key, double v) {
    bool first;
    if (!sc_begin(r, key, &first)) return;
    char t[40];
    if (num_format_f64(v, t, sizeof t)) cb_jw_raw(&r->w, t, strlen(t));
    else cb_jw_null(&r->w);   // NaN and infinity
    sc_after(r);
}

void cb_mcp_kbool(cb_mcp_result *r, const char *key, bool v) {
    bool first;
    if (!sc_begin(r, key, &first)) return;
    cb_jw_bool(&r->w, v);
    sc_after(r);
}

void cb_mcp_knull(cb_mcp_result *r, const char *key) {
    bool first;
    if (!sc_begin(r, key, &first)) return;
    cb_jw_null(&r->w);
    sc_after(r);
}

// ---- the answers ------------------------------------------------------------------------------------------

// {"jsonrpc":"2.0","id":<id>, and the caller's member next.
static void mcp_open_reply(cb_jw *w, cb_buf *b, cb_span id) {
    cb_jw_init(w, b);
    cb_jw_obj(w);
    cb_jw_kstr(w, "jsonrpc", "2.0");
    cb_jw_key(w, "id");
    if (id.n) cb_jw_raw(w, id.p, id.n);
    else cb_jw_null(w);
}

// Closes the reply's open containers; CB_OK, or CB_E_NOMEM (b is put back as it was).
static int mcp_close_reply(cb_jw *w, cb_buf *b, size_t mark) {
    while (w->depth > 0 && !w->err) cb_jw_end(w);
    if (cb_jw_ok(w)) return CB_OK;
    if (b->len > mark) b->len = mark;
    return CB_E_NOMEM;
}

int cb_js_mcp_error(cb_buf *b, cb_span id, int code, const char *message) {
    size_t mark = b->len;
    cb_jw w;
    mcp_open_reply(&w, b, id);
    cb_jw_key(&w, "error");
    cb_jw_obj(&w);
    cb_jw_kint(&w, "code", code);
    cb_jw_kstr(&w, "message", message ? message : "");
    return mcp_close_reply(&w, b, mark);
}

// "icons": [{one PNG}], its bytes in the URL itself and its size read from its own header (IHDR: width and height, big-endian
// at 16 and 20; cb_mcp_check saw they are there).
static void mcp_icons(cb_jw *w, const unsigned char *png, size_t n) {
    static const char HEAD[] = "data:image/png;base64,";
    size_t cap = sizeof HEAD + (n + 2) / 3 * 4 + 1;
    char *src = malloc(cap);
    if (!src) {
        w->err = true;
        return;
    }
    memcpy(src, HEAD, sizeof HEAD);
    b64_encode(png, n, src + sizeof HEAD - 1, cap - (sizeof HEAD - 1));   // cap was made for it
    char sizes[32];
    snprintf(sizes, sizeof sizes, "%ux%u", (unsigned)png[16] << 24 | (unsigned)png[17] << 16 | (unsigned)png[18] << 8 | png[19],
             (unsigned)png[20] << 24 | (unsigned)png[21] << 16 | (unsigned)png[22] << 8 | png[23]);
    cb_jw_key(w, "icons");
    cb_jw_arr(w);
    cb_jw_obj(w);
    cb_jw_kstr(w, "src", src);
    cb_jw_kstr(w, "mimeType", "image/png");
    cb_jw_key(w, "sizes");
    cb_jw_arr(w);
    cb_jw_str(w, sizes);
    cb_jw_end(w);
    cb_jw_end(w);
    cb_jw_end(w);
    free(src);
}

int cb_js_mcp_initialize(cb_buf *b, cb_span id, const char *protocol_version, const cb_js_mcp_server *who, const char *instructions) {
    size_t mark = b->len;
    cb_jw w;
    mcp_open_reply(&w, b, id);
    cb_jw_key(&w, "result");
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "protocolVersion", protocol_version);
    cb_jw_key(&w, "capabilities");
    cb_jw_obj(&w);
    cb_jw_key(&w, "tools");
    cb_jw_obj(&w);
    cb_jw_end(&w);
    cb_jw_end(&w);
    cb_jw_key(&w, "serverInfo");
    cb_jw_obj(&w);
    cb_jw_kstr(&w, "name", who->name ? who->name : "");
    if (who->title) cb_jw_kstr(&w, "title", who->title);
    cb_jw_kstr(&w, "version", who->version ? who->version : "");
    if (who->description) cb_jw_kstr(&w, "description", who->description);
    if (who->website) cb_jw_kstr(&w, "websiteUrl", who->website);
    if (who->icon_png) mcp_icons(&w, who->icon_png, who->icon_len);
    cb_jw_end(&w);
    if (instructions) cb_jw_kstr(&w, "instructions", instructions);
    return mcp_close_reply(&w, b, mark);
}

int cb_js_mcp_empty_result(cb_buf *b, cb_span id) {
    size_t mark = b->len;
    cb_jw w;
    mcp_open_reply(&w, b, id);
    cb_jw_key(&w, "result");
    cb_jw_obj(&w);
    return mcp_close_reply(&w, b, mark);
}

const char *cb_js_mcp_kind_name(unsigned kind) {
    switch (kind) {
    case CB_MCP_STRING:  return "string";
    case CB_MCP_INTEGER: return "integer";
    case CB_MCP_NUMBER:  return "number";
    case CB_MCP_BOOLEAN: return "boolean";
    case CB_MCP_OBJECT:  return "object";
    case CB_MCP_ARRAY:   return "array";
    case CB_MCP_NULL:    return "null";
    }
    return NULL;
}

// "type": one name, or an array of names in the mask's order.
static void mcp_schema_type(cb_jw *w, unsigned kinds) {
    int count = 0;
    for (unsigned bit = CB_MCP_STRING; bit <= CB_MCP_NULL; bit <<= 1) count += (kinds & bit) != 0;
    cb_jw_key(w, "type");
    if (count != 1) cb_jw_arr(w);
    for (unsigned bit = CB_MCP_STRING; bit <= CB_MCP_NULL; bit <<= 1)
        if (kinds & bit) cb_jw_str(w, cb_js_mcp_kind_name(bit));
    if (count != 1) cb_jw_end(w);
}

static void mcp_schema_param(cb_jw *w, const cb_mcp_param *p);

// "properties": {..} and, when any member is required, "required": [..].
static void mcp_schema_props(cb_jw *w, const cb_mcp_param *props, int n) {
    cb_jw_key(w, "properties");
    cb_jw_obj(w);
    for (int i = 0; i < n; i++) {
        cb_jw_key(w, props[i].name);
        mcp_schema_param(w, &props[i]);
    }
    cb_jw_end(w);
    bool any = false;
    for (int i = 0; i < n; i++) any = any || props[i].required;
    if (!any) return;
    cb_jw_key(w, "required");
    cb_jw_arr(w);
    for (int i = 0; i < n; i++)
        if (props[i].required) cb_jw_str(w, props[i].name);
    cb_jw_end(w);
}

static void mcp_schema_param(cb_jw *w, const cb_mcp_param *p) {
    cb_jw_obj(w);
    mcp_schema_type(w, p->kinds);
    if (p->description) cb_jw_kstr(w, "description", p->description);
    if (p->enum_values) {
        cb_jw_key(w, "enum");
        cb_jw_arr(w);
        for (const char *const *e = p->enum_values; *e; e++) cb_jw_str(w, *e);
        if (p->kinds & CB_MCP_NULL) cb_jw_null(w);   // the enum binds strings alone; null stays allowed when the mask says so
        cb_jw_end(w);
    }
    if (p->max_len > 0 && (p->kinds & CB_MCP_STRING)) cb_jw_kint(w, "maxLength", p->max_len);
    if (p->max_len > 0 && (p->kinds & CB_MCP_ARRAY)) cb_jw_kint(w, "maxItems", p->max_len);
    if (p->items && (p->kinds & CB_MCP_ARRAY)) {
        cb_jw_key(w, "items");
        mcp_schema_param(w, p->items);
    }
    if ((p->kinds & CB_MCP_OBJECT) && (p->n_props > 0 || p->strict)) {
        mcp_schema_props(w, p->props, p->n_props);
        if (p->strict) cb_jw_kbool(w, "additionalProperties", false);
    }
    cb_jw_end(w);
}

static void mcp_schema_tool(cb_jw *w, const cb_mcp_tool *t) {
    cb_jw_obj(w);
    cb_jw_kstr(w, "type", "object");
    mcp_schema_props(w, t->params, t->n_params);
    if (t->flags & CB_MCP_STRICT) cb_jw_kbool(w, "additionalProperties", false);
    cb_jw_end(w);
}

int cb_js_mcp_input_schema(cb_buf *b, const cb_mcp_tool *tool) {
    size_t mark = b->len;
    cb_jw w;
    cb_jw_init(&w, b);
    mcp_schema_tool(&w, tool);
    if (cb_jw_ok(&w)) return CB_OK;
    b->len = mark;
    return CB_E_NOMEM;
}

int cb_js_mcp_tools_list(cb_buf *b, cb_span id, const cb_mcp_tool *tools, int n) {
    size_t mark = b->len;
    cb_jw w;
    mcp_open_reply(&w, b, id);
    cb_jw_key(&w, "result");
    cb_jw_obj(&w);
    cb_jw_key(&w, "tools");
    cb_jw_arr(&w);
    for (int i = 0; i < n; i++) {
        const cb_mcp_tool *t = &tools[i];
        cb_jw_obj(&w);
        cb_jw_kstr(&w, "name", t->name);
        if (t->title) cb_jw_kstr(&w, "title", t->title);
        if (t->description) cb_jw_kstr(&w, "description", t->description);
        cb_jw_key(&w, "annotations");
        cb_jw_obj(&w);
        cb_jw_kbool(&w, "readOnlyHint", (t->flags & CB_MCP_READ_ONLY) != 0);
        cb_jw_kbool(&w, "destructiveHint", (t->flags & CB_MCP_DESTRUCTIVE) != 0);
        cb_jw_kbool(&w, "idempotentHint", (t->flags & CB_MCP_IDEMPOTENT) != 0);
        cb_jw_end(&w);
        cb_jw_key(&w, "inputSchema");
        mcp_schema_tool(&w, t);
        cb_jw_end(&w);
    }
    return mcp_close_reply(&w, b, mark);
}

int cb_js_mcp_call_result(cb_buf *b, cb_span id, cb_mcp_result *r) {
    if (r->oom || r->text.oom || r->starts.oom || r->sc.oom) return CB_E_NOMEM;
    if (r->too_large) return CB_E_FULL;
    if (r->sc_open) {
        while (r->w.depth > 0 && !r->w.err) cb_jw_end(&r->w);   // what is left open is closed
        if (r->w.err) r->misuse = true;
    }
    if (r->misuse) return CB_E_INVALID;
    cb_buf out;
    cb_buf_init(&out);
    cb_jw w;
    mcp_open_reply(&w, &out, id);
    cb_jw_key(&w, "result");
    cb_jw_obj(&w);
    cb_jw_key(&w, "content");
    cb_jw_arr(&w);
    const size_t *starts = (const size_t *)(const void *)r->starts.p;
    size_t nb = r->starts.len / sizeof(size_t);
    for (size_t i = 0; i < nb && !out.oom && out.len <= CB_MCP_RESULT_MAX; i++) {
        size_t from = starts[i], to = i + 1 < nb ? starts[i + 1] : r->text.len;
        cb_jw_obj(&w);
        cb_jw_kstr(&w, "type", "text");
        cb_jw_key(&w, "text");
        cb_jw_strn(&w, (const char *)r->text.p + from, to - from);
        cb_jw_end(&w);
    }
    cb_jw_end(&w);
    if (r->sc_open) {
        cb_jw_key(&w, "structuredContent");
        cb_jw_raw(&w, (const char *)r->sc.p, r->sc.len);
    }
    cb_jw_kbool(&w, "isError", r->failed);
    int rc = mcp_close_reply(&w, &out, 0);
    if (rc == CB_OK && out.len > CB_MCP_RESULT_MAX) rc = CB_E_FULL;
    if (rc == CB_OK) {
        cb_buf_append(b, out.p, out.len);
        if (b->oom) rc = CB_E_NOMEM;
    }
    cb_buf_free(&out);
    return rc;
}

// =====================================================================================
// WebAuthn's client data (core_json.h cb_js_webauthn_client_data). A block of its own: it shares only
// utf8_well_formed and oauth_skip_value with the OAuth reader above.

#define WA_MEMBERS_MAX 16   // top-level members read for the duplicate check; a browser writes 4 or 5

static void wa_ws(const char *json, size_t n, size_t *i) {
    while (*i < n && (json[*i] == ' ' || json[*i] == '\t' || json[*i] == '\n' || json[*i] == '\r')) (*i)++;
}

// Does any member name appear twice at the top level of the validated object json (compared unescaped, so an escape
// is no new name)? Also true for more than WA_MEMBERS_MAX members or a name too long to compare: refused, not guessed.
static bool wa_dup_or_too_many(const char *json, size_t n) {
    char names[WA_MEMBERS_MAX][64];
    int count = 0;
    size_t i = 0;
    wa_ws(json, n, &i);
    if (i >= n || json[i] != '{') return true;
    for (i++;;) {
        wa_ws(json, n, &i);
        if (i < n && json[i] == ',') { i++; wa_ws(json, n, &i); }
        if (i >= n || json[i] != '"') return false;   // the closing brace
        size_t ks = i;
        for (i++; i < n && json[i] != '"'; i++)
            if (json[i] == '\\') i++;
        i++;
        if (count == WA_MEMBERS_MAX) return true;
        if (cb_json_unescape(cb_span_of(json + ks, i - ks), names[count], sizeof names[count]) < 0) return true;
        for (int k = 0; k < count; k++)
            if (strcmp(names[k], names[count]) == 0) return true;
        count++;
        while (i < n && json[i] != ':') i++;
        i++;
        wa_ws(json, n, &i);
        oauth_skip_value(json, n, &i);
    }
}

bool cb_js_webauthn_client_data(const char *json, size_t n, cb_js_webauthn_client *out) {
    memset(out, 0, sizeof *out);
    if (!json || n == 0 || n > CB_WA_CLIENT_DATA_MAX || !utf8_well_formed(json, n) || !cb_json_valid(json, n) ||
        cb_json_find(json, n, "", NULL) != CB_JSON_OBJ || wa_dup_or_too_many(json, n))
        return false;
    bool ok = oauth_reg_str(json, n, "type", out->type, sizeof out->type, true) == 1 &&
              oauth_reg_str(json, n, "challenge", out->challenge, sizeof out->challenge, true) == 1 &&
              oauth_reg_str(json, n, "origin", out->origin, sizeof out->origin, true) == 1;
    cb_json_type t = cb_json_find(json, n, "crossOrigin", NULL);
    if (t == CB_JSON_BOOL) ok = ok && cb_json_get_bool(json, n, "crossOrigin", &out->cross_origin);
    else if (t != CB_JSON_MISSING) ok = false;
    out->has_top_origin = cb_json_find(json, n, "topOrigin", NULL) != CB_JSON_MISSING;
    if (!ok) memset(out, 0, sizeof *out);
    return ok;
}
