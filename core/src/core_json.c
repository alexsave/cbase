// core_json.c - the core's JSON (core_json.h says what and why). With
// providers/aws/src/aws_json.c, the only files that include util/json.h.
#include "core_json.h"

#include "util/err.h"
#include "util/log.h"
#include "num_parse.h"
#include "util/clock.h"
#include "util/json.h"

#include <ctype.h>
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
        len = gt == CB_JSON_ARR ? cb_json_array_len(body, n, "grant_types") : -1;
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
        if (rt != CB_JSON_ARR || cb_json_array_len(body, n, "response_types") != 1 || oauth_reg_str(body, n, "response_types.0", c, sizeof c, false) != 1 ||
            strcmp(c, "code") != 0)
            REFUSE(CB_OAUTH_REG_INVALID_CLIENT_METADATA, "response_types must be [\"code\"]");
    }
#undef REFUSE
    return CB_OAUTH_REG_OK;
}
