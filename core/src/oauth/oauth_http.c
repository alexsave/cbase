// oauth_http.c - the OAuth server's routes (oauth_http.h) and cb_oauth_require (oauth.h).
#include "oauth/oauth_http.h"

#include "auth/auth.h"
#include "auth/auth_http.h"
#include "cbase/app.h"
#include "core_json.h"
#include "net/router.h"
#include "oauth/oauth.h"
#include "oauth/oauth_internal.h"
#include "oauth/redirect.h"
#include "rate_limits.h"
#include "util/err.h"
#include "util/log.h"
#include "util/str.h"

#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

// ---- answers -----------------------------------------------------------------------------

void cb_oauth_send_json(cb_http_res *res, int status, cb_buf *b) {
    cb_res_send(res, status, "application/json", b->p, b->len);
    cb_res_header(res, "Cache-Control", "no-store");
}

void cb_oauth_error(cb_http_res *res, int status, const char *error, const char *description) {
    cb_buf b;
    cb_buf_init(&b);
    if (cb_js_oauth_error(&b, error, description) != CB_OK) cb_auth_http_failed(res, CB_E_NOMEM);
    else cb_oauth_send_json(res, status, &b);
    cb_buf_free(&b);
}

void cb_oauth_server_failed(cb_http_res *res, int rc) {
    if (rc == CB_E_BUSY) {
        cb_oauth_error(res, 503, "temporarily_unavailable", "the server is busy, try again");
        cb_res_header(res, "Retry-After", "1");
    } else if (rc == CB_E_STATE || rc == CB_E_NOTIMPL) {
        cb_oauth_error(res, 503, "temporarily_unavailable", "the server cannot answer now");
    } else {
        CB_ERROR("oauth", "request failed: %s", cb_strerror(rc));
        cb_oauth_error(res, 500, "server_error", "the server failed");
    }
}

// ---- the metadata ------------------------------------------------------------------------

static void h_resource_metadata(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    (void)req;
    char issuer[600], resource[1024];
    if (!cb_oauth_issuer(ctx, issuer, sizeof issuer) || !cb_oauth_resource(ctx, resource, sizeof resource)) {
        CB_ERROR("oauth", "no issuer or resource to name: CBASE_PUBLIC_URL is %s", ctx->cfg->public_url[0] ? "not usable" : "empty");
        cb_auth_http_failed(res, CB_E_STATE);
        return;
    }
    cb_buf b;
    cb_buf_init(&b);
    if (cb_js_oauth_resource_metadata(&b, resource, issuer, ctx->cfg->oauth_scopes) != CB_OK) cb_auth_http_failed(res, CB_E_NOMEM);
    else {
        cb_oauth_send_json(res, 200, &b);
        cb_res_header(res, "Access-Control-Allow-Origin", "*");
    }
    cb_buf_free(&b);
}

static void h_server_metadata(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    (void)req;
    char issuer[600];
    if (!cb_oauth_issuer(ctx, issuer, sizeof issuer)) {
        CB_ERROR("oauth", "no issuer to name: CBASE_PUBLIC_URL is empty");
        cb_auth_http_failed(res, CB_E_STATE);
        return;
    }
    char authz[640], token[640], reg[640], revoke[640], scopes[sizeof ctx->cfg->oauth_scopes + 24];
    if (!cb_oauth_endpoint_url(ctx, CB_OAUTH_EP_AUTHORIZE, authz, sizeof authz) ||
        !cb_oauth_endpoint_url(ctx, CB_OAUTH_EP_TOKEN, token, sizeof token) ||
        !cb_oauth_endpoint_url(ctx, CB_OAUTH_EP_REGISTER, reg, sizeof reg) ||
        !cb_oauth_endpoint_url(ctx, CB_OAUTH_EP_REVOKE, revoke, sizeof revoke)) {
        CB_ERROR("oauth", "an endpoint URL does not fit: CBASE_PUBLIC_URL is too long");
        cb_auth_http_failed(res, CB_E_STATE);
        return;
    }
    // offline_access is advertised here only (never in the resource's scopes_supported nor a challenge):
    // a client that appends it asks for a refresh token, which every grant gets (OAUTH_PLAN.md section 2).
    snprintf(scopes, sizeof scopes, "%s%soffline_access", ctx->cfg->oauth_scopes, ctx->cfg->oauth_scopes[0] ? " " : "");
    cb_js_oauth_server m = { .issuer = issuer, .authorization_endpoint = authz, .token_endpoint = token,
                             .registration_endpoint = reg, .revocation_endpoint = revoke, .scopes = scopes };
    cb_buf b;
    cb_buf_init(&b);
    if (cb_js_oauth_server_metadata(&b, &m) != CB_OK) cb_auth_http_failed(res, CB_E_NOMEM);
    else {
        cb_oauth_send_json(res, 200, &b);
        cb_res_header(res, "Access-Control-Allow-Origin", "*");
    }
    cb_buf_free(&b);
}

// ---- POST /register ----------------------------------------------------------------------

static bool is_json(const cb_http_req *req) {
    const char *ct = cb_http_header_get(req, "content-type");
    if (!ct) return false;
    static const char J[] = "application/json";
    if (strncasecmp(ct, J, sizeof J - 1) != 0) return false;
    ct += sizeof J - 1;
    while (*ct == ' ' || *ct == '\t') ct++;
    return *ct == 0 || *ct == ';';
}

static void h_register(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    // The limit first: whatever the body is, a request costs the address one.
    char ip[96];
    cb_viewer_key(ctx, req, ip, sizeof ip);
    int retry = 0;
    if (!cb_limit_take(CB_LIMIT_REGISTER_IP, ip, cb_auth_now(), &retry)) {
        CB_INFO("oauth", "rate limit %s: %s", cb_limit_rules[CB_LIMIT_REGISTER_IP].name, ip);
        cb_oauth_error(res, 429, "temporarily_unavailable", "too many registrations from this address");
        char s[16];
        snprintf(s, sizeof s, "%d", retry < 1 ? 1 : retry);
        cb_res_header(res, "Retry-After", s);
        return;
    }
    if (!is_json(req)) {
        cb_oauth_error(res, 400, "invalid_client_metadata", "the content type must be application/json");
        return;
    }
    cb_oauth_register_req q;
    cb_oauth_reg_err e = cb_js_oauth_register((const char *)req->body, req->body_len, &q);
    if (e != CB_OAUTH_REG_OK) {
        cb_oauth_error(res, 400, cb_oauth_reg_err_name(e), q.why);
        return;
    }
    for (int i = 0; i < q.n_redirect_uris; i++) {
        if (!cb_redirect_registerable(q.redirect_uris[i], ctx->cfg->oauth_redirect_allow)) {
            cb_oauth_error(res, 400, "invalid_redirect_uri", "a redirect URI is not one this server allows");
            return;
        }
    }
    cb_oauth_registered reg;
    int rc = cb_oauth_register_client(ctx, &q, &reg);
    if (rc != CB_OK) { cb_auth_http_failed(res, rc); return; }
    const char *uris[CB_OAUTH_REDIRECT_URIS_MAX];
    for (int i = 0; i < q.n_redirect_uris; i++) uris[i] = q.redirect_uris[i];
    cb_js_oauth_client c = { .client_id = reg.row.client_id, .issued_at_s = reg.row.created_at / 1000,
                             .client_secret = reg.secret[0] ? reg.secret : NULL,
                             .client_name = q.client_name[0] ? q.client_name : NULL, .redirect_uris = uris,
                             .n_redirect_uris = q.n_redirect_uris, .refresh_token = q.refresh_token,
                             .token_endpoint_auth_method = q.token_endpoint_auth_method,
                             .application_type = q.application_type, .scope = q.scope[0] ? q.scope : NULL };
    cb_buf b;
    cb_buf_init(&b);
    if (cb_js_oauth_registration(&b, &c) != CB_OK) cb_auth_http_failed(res, CB_E_NOMEM);
    else cb_oauth_send_json(res, 201, &b);
    OPENSSL_cleanse(b.p, b.len);   // it may hold the secret
    cb_buf_free(&b);
    OPENSSL_cleanse(&reg, sizeof reg);
}

// ---- the routes --------------------------------------------------------------------------

// The metadata documents' paths, built at registration from the configuration (a route's pattern outlives the
// router: statics, set once at boot). The protected resource's document is asked for at
//   WELL_KNOWN_PRM                                  (the bare form),
//   WELL_KNOWN_PRM + resource path                  (RFC 9728 for an issuer with no path),
//   WELL_KNOWN_PRM + issuer path + resource path    (RFC 9728 section 3.1 with the well-known segment inserted
//                                                    ahead of the path, when the issuer has one)
// and the authorization server's at WELL_KNOWN_AS and, when the issuer has a path, WELL_KNOWN_AS + issuer path (RFC 8414
// section 3.1). A proxy that strips the issuer's path prefix forwards the two inserted forms unchanged. Two forms that
// are the same string (an issuer with no path) are one route.
// ---- GET /oauth/passkey.js (CBASE_OAUTH_PASSKEYS=1 only) -------------------------------------

extern const char cbase_passkey_js[];   // build/gen/passkey_js.c, from core/src/oauth/passkey.js
extern const unsigned long cbase_passkey_js_len;

static void h_passkey_js(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    (void)ctx;
    (void)req;
    cb_res_send(res, 200, "text/javascript; charset=utf-8", cbase_passkey_js, cbase_passkey_js_len);
    cb_res_header(res, "Cache-Control", "no-store");
    cb_res_header(res, "X-Content-Type-Options", "nosniff");
}

// Does the store keep passkeys (store.h, the six passkey entries)? Judged by its entries, never by its name.
static bool store_keeps_passkeys(const cb_store *s) {
    const cb_store_ops *o = s ? s->ops : NULL;
    return o && o->passkey_challenge_put && o->passkey_challenge_take && o->passkey_put && o->passkey_get && o->passkey_use &&
           o->passkey_count;
}

static char g_prm_path[sizeof CB_OAUTH_WELL_KNOWN_PRM + 132];
static char g_prm_inserted[sizeof CB_OAUTH_WELL_KNOWN_PRM + 600 + 132];
static char g_as_inserted[sizeof CB_OAUTH_WELL_KNOWN_AS + 600];

int cb_oauth_routes(cb_ctx *ctx) {
    if (ctx->cfg->oauth_passkeys && !store_keeps_passkeys(ctx->store)) {
        CB_ERROR("oauth", "CBASE_OAUTH_PASSKEYS=1, but the store (%s) keeps no passkeys: set CBASE_OAUTH_PASSKEYS=0, or use a store "
                          "that keeps them", ctx->store && ctx->store->ops ? ctx->store->ops->name : "none");
        return CB_E_STATE;
    }
    char ipath[600];
    if (!cb_oauth_issuer_path(ctx, ipath, sizeof ipath)) ipath[0] = 0;   // no usable issuer: the handlers answer 503
    snprintf(g_prm_path, sizeof g_prm_path, "%s%s", CB_OAUTH_WELL_KNOWN_PRM, ctx->cfg->oauth_resource_path);
    snprintf(g_prm_inserted, sizeof g_prm_inserted, "%s%s%s", CB_OAUTH_WELL_KNOWN_PRM, ipath, ctx->cfg->oauth_resource_path);
    snprintf(g_as_inserted, sizeof g_as_inserted, "%s%s", CB_OAUTH_WELL_KNOWN_AS, ipath);
    cb_route routes[11];
    int n = 0;
    routes[n++] = (cb_route){ "GET", CB_OAUTH_WELL_KNOWN_PRM, CB_ROUTE_INLINE, h_resource_metadata, 0, 0 };
    routes[n++] = (cb_route){ "GET", g_prm_path, CB_ROUTE_INLINE, h_resource_metadata, 0, 0 };
    if (strcmp(g_prm_inserted, g_prm_path) != 0)
        routes[n++] = (cb_route){ "GET", g_prm_inserted, CB_ROUTE_INLINE, h_resource_metadata, 0, 0 };
    routes[n++] = (cb_route){ "GET", CB_OAUTH_WELL_KNOWN_AS, CB_ROUTE_INLINE, h_server_metadata, 0, 0 };
    if (strcmp(g_as_inserted, CB_OAUTH_WELL_KNOWN_AS) != 0)
        routes[n++] = (cb_route){ "GET", g_as_inserted, CB_ROUTE_INLINE, h_server_metadata, 0, 0 };
    routes[n++] = (cb_route){ "POST", "/register", CB_ROUTE_POOL, h_register, 0, CB_OAUTH_REGISTER_BODY_MAX };
    routes[n++] = (cb_route){ "GET", "/authorize", CB_ROUTE_POOL, cb_oauth_h_authorize_get, 0, 0 };
    routes[n++] = (cb_route){ "POST", "/authorize", CB_ROUTE_POOL, cb_oauth_h_authorize_post, 0, CB_OAUTH_AUTHORIZE_BODY_MAX };
    routes[n++] = (cb_route){ "POST", "/token", CB_ROUTE_POOL, cb_oauth_h_token, 0, CB_OAUTH_TOKEN_BODY_MAX };
    routes[n++] = (cb_route){ "POST", "/revoke", CB_ROUTE_POOL, cb_oauth_h_revoke, 0, CB_OAUTH_TOKEN_BODY_MAX };
    // The login page's script, and no route for it at all when passkeys are off (a 404 like any unknown path).
    if (ctx->cfg->oauth_passkeys) routes[n++] = (cb_route){ "GET", "/oauth/passkey.js", CB_ROUTE_INLINE, h_passkey_js, 0, 0 };
    return cb_router_add_all(ctx->router, routes, n);
}

// ---- cb_oauth_require --------------------------------------------------------------------

// `s` written as a quoted-string (RFC 9110 5.6.4): a quote and a backslash escaped, a control byte dropped.
static void quoted(cb_buf *b, const char *s) {
    cb_buf_putc(b, '"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == 0x7f) continue;
        if (c == '"' || c == '\\') cb_buf_putc(b, '\\');
        cb_buf_putc(b, (char)c);
    }
    cb_buf_putc(b, '"');
}

// The challenge of a 401 or 403 (above). `error` NULL: none.
static void challenge(cb_ctx *ctx, cb_http_res *res, int status, const char *error, const char *scope, const char *text) {
    char prm[1024];
    cb_buf h;
    cb_buf_init(&h);
    cb_buf_puts(&h, "Bearer ");
    bool first = true;
    if (error) {
        cb_buf_puts(&h, "error=");
        quoted(&h, error);
        first = false;
    }
    if (status == 403 && scope && scope[0]) {   // insufficient_scope: the scope comes before the metadata
        cb_buf_puts(&h, first ? "scope=" : ", scope=");
        quoted(&h, scope);
        first = false;
    }
    if (cb_oauth_prm_url(ctx, prm, sizeof prm)) {
        cb_buf_puts(&h, first ? "resource_metadata=" : ", resource_metadata=");
        quoted(&h, prm);
        first = false;
    }
    if (status == 401 && scope && scope[0]) {
        cb_buf_puts(&h, first ? "scope=" : ", scope=");
        quoted(&h, scope);
    }
    cb_res_text(res, status, text);
    cb_res_header(res, "WWW-Authenticate", cb_buf_cstr(&h));
    cb_res_header(res, "Cache-Control", "no-store");
    cb_buf_free(&h);
}

bool cb_oauth_require(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res, const char *scope, cb_user *who) {
    if (!ctx->app || !ctx->app->oauth_server) {
        CB_ERROR("oauth", "cb_oauth_require: the app does not declare oauth_server (misconfiguration): %s answers 503", req->path);
        cb_res_text(res, 503, "oauth is not configured\n");
        cb_res_header(res, "Cache-Control", "no-store");
        return false;
    }
    if (!ctx->auth || !ctx->store) { cb_auth_http_failed(res, CB_E_STATE); return false; }
    // A token was presented when the request carries a bearer (http.h: never an empty one) or is a socket's, whose
    // user was authenticated at its HELLO (a first-party one, so the OAuth entry refuses it).
    bool presented = req->auth_user || cb_http_bearer(req);
    cb_user u;
    memset(&u, 0, sizeof u);
    int rc = presented ? cb_auth_verify_oauth_bearer(ctx->auth, req, &u) : CB_E_AUTH;
    if (rc != CB_OK && rc != CB_E_AUTH) { cb_auth_http_failed(res, rc); return false; }
    if (rc == CB_OK && !cb_oauth_resource_matches(ctx, u.aud)) rc = CB_E_AUTH;   // a token for another resource is no token
    if (rc != CB_OK) {
        challenge(ctx, res, 401, presented ? "invalid_token" : NULL, scope, presented ? "invalid token\n" : "unauthorized\n");
        return false;
    }
    if (!cb_oauth_scope_has_all(u.scope, scope)) {
        challenge(ctx, res, 403, "insufficient_scope", scope, "insufficient scope\n");
        return false;
    }
    if (who) *who = u;
    return true;
}
