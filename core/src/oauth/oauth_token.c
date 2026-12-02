// oauth_token.c - POST /token and POST /revoke (oauth_http.h).
//
// Both read an application/x-www-form-urlencoded body (oauth/form.h), take the address's CB_LIMIT_TOKEN_IP bucket
// first, and authenticate the client the same way (authenticate below). Every answer is JSON (or empty, for a
// revocation) with Cache-Control: no-store and Pragma: no-cache, and Access-Control-Allow-Origin: *, as the
// metadata documents have it: a browser-based client reads them without a preflight's help.
//
// CLIENT AUTHENTICATION (RFC 6749 2.3):
//   - a client registered with the method `none` is known by its client_id alone (PKCE carries the proof); a secret
//     it presents is ignored;
//   - a confidential client presents its secret either as HTTP Basic (client_secret_basic: the id and the secret
//     each form-urlencoded, RFC 6749 2.3.1) or as a client_secret parameter (client_secret_post). EITHER IS ACCEPTED
//     for either registered method: how a custom connector sends a pasted secret is unconfirmed, and the secret is
//     the same one;
//   - the secret is compared as its SHA-256 in constant time, and an unknown client id costs the same hash and
//     compare, so the time does not say whether the id exists;
//   - a failure is 401 invalid_client, with `WWW-Authenticate: Basic realm="oauth"` when Basic was used; a body
//     client_id that differs from the Basic one is invalid_request.
#include "oauth/oauth.h"
#include "oauth/oauth_internal.h"
#include "oauth/form.h"
#include "oauth/pkce.h"

#include "auth/auth.h"
#include "b64/b64.h"
#include "core_json.h"
#include "rate_limits.h"
#include "util/err.h"
#include "util/log.h"

#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

// ---- the answer ---------------------------------------------------------------------------------------

// What every answer of these routes carries beside its body.
static void finish(cb_http_res *res) {
    cb_res_header(res, "Cache-Control", "no-store");
    cb_res_header(res, "Pragma", "no-cache");
    if (!cb_res_has_header(res, "Access-Control-Allow-Origin")) cb_res_header(res, "Access-Control-Allow-Origin", "*");
}

static void refuse(cb_http_res *res, int status, const char *error, const char *desc) {
    cb_oauth_error(res, status, error, desc);
    finish(res);
}

static void failed(cb_http_res *res, int rc) {
    cb_oauth_server_failed(res, rc);
    finish(res);
}

static bool is_form(const cb_http_req *req) {
    const char *ct = cb_http_header_get(req, "content-type");
    static const char F[] = "application/x-www-form-urlencoded";
    if (!ct || strncasecmp(ct, F, sizeof F - 1) != 0) return false;
    ct += sizeof F - 1;
    while (*ct == ' ' || *ct == '\t') ct++;
    return *ct == 0 || *ct == ';';
}

// The address's bucket first, whatever the body is. false with the 429 answered.
static bool limited(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    char ip[96];
    int retry = 0;
    cb_viewer_key(ctx, req, ip, sizeof ip);
    if (cb_limit_take(CB_LIMIT_TOKEN_IP, ip, cb_auth_now(), &retry)) return false;
    CB_INFO("oauth", "rate limit %s: %s", cb_limit_rules[CB_LIMIT_TOKEN_IP].name, ip);
    refuse(res, 429, "temporarily_unavailable", "too many requests from this address");
    char s[16];
    snprintf(s, sizeof s, "%d", retry < 1 ? 1 : retry);
    cb_res_header(res, "Retry-After", s);
    return true;
}

// ---- the client ---------------------------------------------------------------------------------------

typedef struct {
    bool basic;           // the pair came in the Authorization header
    char id[128];         // from the Basic pair
    char secret[256];     // from the Basic pair
} basic_pair;

// Reads `Authorization: Basic <base64 of id:secret>`. 0 when there is no Basic header, 1 when it is read into *b,
// -1 when it is one but cannot be read (RFC 6749 2.3.1: each half is form-urlencoded before it is joined).
static int read_basic(const cb_http_req *req, basic_pair *b) {
    memset(b, 0, sizeof *b);
    const char *h = cb_http_header_get(req, "authorization");
    if (!h || strncasecmp(h, "Basic ", 6) != 0) return 0;
    h += 6;
    while (*h == ' ') h++;
    uint8_t raw[600];
    int n = b64_decode(h, strlen(h), raw, sizeof raw - 1);
    int rc = -1;
    if (n >= 0) {
        raw[n] = 0;
        char *colon = memchr(raw, ':', (size_t)n);
        if (colon &&
            cb_url_decode((const char *)raw, (size_t)(colon - (char *)raw), b->id, sizeof b->id, true) >= 0 &&
            cb_url_decode(colon + 1, (size_t)n - (size_t)(colon + 1 - (char *)raw), b->secret, sizeof b->secret, true) >= 0) {
            b->basic = true;
            rc = 1;
        }
    }
    // One exit: the decoded pair (raw, and a half-read id and secret in *b on a failure) is cleansed.
    OPENSSL_cleanse(raw, sizeof raw);
    if (rc < 0) OPENSSL_cleanse(b, sizeof *b);
    return rc;
}

static const char NO_CLIENT[65] = "0000000000000000000000000000000000000000000000000000000000000000";

// invalid_client (401), with the Basic challenge when the client used Basic.
static void invalid_client(cb_http_res *res, bool basic) {
    refuse(res, 401, "invalid_client", "client authentication failed");
    if (basic) cb_res_header(res, "WWW-Authenticate", "Basic realm=\"oauth\"");
}

// Authenticates the client of the request (above): true with *row filled, or false with the answer written.
static bool authenticate(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res, const cb_oauth_params *p, cb_oauth_client_row *row) {
    basic_pair bp;
    int br = read_basic(req, &bp);
    if (br < 0) { invalid_client(res, true); return false; }
    const char *id = br ? bp.id : p->client_id;
    if (br && p->client_id[0] && strcmp(p->client_id, bp.id) != 0) {
        refuse(res, 400, "invalid_request", "client_id differs from the one in the Authorization header");
        OPENSSL_cleanse(&bp, sizeof bp);
        return false;
    }
    if (!id[0]) {
        refuse(res, 400, "invalid_request", "client_id is required");
        OPENSSL_cleanse(&bp, sizeof bp);
        return false;
    }
    const char *secret = br ? bp.secret : p->client_secret;
    int rc = cb_oauth_client_find(ctx, id, row);
    bool ok = false;
    if (rc == CB_OK) {
        if (row->auth_method == 0) ok = true;   // a public client: the id, and PKCE at the grant
        else {
            char h[65];
            cb_oauth_sha256_hex(secret, h);
            ok = strlen(row->secret_hash) == 64 && CRYPTO_memcmp(h, row->secret_hash, 64) == 0;
        }
    } else if (rc == CB_E_NOT_FOUND || rc == CB_E_INVALID) {
        // An unknown id costs the hash and the compare a known one does.
        char h[65];
        cb_oauth_sha256_hex(secret, h);
        (void)CRYPTO_memcmp(h, NO_CLIENT, 64);
    } else {
        failed(res, rc);
        OPENSSL_cleanse(&bp, sizeof bp);
        return false;
    }
    bool basic = br > 0;
    OPENSSL_cleanse(&bp, sizeof bp);
    if (!ok) {
        CB_INFO("oauth", "oauth token: client authentication failed for %s", rc == CB_OK ? row->client_id : "an unknown client");
        invalid_client(res, basic);
        return false;
    }
    return true;
}

// ---- POST /token --------------------------------------------------------------------------------------

// `scope` with offline_access dropped (a refresh token is always issued), into out; false when it does not fit.
static bool without_offline(const char *scope, char *out, size_t cap) {
    size_t at = 0;
    out[0] = 0;
    for (const char *p = scope; *p;) {
        while (*p == ' ') p++;
        size_t n = strcspn(p, " ");
        if (n == 0) break;
        if (!(n == 14 && memcmp(p, "offline_access", 14) == 0)) {
            if (at + n + 2 > cap) return false;
            if (at) out[at++] = ' ';
            memcpy(out + at, p, n);
            at += n;
            out[at] = 0;
        }
        p += n;
    }
    return true;
}

static void send_tokens(cb_http_res *res, const cb_session *s) {
    cb_buf b;
    cb_buf_init(&b);
    if (cb_js_oauth_token(&b, s->access_token, s->expires_in, s->refresh_token, s->user.scope) != CB_OK) failed(res, CB_E_NOMEM);
    else {
        cb_oauth_send_json(res, 200, &b);
        finish(res);
    }
    OPENSSL_cleanse(b.p, b.len);   // it holds both tokens
    cb_buf_free(&b);
}

// The client is in use: its retention moves on, so a client that is used never expires.
static void touch_client(cb_ctx *ctx, const cb_oauth_client_row *client) {
    int rc = CB_STORE_CALL(ctx->store, oauth_client_touch, client->client_id, cb_auth_now() + CB_OAUTH_CLIENT_KEEP_MS);
    if (rc != CB_OK) CB_WARN("oauth", "oauth token: client %s: its retention was not extended: %s", client->client_id, cb_strerror(rc));
}

static void grant_code(cb_ctx *ctx, cb_http_res *res, const cb_oauth_params *p, const cb_oauth_client_row *client) {
    if (!p->code[0] || !p->redirect_uri[0] || !p->code_verifier[0]) {
        refuse(res, 400, "invalid_request", "code, redirect_uri and code_verifier are required");
        return;
    }
    if (!cb_pkce_verifier_valid(p->code_verifier)) {
        refuse(res, 400, "invalid_grant", "the code_verifier is not valid");
        return;
    }
    char hash[65];
    cb_oauth_sha256_hex(p->code, hash);
    // The take is atomic and spends the code: a code is single use whatever happens next (RFC 6749 4.1.2).
    cb_oauth_code_row c;
    int rc = CB_STORE_CALL(ctx->store, oauth_code_take, hash, cb_auth_now(), &c);
    if (rc == CB_E_NOT_FOUND) { refuse(res, 400, "invalid_grant", "the code is not valid"); return; }
    if (rc != CB_OK) { failed(res, rc); return; }
    if (c.used) {
        // SECOND USE: the code was spent already. Whoever holds the session it made is not to be trusted with it.
        CB_WARN("oauth", "oauth code used twice: client %s", c.client_id);
        if (c.session_id[0]) {
            int rv = cb_auth_oauth_revoke_session(ctx->auth, c.session_id, c.user_id);
            if (rv != CB_OK) CB_ERROR("oauth", "oauth code used twice: client %s: the session was not revoked: %s", c.client_id, cb_strerror(rv));
        }
        refuse(res, 400, "invalid_grant", "the code is not valid");
        return;
    }
    // The cheap checks first: a code that is late, or was made for another client or redirect, never reaches the compare.
    if (cb_auth_now() >= c.valid_until) { refuse(res, 400, "invalid_grant", "the code has expired"); return; }
    if (strcmp(c.client_id, client->client_id) != 0) {
        CB_WARN("oauth", "oauth code presented by client %s, issued to %s", client->client_id, c.client_id);
        refuse(res, 400, "invalid_grant", "the code was not issued to this client");
        return;
    }
    if (strcmp(c.redirect_uri, p->redirect_uri) != 0) { refuse(res, 400, "invalid_grant", "redirect_uri differs from the authorization request's"); return; }
    if (cb_oauth_params_has(p, CB_OP_RESOURCE) && (!cb_oauth_resource_matches(ctx, p->resource) || !cb_oauth_resource_matches(ctx, c.resource))) {
        refuse(res, 400, "invalid_target", "the resource differs from the authorization request's");
        return;
    }
    if (!cb_pkce_check_s256(p->code_verifier, c.challenge)) { refuse(res, 400, "invalid_grant", "the code_verifier does not match"); return; }
    cb_user_row u;
    rc = cb_auth_user_row(ctx->auth, c.user_id, &u);
    if (rc == CB_E_NOT_FOUND) { refuse(res, 400, "invalid_grant", "the account is gone"); return; }
    if (rc != CB_OK) { failed(res, rc); return; }
    cb_session s;
    rc = cb_auth_oauth_begin(ctx->auth, &u, client->client_id, c.resource, c.scope, &s);
    if (rc != CB_OK) { failed(res, rc); return; }
    rc = CB_STORE_CALL(ctx->store, oauth_code_bind, hash, s.user.session_id);
    if (rc != CB_OK) CB_WARN("oauth", "oauth token: client %s: the code's session was not recorded: %s", client->client_id, cb_strerror(rc));
    CB_INFO("oauth", "oauth token: client %s: code exchanged", client->client_id);
    touch_client(ctx, client);
    send_tokens(res, &s);
    OPENSSL_cleanse(&s, sizeof s);
}

static void grant_refresh(cb_ctx *ctx, cb_http_res *res, const cb_oauth_params *p, const cb_oauth_client_row *client) {
    if (!p->refresh_token[0]) { refuse(res, 400, "invalid_request", "refresh_token is required"); return; }
    char resource[256], scope[256];
    const char *res_arg = NULL, *scope_arg = NULL;
    if (cb_oauth_params_has(p, CB_OP_RESOURCE)) {
        // The grant holds this server's resource in its canonical form, which is what is asked for.
        if (!cb_oauth_resource_matches(ctx, p->resource) || !cb_oauth_resource(ctx, resource, sizeof resource)) {
            refuse(res, 400, "invalid_target", "the resource is not this server's");
            return;
        }
        res_arg = resource;
    }
    if (p->scope[0]) {
        if (!without_offline(p->scope, scope, sizeof scope)) { refuse(res, 400, "invalid_scope", "the scope is too long"); return; }
        if (scope[0]) scope_arg = scope;
    }
    cb_session s;
    int rc = cb_auth_oauth_refresh(ctx->auth, p->refresh_token, client->client_id, res_arg, scope_arg, &s);
    switch (rc) {
    case CB_OK:
        CB_INFO("oauth", "oauth token: client %s: refreshed", client->client_id);
        touch_client(ctx, client);
        send_tokens(res, &s);
        OPENSSL_cleanse(&s, sizeof s);
        return;
    // A dead or reused token is invalid_grant: a client that gets it asks the person to sign in again.
    case CB_AUTH_E_BAD_REFRESH:
    case CB_AUTH_E_REFRESH_USED:
        CB_INFO("oauth", "oauth token: client %s: refresh token refused", client->client_id);
        refuse(res, 400, "invalid_grant", "the refresh token is not valid");
        return;
    case CB_AUTH_E_BAD_SCOPE: refuse(res, 400, "invalid_scope", "the scope was not granted"); return;
    case CB_AUTH_E_BAD_RESOURCE: refuse(res, 400, "invalid_target", "the resource differs from the grant's"); return;
    default: failed(res, rc); return;
    }
}

void cb_oauth_h_token(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    if (limited(ctx, req, res)) return;
    if (!ctx->store || !ctx->auth || !ctx->cfg) { failed(res, CB_E_STATE); return; }
    if (!is_form(req)) { refuse(res, 400, "invalid_request", "the content type must be application/x-www-form-urlencoded"); return; }
    cb_oauth_params *p = calloc(1, sizeof *p);
    if (!p) { failed(res, CB_E_NOMEM); return; }
    cb_oauth_client_row *client = calloc(1, sizeof *client);
    if (!client) { free(p); failed(res, CB_E_NOMEM); return; }
    if (cb_oauth_params_parse((const char *)req->body, req->body_len, p) != CB_OK) {
        refuse(res, 400, "invalid_request", "the body is not a valid form (a repeated parameter, a bad escape or a value too long)");
    } else if (authenticate(ctx, req, res, p, client)) {
        const char *g = p->grant_type;
        if (!g[0]) refuse(res, 400, "invalid_request", "grant_type is required");
        else if (strcmp(g, "authorization_code") == 0) grant_code(ctx, res, p, client);
        else if (strcmp(g, "refresh_token") == 0) {
            if (!client->refresh_token) refuse(res, 400, "unauthorized_client", "this client is not registered for the refresh_token grant");
            else grant_refresh(ctx, res, p, client);
        } else refuse(res, 400, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token");
    }
    cb_oauth_params_clear(p);
    free(p);
    free(client);
}

// ---- POST /revoke -------------------------------------------------------------------------------------

void cb_oauth_h_revoke(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    if (limited(ctx, req, res)) return;
    if (!ctx->store || !ctx->auth || !ctx->cfg) { failed(res, CB_E_STATE); return; }
    if (!is_form(req)) { refuse(res, 400, "invalid_request", "the content type must be application/x-www-form-urlencoded"); return; }
    cb_oauth_params *p = calloc(1, sizeof *p);
    if (!p) { failed(res, CB_E_NOMEM); return; }
    cb_oauth_client_row *client = calloc(1, sizeof *client);
    if (!client) { free(p); failed(res, CB_E_NOMEM); return; }
    if (cb_oauth_params_parse((const char *)req->body, req->body_len, p) != CB_OK) {
        refuse(res, 400, "invalid_request", "the body is not a valid form (a repeated parameter, a bad escape or a value too long)");
    } else if (authenticate(ctx, req, res, p, client)) {
        if (!p->token[0]) refuse(res, 400, "invalid_request", "token is required");
        else {
            // token_type_hint is a hint: it is not read, and a bad one is no error (RFC 7009 2.1). A token of another
            // client, an unknown one and a dead one are answered as a revoked one is, so the answer tells nothing.
            int rc = cb_auth_oauth_revoke_token(ctx->auth, p->token, client->client_id);
            if (rc != CB_OK) failed(res, rc);
            else {
                CB_INFO("oauth", "oauth revoke: client %s", client->client_id);
                cb_res_status(res, 200);
                finish(res);
            }
        }
    }
    cb_oauth_params_clear(p);
    free(p);
    free(client);
}
