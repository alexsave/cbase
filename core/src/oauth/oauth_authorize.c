// oauth_authorize.c - GET and POST /authorize (oauth_http.h): the authorization request, the login page, the
// consent page and the authorization code.
//
// THE ORDER OF CHECKS (RFC 6749 4.1.2.1), the same for the GET and for every POST step, because a POST's hidden
// fields are as untrusted as a query string:
//   (a) client_id names a registered client, else an ERROR PAGE (400);
//   (b) redirect_uri is byte-equal to one of that client's registered URIs, else an ERROR PAGE (400);
//   from here every refusal is a redirect to that URI (error, error_description, state, iss), never a page:
//   response_type, the PKCE challenge and method, the scope, the resource, the state.
// A POST then takes the address's login bucket, and each step its own checks (oauth_http.h).
//
// NOTHING IS KEPT BETWEEN THE STEPS: the signed tokens (oauth.h cb_oauth_form_token) bind the login form to the
// request and the consent form to the request and the account that just proved its password.
//
// Every response here carries the page headers (oauth_pages.h cb_page_send), a redirect included. No log line
// holds a code, a password or the redirect URI's query: client ids and outcomes only.
#include "oauth/oauth.h"
#include "oauth/oauth_internal.h"
#include "oauth/oauth_pages.h"
#include "oauth/form.h"
#include "oauth/pkce.h"
#include "oauth/redirect.h"

#include "auth/auth.h"
#include "auth/auth_http.h"
#include "auth/names.h"
#include "b64/b64.h"
#include "cbase/app.h"
#include "cbase/auth_wire.h"
#include "rate_limits.h"
#include "util/err.h"
#include "util/log.h"
#include "util/uuid.h"

#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define CODE_RAW       32                    // bytes of a code: 43 base64url characters
#define CODE_KEEP_MS   (10LL * 60 * 1000)    // a code's row outlives its life by this much, so a second use is seen

// ---- the request, validated -------------------------------------------------------------------------

typedef struct {
    cb_oauth_params     p;
    cb_oauth_client_row client;
    char                scope[256];      // the scope asked with the defaults applied: what the forms carry
    char                resource[256];   // the resource, canonical
    char                issuer[600];
    char                authorize_url[640];   // the forms' action (oauth.h cb_oauth_endpoint_url)
    bool                echo_state;      // state was sent and is printable ASCII: it goes back in a redirect
} azq;

typedef enum { AZ_OK = 0, AZ_PAGE, AZ_REDIRECT, AZ_SERVER } az_result;

typedef struct {
    int         status;            // AZ_PAGE: the page's status
    const char *heading, *text;    // AZ_PAGE
    const char *error, *desc;      // AZ_REDIRECT: RFC 6749 4.1.2.1's error and a fixed sentence
    int         rc;                // AZ_SERVER: the failure
} az_fail;

static az_result fail_page(az_fail *f, int status, const char *heading, const char *text) {
    f->status = status;
    f->heading = heading;
    f->text = text;
    return AZ_PAGE;
}

static az_result fail_redirect(az_fail *f, const char *error, const char *desc) {
    f->error = error;
    f->desc = desc;
    return AZ_REDIRECT;
}

static const char BAD_LINK_HEAD[] = "This link does not work";
static const char BAD_LINK_TEXT[] = "The sign-in request is not valid. Go back to the application and start again.";

static bool printable(const char *s) {
    for (; *s; s++)
        if ((unsigned char)*s < 0x20 || (unsigned char)*s > 0x7e) return false;
    return true;
}

// Is `tok` (n bytes) one of the scopes this server grants?
static bool scope_granted(const cb_ctx *ctx, const char *tok, size_t n) {
    char t[256];
    if (n == 0 || n >= sizeof t) return false;
    memcpy(t, tok, n);
    t[n] = 0;
    return cb_oauth_scope_has_all(ctx->cfg->oauth_scopes, t);
}

// The scope asked: tokens split on spaces, "offline_access" dropped (a refresh token is always issued), each of the
// rest one this server grants, repeats dropped; nothing left is every scope this server grants. false for a token it
// does not grant.
static bool effective_scope(const cb_ctx *ctx, const char *asked, char *out, size_t cap) {
    size_t at = 0;
    out[0] = 0;
    for (const char *p = asked; *p;) {
        while (*p == ' ') p++;
        size_t n = strcspn(p, " ");
        if (n == 0) break;
        if (!(n == 14 && memcmp(p, "offline_access", 14) == 0)) {
            if (!scope_granted(ctx, p, n)) return false;
            char t[256];
            memcpy(t, p, n);
            t[n] = 0;
            if (!cb_oauth_scope_has_all(out, t)) {   // a repeat adds nothing
                if (at + n + 2 > cap) return false;
                if (at) out[at++] = ' ';
                memcpy(out + at, p, n);
                at += n;
                out[at] = 0;
            }
        }
        p += n;
    }
    if (at == 0) {
        if (cb_strlcpy(out, ctx->cfg->oauth_scopes, cap) >= cap) return false;
    }
    return true;
}

static az_result validate(cb_ctx *ctx, azq *a, az_fail *f) {
    memset(f, 0, sizeof *f);
    const cb_oauth_params *p = &a->p;
    if (!ctx->store || !ctx->cfg || !ctx->auth) { f->rc = CB_E_STATE; return AZ_SERVER; }
    if (!cb_oauth_issuer(ctx, a->issuer, sizeof a->issuer) ||
        !cb_oauth_endpoint_url(ctx, CB_OAUTH_EP_AUTHORIZE, a->authorize_url, sizeof a->authorize_url)) {
        CB_ERROR("oauth", "authorize: CBASE_PUBLIC_URL is empty or too long");
        f->rc = CB_E_STATE;
        return AZ_SERVER;
    }
    // (a) the client
    if (!p->client_id[0]) return fail_page(f, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);
    int rc = cb_oauth_client_find(ctx, p->client_id, &a->client);
    if (rc == CB_E_NOT_FOUND || rc == CB_E_INVALID) return fail_page(f, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);
    if (rc != CB_OK) { f->rc = rc; return AZ_SERVER; }
    // (b) the redirect URI
    bool registered = false;
    for (int i = 0; i < a->client.n_redirects && i < CB_OAUTH_REDIRECTS_MAX; i++)
        if (cb_redirect_equal(a->client.redirect_uris[i], p->redirect_uri)) registered = true;
    if (!registered) return fail_page(f, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);
    // From here a refusal is a redirect.
    a->echo_state = p->state[0] && printable(p->state);
    if (strcmp(p->response_type, "code") != 0)
        return fail_redirect(f, "unsupported_response_type", "Only response_type=code is supported.");
    if (strcmp(p->code_challenge_method, "S256") != 0)
        return fail_redirect(f, "invalid_request", "code_challenge_method must be S256.");
    if (!cb_pkce_challenge_valid(p->code_challenge))
        return fail_redirect(f, "invalid_request", "A valid S256 code_challenge is required.");
    if (!effective_scope(ctx, p->scope, a->scope, sizeof a->scope))
        return fail_redirect(f, "invalid_scope", "A requested scope is not one this server grants.");
    // The resource: when given, this server's (any accepted spelling, kept in the canonical one); when not, this
    // server's, so a client that sends none still gets a token for it.
    if (cb_oauth_params_has(p, CB_OP_RESOURCE) && !cb_oauth_resource_matches(ctx, p->resource))
        return fail_redirect(f, "invalid_target", "The resource is not this server's.");
    if (!cb_oauth_resource(ctx, a->resource, sizeof a->resource)) { f->rc = CB_E_STATE; return AZ_SERVER; }
    if (p->state[0] && !a->echo_state) return fail_redirect(f, "invalid_request", "The state is not printable ASCII.");
    return AZ_OK;
}

// ---- answers ----------------------------------------------------------------------------------------

static void send_error_page(cb_http_res *res, int status, const char *heading, const char *text) {
    cb_buf b;
    cb_buf_init(&b);
    cb_page_error(&b, heading, text);
    cb_page_send(res, status, &b);
    cb_buf_free(&b);
}

// A failure of the server itself, as a page.
static void send_server_page(cb_http_res *res, int rc) {
    if (rc == CB_E_BUSY) {
        send_error_page(res, 503, "Try again in a moment", "The server is busy. Reload this page in a few seconds.");
        cb_res_header(res, "Retry-After", "1");
    } else if (rc == CB_E_STATE || rc == CB_E_NOTIMPL) {
        send_error_page(res, 503, "Not available", "Sign-in is not available on this server right now.");
    } else {
        CB_ERROR("oauth", "authorize failed: %s", cb_strerror(rc));
        send_error_page(res, 500, "Something went wrong", "The server could not finish this request. Try again later.");
    }
}

// RFC 3986: everything but the unreserved characters is written %XX.
static void pct(cb_buf *b, const char *s) {
    static const char HEX[] = "0123456789ABCDEF";
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~')
            cb_buf_putc(b, (char)c);
        else {
            cb_buf_putc(b, '%');
            cb_buf_putc(b, HEX[c >> 4]);
            cb_buf_putc(b, HEX[c & 15]);
        }
    }
}

// One parameter of the redirect's query, after '?' for the first when the URI had no query, else '&'.
static void query_param(cb_buf *b, bool *first, const char *name, const char *value) {
    cb_buf_putc(b, *first ? '?' : '&');
    *first = false;
    cb_buf_puts(b, name);
    cb_buf_putc(b, '=');
    pct(b, value);
}

// 302 to the validated redirect URI with the answer: an error and its sentence, or a code; the state when sent;
// iss (RFC 9207) always. A registered URI that has a query already gets '&'.
static void redirect_to(cb_http_res *res, const azq *a, const char *error, const char *desc, const char *code) {
    cb_buf loc;
    cb_buf_init(&loc);
    cb_buf_puts(&loc, a->p.redirect_uri);
    bool first = strchr(a->p.redirect_uri, '?') == NULL;
    if (error) {
        query_param(&loc, &first, "error", error);
        query_param(&loc, &first, "error_description", desc);
    }
    if (code) query_param(&loc, &first, "code", code);
    if (a->echo_state) query_param(&loc, &first, "state", a->p.state);
    query_param(&loc, &first, "iss", a->issuer);
    cb_buf none;
    cb_buf_init(&none);
    cb_page_send(res, 302, &none);
    cb_res_header(res, "Location", cb_buf_cstr(&loc));
    cb_buf_free(&none);
    cb_buf_free(&loc);
}

// Answers what validate refused. true when it did, and the request goes no further.
static bool answer_failure(cb_http_res *res, const azq *a, az_result r, const az_fail *f) {
    switch (r) {
    case AZ_OK: return false;
    case AZ_PAGE: send_error_page(res, f->status, f->heading, f->text); break;
    case AZ_REDIRECT:
        CB_INFO("oauth", "oauth authorize: client %s: refused: %s", a->client.client_id, f->error);
        redirect_to(res, a, f->error, f->desc, NULL);
        break;
    case AZ_SERVER: send_server_page(res, f->rc); break;
    }
    return true;
}

// ---- the pages --------------------------------------------------------------------------------------

static void bind_of(const azq *a, uint8_t out[32]) {
    cb_oauth_form_bind(a->p.client_id, a->p.redirect_uri, a->p.code_challenge, a->resource, a->scope, a->p.state, out);
}

static int64_t now_s(void) { return cb_auth_now() / 1000; }

static void fill_view(const azq *a, const char *csrf, cb_page_view *v) {
    memset(v, 0, sizeof *v);
    v->client_id = a->p.client_id;
    v->redirect_uri = a->p.redirect_uri;
    v->code_challenge = a->p.code_challenge;
    v->resource = a->resource;
    v->scope = a->scope;
    v->state = a->p.state;
    v->authorize_url = a->authorize_url;
    v->csrf = csrf;
    v->client_name = a->client.name;
}

// The login page with `status`; `error` is its visible line (NULL: none); retry_s > 0 adds Retry-After.
static void render_login(const cb_ctx *ctx, const azq *a, cb_http_res *res, int status, const char *error, int retry_s) {
    uint8_t bind[32];
    char csrf[CB_OAUTH_FORM_TOKEN_MAX];
    bind_of(a, bind);
    if (!cb_oauth_form_token(ctx, CB_OAUTH_FORM_LOGIN, bind, "", now_s() + CB_OAUTH_FORM_LOGIN_S, csrf, sizeof csrf)) {
        CB_ERROR("oauth", "authorize: no form token can be made (CBASE_JWT_SECRET is empty)");
        send_server_page(res, CB_E_STATE);
        return;
    }
    cb_page_view v;
    fill_view(a, csrf, &v);
    v.error = error;
    v.offer_signup = ctx->cfg->oauth_allow_signup && ctx->app && ctx->app->account_domain && ctx->app->account_domain[0];
    cb_buf b;
    cb_buf_init(&b);
    cb_page_login(&b, &v);
    // The login's POST can end in the redirect to the client (a consent given before): form-action names it.
    cb_page_send_to(res, status, &b, a->p.redirect_uri);
    cb_buf_free(&b);
    if (retry_s > 0) {
        char s[16];
        snprintf(s, sizeof s, "%d", retry_s);
        cb_res_header(res, "Retry-After", s);
    }
}

static void render_consent(const cb_ctx *ctx, const azq *a, cb_http_res *res, const cb_user_row *u) {
    uint8_t bind[32];
    char csrf[CB_OAUTH_FORM_TOKEN_MAX], host[256];
    bind_of(a, bind);
    cb_redirect rd;
    if (!cb_oauth_form_token(ctx, CB_OAUTH_FORM_CONSENT, bind, u->id, now_s() + CB_OAUTH_FORM_CONSENT_S, csrf, sizeof csrf)) {
        send_server_page(res, CB_E_STATE);
        return;
    }
    cb_page_view v;
    fill_view(a, csrf, &v);
    // The redirect URI was matched against the client's registered ones, which parsed when registered.
    if (!cb_redirect_host(a->p.redirect_uri, host, sizeof host) || !cb_redirect_parse(a->p.redirect_uri, &rd)) {
        send_error_page(res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);
        return;
    }
    v.redirect_host = host;
    v.localhost = rd.loopback;
    v.username = u->username;
    v.user_id = u->id;
    cb_buf b;
    cb_buf_init(&b);
    cb_page_consent(&b, &v);
    // Allow and Deny both end in the redirect to the client: form-action names it.
    cb_page_send_to(res, 200, &b, a->p.redirect_uri);
    cb_buf_free(&b);
}

// ---- GET ----------------------------------------------------------------------------------------------

void cb_oauth_h_authorize_get(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    azq *a = calloc(1, sizeof *a);
    if (!a) { send_server_page(res, CB_E_NOMEM); return; }
    const char *q = req->query ? req->query : "";
    az_fail f;
    if (cb_oauth_params_parse(q, strlen(q), &a->p) != CB_OK) send_error_page(res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);
    else if (!answer_failure(res, a, validate(ctx, a, &f), &f)) render_login(ctx, a, res, 200, NULL, 0);
    cb_oauth_params_clear(&a->p);
    free(a);
}

// ---- POST ---------------------------------------------------------------------------------------------

static const char ERR_LOGIN[] = "Wrong username or password";
static const char ERR_MANY[] = "Too many attempts, try again later";

static bool is_form(const cb_http_req *req) {
    const char *ct = cb_http_header_get(req, "content-type");
    static const char F[] = "application/x-www-form-urlencoded";
    if (!ct || strncasecmp(ct, F, sizeof F - 1) != 0) return false;
    ct += sizeof F - 1;
    while (*ct == ' ' || *ct == '\t') ct++;
    return *ct == 0 || *ct == ';';
}

// The name a username field names (cb_name_case) and the email it derives, as h_credentials does. 0, -1 for text
// that is no name, -2 when the app has no account domain.
static int account_of(const cb_ctx *ctx, const char *username, char *canon, size_t cap, char email[CB_EMAIL_MAX + 1]) {
    const char *domain = ctx->app ? ctx->app->account_domain : NULL;
    if (!domain || !domain[0]) return -2;
    int cn = cb_name_case(username, strlen(username), canon, cap);
    if (cn <= 0 || cn > CBW_NAME_MAX) return -1;
    if (cb_auth_name_email(domain, canon, (size_t)cn, email) < 0) return -2;
    return 0;
}

// One from `kind`'s bucket for `key`, or false with the retry seconds.
static bool within(cb_limit_kind kind, const char *key, int *retry) {
    if (cb_limit_take(kind, key, cb_auth_now(), retry)) return true;
    CB_INFO("oauth", "rate limit %s: %s", cb_limit_rules[kind].name, key);
    return false;
}

static void expired_page(cb_http_res *res) {
    send_error_page(res, 403, "Please try again", "This form expired, go back and try again.");
}

// The account is signed in (its password checked, or it was just made): the consent page.
static void step_login(cb_ctx *ctx, azq *a, cb_http_res *res, const char *ip, bool signup) {
    int retry = 0;
    const cb_oauth_params *p = &a->p;
    uint8_t bind[32];
    bind_of(a, bind);
    if (!cb_oauth_form_verify(ctx, CB_OAUTH_FORM_LOGIN, p->csrf, bind, "", now_s())) {
        CB_INFO("oauth", "oauth login: client %s: form token refused", a->client.client_id);
        expired_page(res);
        return;
    }
    char canon[CBW_NAME_MAX * 2 + 8], email[CB_EMAIL_MAX + 1] = "";
    int named = account_of(ctx, p->username, canon, sizeof canon, email);
    if (named == -2) { send_server_page(res, CB_E_STATE); return; }
    cb_user_row row;
    int rc;
    if (signup) {
        if (!within(CB_LIMIT_SIGNUP_IP, ip, &retry) || !within(CB_LIMIT_SIGNUP_ALL, "*", &retry)) {
            render_login(ctx, a, res, 429, ERR_MANY, retry);
            return;
        }
        cb_session s;
        rc = named == 0 ? cb_auth_signup(ctx->auth, email, p->password, canon, &s) : CB_AUTH_E_BAD_USERNAME;
        if (rc == CB_OK) {
            // The account is made; its first-party session is not wanted here (the person has consented to nothing yet).
            rc = cb_auth_user_row(ctx->auth, s.user.id, &row);
            cb_auth_logout(ctx->auth, &s.user, CB_LOGOUT_LOCAL);
        }
        OPENSSL_cleanse(&s, sizeof s);
        const char *msg = NULL;
        int status = 400;
        switch (rc) {
        case CB_OK: break;
        case CB_AUTH_E_EXISTS: msg = "That username is taken"; status = 409; break;
        case CB_AUTH_E_WEAK_PASSWORD: msg = "Choose a stronger password: at least 8 characters, and not a common one"; break;
        case CB_AUTH_E_LONG_PASSWORD: msg = "That password is too long"; break;
        case CB_AUTH_E_BAD_USERNAME:
        case CB_AUTH_E_BAD_EMAIL: msg = "That username cannot be used"; break;
        case CB_AUTH_E_TOO_MANY: msg = ERR_MANY; status = 429; break;
        default: send_server_page(res, rc); return;
        }
        if (msg) {
            CB_INFO("oauth", "oauth signup: client %s: refused", a->client.client_id);
            render_login(ctx, a, res, status, msg, 0);
            return;
        }
        CB_INFO("oauth", "oauth signup: client %s: account made", a->client.client_id);
    } else {
        if (named == 0 && (!within(CB_LIMIT_SIGNIN_IP, ip, &retry) || !within(CB_LIMIT_SIGNIN_NAME, email, &retry))) {
            render_login(ctx, a, res, 429, ERR_MANY, retry);
            return;
        }
        // A name that is none costs nothing to answer: the same page as a wrong password.
        rc = named == 0 ? cb_auth_check_password(ctx->auth, email, p->password, &row) : CB_AUTH_E_BAD_LOGIN;
        if (rc == CB_AUTH_E_BAD_LOGIN) {
            CB_INFO("oauth", "oauth login: client %s: refused", a->client.client_id);
            render_login(ctx, a, res, 401, ERR_LOGIN, 0);
            return;
        }
        if (rc == CB_AUTH_E_TOO_MANY) {
            CB_INFO("oauth", "oauth login: client %s: account locked", a->client.client_id);
            render_login(ctx, a, res, 429, ERR_MANY, 0);
            return;
        }
        if (rc != CB_OK) { send_server_page(res, rc); return; }
        CB_INFO("oauth", "oauth login: client %s: password accepted", a->client.client_id);
    }
    render_consent(ctx, a, res, &row);
}

// The person's answer: deny is a redirect with access_denied; allow makes the code and redirects with it.
static void step_consent(cb_ctx *ctx, azq *a, cb_http_res *res) {
    const cb_oauth_params *p = &a->p;
    uint8_t bind[32];
    bind_of(a, bind);
    cb_user_row u;
    if (!p->user[0] || !cb_oauth_form_verify(ctx, CB_OAUTH_FORM_CONSENT, p->csrf, bind, p->user, now_s())) {
        CB_INFO("oauth", "oauth consent: client %s: form token refused", a->client.client_id);
        expired_page(res);
        return;
    }
    int rc = cb_auth_user_row(ctx->auth, p->user, &u);
    if (rc == CB_E_NOT_FOUND) { expired_page(res); return; }   // the account is gone since the password was checked
    if (rc != CB_OK) { send_server_page(res, rc); return; }
    if (strcmp(p->decision, "deny") == 0) {
        CB_INFO("oauth", "oauth consent: client %s: denied", a->client.client_id);
        redirect_to(res, a, "access_denied", "The user denied the request.", NULL);
        return;
    }
    if (strcmp(p->decision, "allow") != 0) { send_error_page(res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT); return; }
    uint8_t raw[CODE_RAW];
    char code[64];
    cb_random_bytes(raw, sizeof raw);
    if (b64url_encode(raw, sizeof raw, code, sizeof code) < 0) { OPENSSL_cleanse(raw, sizeof raw); send_server_page(res, CB_E_NOMEM); return; }
    OPENSSL_cleanse(raw, sizeof raw);
    cb_oauth_code_row r;
    memset(&r, 0, sizeof r);
    cb_oauth_sha256_hex(code, r.code_hash);   // only its hash is kept
    cb_strlcpy(r.client_id, a->client.client_id, sizeof r.client_id);
    cb_strlcpy(r.redirect_uri, p->redirect_uri, sizeof r.redirect_uri);
    cb_strlcpy(r.challenge, p->code_challenge, sizeof r.challenge);
    cb_strlcpy(r.resource, a->resource, sizeof r.resource);
    cb_strlcpy(r.scope, a->scope, sizeof r.scope);
    cb_strlcpy(r.user_id, u.id, sizeof r.user_id);
    int64_t now = cb_auth_now();
    int ttl = ctx->cfg->oauth_code_ttl_s > 0 ? ctx->cfg->oauth_code_ttl_s : 60;
    r.created_at = now;
    r.valid_until = now + (int64_t)ttl * 1000;
    r.expires_at = r.valid_until + CODE_KEEP_MS;
    rc = CB_STORE_CALL(ctx->store, oauth_code_put, &r);
    if (rc != CB_OK) { OPENSSL_cleanse(code, sizeof code); send_server_page(res, rc); return; }
    // The client is in use: its retention moves on.
    rc = CB_STORE_CALL(ctx->store, oauth_client_touch, a->client.client_id, now + CB_OAUTH_CLIENT_KEEP_MS);
    if (rc != CB_OK) CB_WARN("oauth", "oauth consent: client %s: its retention was not extended: %s", a->client.client_id, cb_strerror(rc));
    CB_INFO("oauth", "oauth consent: client %s: allowed, code issued", a->client.client_id);
    redirect_to(res, a, NULL, NULL, code);
    OPENSSL_cleanse(code, sizeof code);
}

void cb_oauth_h_authorize_post(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    if (!is_form(req)) {
        send_error_page(res, 415, BAD_LINK_HEAD, "The form could not be read.");
        return;
    }
    azq *a = calloc(1, sizeof *a);
    if (!a) { send_server_page(res, CB_E_NOMEM); return; }
    az_fail f;
    if (cb_oauth_params_parse((const char *)req->body, req->body_len, &a->p) != CB_OK) {
        send_error_page(res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);
        goto out;
    }
    if (answer_failure(res, a, validate(ctx, a, &f), &f)) goto out;
    // The address's login bucket, for every step: it bounds what a script can make this endpoint do.
    char ip[96];
    int retry = 0;
    cb_viewer_key(ctx, req, ip, sizeof ip);
    if (!within(CB_LIMIT_AUTHORIZE_IP, ip, &retry)) {
        render_login(ctx, a, res, 429, ERR_MANY, retry);
        goto out;
    }
    const char *step = a->p.step;
    if (strcmp(step, "login") == 0) step_login(ctx, a, res, ip, false);
    else if (strcmp(step, "signup") == 0 && ctx->cfg->oauth_allow_signup) step_login(ctx, a, res, ip, true);
    else if (strcmp(step, "consent") == 0) step_consent(ctx, a, res);
    else send_error_page(res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);   // no step, an unknown one, or sign-up where it is off
out:
    cb_oauth_params_clear(&a->p);
    free(a);
}
