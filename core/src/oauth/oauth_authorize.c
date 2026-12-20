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
#include "auth/webauthn.h"
#include "b64/b64.h"
#include "cbase/app.h"
#include "cbase/auth_wire.h"
#include "rate_limits.h"
#include "util/err.h"
#include "util/log.h"
#include "util/uuid.h"

#include <openssl/crypto.h>
#include <openssl/sha.h>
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
static const char BAD_LINK_TEXT[] = "The sign-in request is not valid. Go back to the app and connect again.";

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

// A failure of the server itself, as a page.
static void send_server_page(const cb_ctx *ctx, cb_http_res *res, int rc) {
    if (rc == CB_E_BUSY) {
        cb_page_notice(ctx, res, 503, "Try again in a moment", "The server is busy. Reload this page in a few seconds.");
        cb_res_header(res, "Retry-After", "1");
    } else if (rc == CB_E_STATE || rc == CB_E_NOTIMPL) {
        cb_page_notice(ctx, res, 503, "Not available", "Sign-in is not available on this server right now.");
    } else {
        CB_ERROR("oauth", "authorize failed: %s", cb_strerror(rc));
        cb_page_notice(ctx, res, 500, "Something went wrong", "The server could not finish this request. Try again later.");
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
    cb_page_send(res, 302, &none, NULL, 0);
    cb_res_header(res, "Location", cb_buf_cstr(&loc));
    cb_buf_free(&none);
    cb_buf_free(&loc);
}

// Answers what validate refused. true when it did, and the request goes no further.
static bool answer_failure(const cb_ctx *ctx, cb_http_res *res, const azq *a, az_result r, const az_fail *f) {
    switch (r) {
    case AZ_OK: return false;
    case AZ_PAGE: cb_page_notice(ctx, res, f->status, f->heading, f->text); break;
    case AZ_REDIRECT:
        CB_INFO("oauth", "oauth authorize: client %s: refused: %s", a->client.client_id, f->error);
        redirect_to(res, a, f->error, f->desc, NULL);
        break;
    case AZ_SERVER: send_server_page(ctx, res, f->rc); break;
    }
    return true;
}

// ---- the pages --------------------------------------------------------------------------------------

static void bind_of(const azq *a, uint8_t out[32]) {
    cb_oauth_form_bind(a->p.client_id, a->p.redirect_uri, a->p.code_challenge, a->resource, a->scope, a->p.state, out);
}

static int64_t now_s(void) { return cb_auth_now() / 1000; }

static void fill_view(const cb_ctx *ctx, const azq *a, const char *csrf, cb_page_view *v) {
    memset(v, 0, sizeof *v);
    cb_page_face_of(ctx, &v->face);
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

// ---- passkeys (CBASE_OAUTH_PASSKEYS=1; docs/OAUTH.md "Passkeys", auth/webauthn.h) --------------------------

#define PASSKEY_CHALLENGE_MS (5LL * 60 * 1000)   // a challenge's life (decision 6)
#define PASSKEY_ALGS         "-7 -8"              // ES256 and EdDSA, the ones auth/webauthn.c accepts

static bool passkeys_on(const cb_ctx *ctx) { return ctx->cfg->oauth_passkeys; }

// What a page needs to offer a passkey ceremony: the RP ID, and a challenge issued for it.
typedef struct {
    char rp_id[256];
    char challenge[64];        // base64url of the 32 bytes
    char user_handle[32];      // base64url of the account's 16 id bytes (a registration)
} passkey_offer;

// Draws a challenge for `kind` (and the account, to register), stores its hash bound to the request, and fills *o.
// false when it could not be (the store failed, the issuer does not fit): the page is then shown without the
// passkey form, and the password works as before.
static bool passkey_offer_make(const cb_ctx *ctx, const azq *a, cb_passkey_kind kind, const char *user_id, passkey_offer *o) {
    memset(o, 0, sizeof *o);
    char origin[300];
    if (!cb_oauth_passkey_rp(ctx, o->rp_id, sizeof o->rp_id, origin, sizeof origin)) return false;
    uint8_t raw[CB_WA_CHALLENGE_LEN], id[CB_UUID_BYTES];
    cb_passkey_challenge_row r;
    memset(&r, 0, sizeof r);
    if (kind == CB_PASSKEY_REGISTER) {
        if (!cb_uuid_pack(user_id, id) || b64url_encode(id, sizeof id, o->user_handle, sizeof o->user_handle) < 0) return false;
        cb_strlcpy(r.user_id, user_id, sizeof r.user_id);
    }
    cb_random_bytes(raw, sizeof raw);   // the platform's CSPRNG (util/uuid.h)
    SHA256(raw, sizeof raw, r.challenge_hash);
    bool encoded = b64url_encode(raw, sizeof raw, o->challenge, sizeof o->challenge) > 0;
    OPENSSL_cleanse(raw, sizeof raw);
    r.kind = kind;
    bind_of(a, r.bind);
    r.created_at = cb_auth_now();
    r.expires_at = r.created_at + PASSKEY_CHALLENGE_MS;
    int rc = encoded ? CB_STORE_CALL(ctx->store, passkey_challenge_put, &r) : CB_E_NOMEM;
    if (rc != CB_OK) {
        CB_WARN("oauth", "oauth passkey: client %s: no challenge could be issued, the page goes without: %s", a->client.client_id,
                cb_strerror(rc));
        memset(o, 0, sizeof *o);
        return false;
    }
    return true;
}

static void view_offer(cb_page_view *v, const passkey_offer *o) {
    v->passkeys = true;
    v->passkey_challenge = o->challenge;
    v->passkey_rp_id = o->rp_id;
    v->passkey_algs = PASSKEY_ALGS;
    v->passkey_user_handle = o->user_handle;
}

// The login page with `status`; `error` is its visible line (NULL: none); retry_s > 0 adds Retry-After. With passkeys
// on it offers one, but on a 429: an address past its bucket is shown no new ceremony (and costs no write).
// `typed` is the username to give back, and only step_login gives one, after the form's token passed: a plain link to a GET
// fills in nothing. It is the same for a name that has an account and one that has none, so it tells nobody which it was.
// `recovering`: the error is the recovery form's, which is shown open with it (and the name in it).
static void render_login_x(const cb_ctx *ctx, const azq *a, cb_http_res *res, int status, const char *error, int retry_s, const char *typed,
                           bool recovering) {
    uint8_t bind[32];
    char csrf[CB_OAUTH_FORM_TOKEN_MAX], host[256];
    bind_of(a, bind);
    // The redirect URI was matched against the client's registered ones, which parsed when registered.
    if (!cb_redirect_host(a->p.redirect_uri, host, sizeof host)) {
        cb_page_notice(ctx, res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);
        return;
    }
    if (!cb_oauth_form_token(ctx, CB_OAUTH_FORM_LOGIN, bind, "", now_s() + CB_OAUTH_FORM_LOGIN_S, csrf, sizeof csrf)) {
        CB_ERROR("oauth", "authorize: no form token can be made (CBASE_JWT_SECRET is empty)");
        send_server_page(ctx, res, CB_E_STATE);
        return;
    }
    cb_page_view v;
    fill_view(ctx, a, csrf, &v);
    v.error = error;
    v.redirect_host = host;
    v.login_name = typed;
    // A product that serves one person offers no sign-up once their account exists (auth.h cb_auth_signup_offered);
    // the store still refuses a sign-up step sent anyway (step_login's "Sign-up is closed").
    const bool accounts = ctx->app && ctx->app->account_domain && ctx->app->account_domain[0];
    v.offer_signup = ctx->cfg->oauth_allow_signup && accounts && cb_auth_signup_offered(ctx->auth);
    // Invites (CBASE_SIGNUP_INVITES=1): "Create account" takes one, in a field of the same form. Recovery codes
    // (CBASE_RECOVERY_CODES=1): "Use a recovery code", a form of its own. Off, the page is as it was, byte for byte.
    v.ask_invite = v.offer_signup && cb_auth_invites_on(ctx->auth);
    v.offer_recovery = accounts && cb_auth_recovery_on(ctx->auth);
    v.recovery_open = recovering && v.offer_recovery;
    passkey_offer o;
    bool offer = passkeys_on(ctx) && status != 429 && passkey_offer_make(ctx, a, CB_PASSKEY_AUTHENTICATE, NULL, &o);
    if (offer) view_offer(&v, &o);
    cb_buf b;
    cb_buf_init(&b);
    cb_page_login(&b, &v);
    // The login's POST can end in the redirect to the client (a consent given before): form-action names it.
    // A page that offers a passkey carries the browser client, and its policy lets exactly that client run.
    cb_page_send(res, status, &b, a->p.redirect_uri, (offer ? CB_PAGE_CLIENT : 0) | cb_page_face_parts(&v.face));
    cb_buf_free(&b);
    if (retry_s > 0) {
        char s[16];
        snprintf(s, sizeof s, "%d", retry_s);
        cb_res_header(res, "Retry-After", s);
    }
}

static void render_login(const cb_ctx *ctx, const azq *a, cb_http_res *res, int status, const char *error, int retry_s, const char *typed) {
    render_login_x(ctx, a, res, status, error, retry_s, typed, false);
}

// The consent page for the account that just signed in; `error` its visible line (a passkey that could not be added),
// NULL for none. With passkeys on and an account that has none, it offers to add one.
static void render_consent(const cb_ctx *ctx, const azq *a, cb_http_res *res, const cb_user_row *u, int status, const char *error) {
    uint8_t bind[32];
    char csrf[CB_OAUTH_FORM_TOKEN_MAX], host[256];
    bind_of(a, bind);
    cb_redirect rd;
    if (!cb_oauth_form_token(ctx, CB_OAUTH_FORM_CONSENT, bind, u->id, now_s() + CB_OAUTH_FORM_CONSENT_S, csrf, sizeof csrf)) {
        send_server_page(ctx, res, CB_E_STATE);
        return;
    }
    cb_page_view v;
    fill_view(ctx, a, csrf, &v);
    // The redirect URI was matched against the client's registered ones, which parsed when registered.
    if (!cb_redirect_host(a->p.redirect_uri, host, sizeof host) || !cb_redirect_parse(a->p.redirect_uri, &rd)) {
        cb_page_notice(ctx, res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);
        return;
    }
    v.redirect_host = host;
    v.localhost = rd.loopback;
    v.username = u->username;
    v.user_id = u->id;
    v.error = error;
    passkey_offer o;
    bool offer = false;
    if (passkeys_on(ctx)) {
        int64_t n = 0;
        int rc = CB_STORE_CALL(ctx->store, passkey_count, u->id, &n);
        if (rc != CB_OK) CB_WARN("oauth", "oauth passkey: client %s: the account's passkeys could not be counted: %s", a->client.client_id, cb_strerror(rc));
        offer = rc == CB_OK && n == 0 && passkey_offer_make(ctx, a, CB_PASSKEY_REGISTER, u->id, &o);
    }
    if (offer) {
        view_offer(&v, &o);
        v.offer_passkey_add = true;
    }
    cb_buf b;
    cb_buf_init(&b);
    cb_page_consent(&b, &v);
    // Allow and Deny both end in the redirect to the client: form-action names it.
    cb_page_send(res, status, &b, a->p.redirect_uri, (offer ? CB_PAGE_CLIENT : 0) | cb_page_face_parts(&v.face));
    cb_buf_free(&b);
}

// What a bound page's form token names: the account's id and its session generation. Every end of the account's
// sessions (the operator's reset, a recovery, a password change, a sign-out everywhere) moves the generation up, so
// a token made before it is refused. Example: a second reset voids the new password page the first one gave.
#define BOUND_USER_MAX (CB_UUID_LEN + 24)
static void bound_user(const cb_user_row *u, char out[BOUND_USER_MAX]) {
    snprintf(out, BOUND_USER_MAX, "%s.%lld", u->id, (long long)u->session_gen);
}

// The account a bound page's form names (p->user), when its token of `kind` is good for that account as it is now.
// CB_OK and *u; CB_E_NOT_FOUND for no such account or a refused token; or the store's failure.
static int bound_account(cb_ctx *ctx, const azq *a, cb_oauth_form_kind kind, cb_user_row *u) {
    const cb_oauth_params *p = &a->p;
    if (!p->user[0]) return CB_E_NOT_FOUND;
    int rc = cb_auth_user_row(ctx->auth, p->user, u);
    if (rc != CB_OK) return rc;
    uint8_t bind[32];
    char who[BOUND_USER_MAX];
    bind_of(a, bind);
    bound_user(u, who);
    return cb_oauth_form_verify(ctx, kind, p->csrf, bind, who, now_s()) ? CB_OK : CB_E_NOT_FOUND;
}

// A page bound to one account by a form token of `kind` (the codes page, the new password page), drawn by `draw`.
static void render_bound(const cb_ctx *ctx, const azq *a, cb_http_res *res, cb_oauth_form_kind kind, int64_t life_s,
                         const cb_user_row *u, int status, const char *error, const cb_recovery_set *codes,
                         void (*draw)(cb_buf *, const cb_page_view *)) {
    uint8_t bind[32];
    char csrf[CB_OAUTH_FORM_TOKEN_MAX], host[256];
    bind_of(a, bind);
    if (!cb_redirect_host(a->p.redirect_uri, host, sizeof host)) {
        cb_page_notice(ctx, res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);
        return;
    }
    char who[BOUND_USER_MAX];
    bound_user(u, who);
    if (!cb_oauth_form_token(ctx, kind, bind, who, now_s() + life_s, csrf, sizeof csrf)) {
        send_server_page(ctx, res, CB_E_STATE);
        return;
    }
    const char *list[CB_RECOVERY_CODES];
    cb_page_view v;
    fill_view(ctx, a, csrf, &v);
    v.redirect_host = host;
    v.username = u->username;
    v.user_id = u->id;
    v.error = error;
    if (codes) {
        for (int i = 0; i < codes->n && i < CB_RECOVERY_CODES; i++) list[i] = codes->code[i];
        v.codes = list;
        v.n_codes = codes->n < CB_RECOVERY_CODES ? codes->n : CB_RECOVERY_CODES;
    }
    cb_buf b;
    cb_buf_init(&b);
    draw(&b, &v);
    cb_page_send(res, status, &b, a->p.redirect_uri, cb_page_face_parts(&v.face));
    // The codes are in the answer now and nowhere else: the page's own copy goes.
    if (b.p) OPENSSL_cleanse(b.p, b.len);
    cb_buf_free(&b);
}

static const char ERR_MANY[] = "Too many attempts, try again later";

// One from `kind`'s bucket for `key`, or false with the retry seconds.
static bool within(cb_limit_kind kind, const char *key, int *retry) {
    if (cb_limit_take(kind, key, cb_auth_now(), retry)) return true;
    CB_INFO("oauth", "rate limit %s: %s", cb_limit_rules[kind].name, key);
    return false;
}

// ---- GET ----------------------------------------------------------------------------------------------

void cb_oauth_h_authorize_get(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    azq *a = calloc(1, sizeof *a);
    if (!a) { send_server_page(ctx, res, CB_E_NOMEM); return; }
    const char *q = req->query ? req->query : "";
    az_fail f;
    if (cb_oauth_params_parse(q, strlen(q), &a->p) != CB_OK) cb_page_notice(ctx, res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);
    else if (!answer_failure(ctx, res, a, validate(ctx, a, &f), &f)) {
        // With passkeys on, this page writes a challenge row: the address's bucket (the one the POST's steps take) bounds
        // that, and a page past it is a 429 that writes none. With them off the page is as it was, with no bucket.
        char ip[96];
        int retry = 0;
        if (passkeys_on(ctx)) cb_viewer_key(ctx, req, ip, sizeof ip);
        if (passkeys_on(ctx) && !within(CB_LIMIT_AUTHORIZE_IP, ip, &retry)) render_login(ctx, a, res, 429, ERR_MANY, retry, NULL);
        else render_login(ctx, a, res, 200, NULL, 0, NULL);
    }
    cb_oauth_params_clear(&a->p);
    free(a);
}

// ---- POST ---------------------------------------------------------------------------------------------

static const char ERR_LOGIN[] = "Wrong username or password";
static const char ERR_INVITE[] = "That invite code does not work";
static const char ERR_RECOVER[] = "Wrong username or recovery code";
static const char ERR_SAME[] = "The two new passwords are not the same";
static const char ERR_WEAK[] = "Choose a stronger password: at least 8 characters, and not a common one";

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

static void expired_page(const cb_ctx *ctx, cb_http_res *res) {
    cb_page_notice(ctx, res, 403, "This page is too old", "Go back to the app and connect again.");
}

// The account is signed in (its password checked, or it was just made): the consent page.
static void step_login(cb_ctx *ctx, azq *a, cb_http_res *res, const char *ip, bool signup) {
    int retry = 0;
    const cb_oauth_params *p = &a->p;
    uint8_t bind[32];
    bind_of(a, bind);
    if (!cb_oauth_form_verify(ctx, CB_OAUTH_FORM_LOGIN, p->csrf, bind, "", now_s())) {
        CB_INFO("oauth", "oauth login: client %s: form token refused", a->client.client_id);
        expired_page(ctx, res);
        return;
    }
    char canon[CBW_NAME_MAX * 2 + 8], email[CB_EMAIL_MAX + 1] = "";
    int named = account_of(ctx, p->username, canon, sizeof canon, email);
    if (named == -2) { send_server_page(ctx, res, CB_E_STATE); return; }
    cb_user_row row;
    int rc;
    if (signup) {
        if (!within(CB_LIMIT_SIGNUP_IP, ip, &retry) || !within(CB_LIMIT_SIGNUP_ALL, "*", &retry)) {
            render_login(ctx, a, res, 429, ERR_MANY, retry, p->username);
            return;
        }
        // No first-party session is made: the person has consented to nothing yet. With recovery codes on the
        // account's codes are made in its own write, and shown once, on the next page.
        cb_recovery_set codes;
        memset(&codes, 0, sizeof codes);
        cb_signup_opts o = { .invite = p->invite, .codes = cb_auth_recovery_on(ctx->auth) ? &codes : NULL, .row = &row };
        rc = named == 0 ? cb_auth_signup_with(ctx->auth, email, p->password, canon, &o, NULL) : CB_AUTH_E_BAD_USERNAME;
        if (rc == CB_OK && codes.n > 0) {
            CB_INFO("oauth", "oauth signup: client %s: account made, its recovery codes shown", a->client.client_id);
            render_bound(ctx, a, res, CB_OAUTH_FORM_CODES, CB_OAUTH_FORM_CODES_S, &row, 200, NULL, &codes, cb_page_codes);
            OPENSSL_cleanse(&codes, sizeof codes);
            return;
        }
        OPENSSL_cleanse(&codes, sizeof codes);
        const char *msg = NULL;
        int status = 400;
        switch (rc) {
        case CB_OK: break;
        case CB_AUTH_E_EXISTS: msg = "That username is taken"; status = 409; break;
        case CB_AUTH_E_WEAK_PASSWORD: msg = ERR_WEAK; break;
        case CB_AUTH_E_LONG_PASSWORD: msg = "That password is too long"; break;
        case CB_AUTH_E_BAD_USERNAME:
        case CB_AUTH_E_BAD_EMAIL: msg = "That username cannot be used"; break;
        case CB_AUTH_E_TOO_MANY: msg = ERR_MANY; status = 429; break;
        case CB_AUTH_E_CLOSED: msg = "Sign-up is closed"; status = 403; break;   // one person's server, who has their account
        // Read before the name is: the same line whether or not the name is taken.
        case CB_AUTH_E_INVITE: msg = ERR_INVITE; status = 403; break;
        case CB_AUTH_E_FULL: msg = "Sign-up is full"; status = 403; break;   // CBASE_MAX_ACCOUNTS
        default: send_server_page(ctx, res, rc); return;
        }
        if (msg) {
            CB_INFO("oauth", "oauth signup: client %s: refused", a->client.client_id);
            render_login(ctx, a, res, status, msg, 0, p->username);
            return;
        }
        CB_INFO("oauth", "oauth signup: client %s: account made", a->client.client_id);
    } else {
        if (named == 0 && (!within(CB_LIMIT_SIGNIN_IP, ip, &retry) || !within(CB_LIMIT_SIGNIN_NAME, email, &retry))) {
            render_login(ctx, a, res, 429, ERR_MANY, retry, p->username);
            return;
        }
        // A name that is none costs nothing to answer: the same page as a wrong password.
        int retry_s = 0;
        rc = named == 0 ? cb_auth_check_password_r(ctx->auth, email, p->password, &row, &retry_s) : CB_AUTH_E_BAD_LOGIN;
        if (rc == CB_AUTH_E_BAD_LOGIN) {
            CB_INFO("oauth", "oauth login: client %s: refused", a->client.client_id);
            render_login(ctx, a, res, 401, ERR_LOGIN, 0, p->username);
            return;
        }
        if (rc == CB_AUTH_E_TOO_MANY) {
            CB_INFO("oauth", "oauth login: client %s: account locked", a->client.client_id);
            render_login(ctx, a, res, 429, ERR_MANY, retry_s, p->username);
            return;
        }
        if (rc == CB_AUTH_E_MUST_RESET) {
            // The operator's one-time password, right: a new password before anything else, on a page whose
            // token names the account (step_reset).
            CB_INFO("oauth", "oauth login: client %s: one-time password accepted, a new one is asked for", a->client.client_id);
            render_bound(ctx, a, res, CB_OAUTH_FORM_RESET, CB_OAUTH_FORM_RESET_S, &row, 200, NULL, NULL, cb_page_new_password);
            return;
        }
        if (rc != CB_OK) { send_server_page(ctx, res, rc); return; }
        CB_INFO("oauth", "oauth login: client %s: password accepted", a->client.client_id);
    }
    render_consent(ctx, a, res, &row, 200, NULL);
}

// The person's answer: deny is a redirect with access_denied; allow makes the code and redirects with it.
static void step_consent(cb_ctx *ctx, azq *a, cb_http_res *res) {
    const cb_oauth_params *p = &a->p;
    uint8_t bind[32];
    bind_of(a, bind);
    cb_user_row u;
    if (!p->user[0] || !cb_oauth_form_verify(ctx, CB_OAUTH_FORM_CONSENT, p->csrf, bind, p->user, now_s())) {
        CB_INFO("oauth", "oauth consent: client %s: form token refused", a->client.client_id);
        expired_page(ctx, res);
        return;
    }
    int rc = cb_auth_user_row(ctx->auth, p->user, &u);
    if (rc == CB_E_NOT_FOUND) { expired_page(ctx, res); return; }   // the account is gone since the password was checked
    if (rc != CB_OK) { send_server_page(ctx, res, rc); return; }
    if (strcmp(p->decision, "deny") == 0) {
        CB_INFO("oauth", "oauth consent: client %s: denied", a->client.client_id);
        redirect_to(res, a, "access_denied", "The user denied the request.", NULL);
        return;
    }
    if (strcmp(p->decision, "allow") != 0) { cb_page_notice(ctx, res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT); return; }
    uint8_t raw[CODE_RAW];
    char code[64];
    cb_random_bytes(raw, sizeof raw);
    if (b64url_encode(raw, sizeof raw, code, sizeof code) < 0) { OPENSSL_cleanse(raw, sizeof raw); send_server_page(ctx, res, CB_E_NOMEM); return; }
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
    if (rc != CB_OK) { OPENSSL_cleanse(code, sizeof code); send_server_page(ctx, res, rc); return; }
    // The client is in use: its retention moves on.
    rc = CB_STORE_CALL(ctx->store, oauth_client_touch, a->client.client_id, now + CB_OAUTH_CLIENT_KEEP_MS);
    if (rc != CB_OK) CB_WARN("oauth", "oauth consent: client %s: its retention was not extended: %s", a->client.client_id, cb_strerror(rc));
    CB_INFO("oauth", "oauth consent: client %s: allowed, code issued", a->client.client_id);
    redirect_to(res, a, NULL, NULL, code);
    OPENSSL_cleanse(code, sizeof code);
}

// ---- recovery codes and the operator's reset (docs/OAUTH.md "Invites, the account cap, recovery codes and the operator's reset") ----

// The new password's line, or NULL when the two fields agree.
static const char *new_password_refusal(const cb_oauth_params *p) {
    size_t n1 = strlen(p->new_password), n2 = strlen(p->new_password2);
    // Not a secret compared with a secret, but both are the person's password: compared in constant time all the same.
    if (n1 != n2 || CRYPTO_memcmp(p->new_password, p->new_password2, n1) != 0) return ERR_SAME;
    return NULL;
}

// step=recover: a recovery code and a new password sign the account in, and the answer is the consent page. Every
// refusal of the code is one line, whatever the name; the form comes back open with the name as it was typed.
static void step_recover(cb_ctx *ctx, azq *a, cb_http_res *res, const char *ip) {
    int retry = 0;
    const cb_oauth_params *p = &a->p;
    uint8_t bind[32];
    bind_of(a, bind);
    if (!cb_oauth_form_verify(ctx, CB_OAUTH_FORM_LOGIN, p->csrf, bind, "", now_s())) {
        CB_INFO("oauth", "oauth recover: client %s: form token refused", a->client.client_id);
        expired_page(ctx, res);
        return;
    }
    if (!within(CB_LIMIT_RECOVER_IP, ip, &retry)) {
        render_login_x(ctx, a, res, 429, ERR_MANY, retry, p->username, true);
        return;
    }
    const char *same = new_password_refusal(p);
    if (same) { render_login_x(ctx, a, res, 400, same, 0, p->username, true); return; }
    char canon[CBW_NAME_MAX * 2 + 8], email[CB_EMAIL_MAX + 1] = "";
    int named = account_of(ctx, p->username, canon, sizeof canon, email);
    if (named == -2) { send_server_page(ctx, res, CB_E_STATE); return; }
    cb_user_row row;
    int retry_s = 0;
    int rc = named == 0 ? cb_auth_recover(ctx->auth, CB_RECOVER_CODE, email, canon, p->recovery_code, p->new_password, &row, NULL, &retry_s)
                        : CB_AUTH_E_BAD_LOGIN;
    const char *msg = NULL;
    int status = 400;
    switch (rc) {
    case CB_OK: break;
    case CB_AUTH_E_BAD_LOGIN: msg = ERR_RECOVER; status = 401; break;
    case CB_AUTH_E_WEAK_PASSWORD: msg = ERR_WEAK; break;
    case CB_AUTH_E_LONG_PASSWORD: msg = "That password is too long"; break;
    case CB_AUTH_E_TOO_MANY: msg = ERR_MANY; status = 429; break;
    default: send_server_page(ctx, res, rc); return;
    }
    if (msg) {
        CB_INFO("oauth", "oauth recover: client %s: refused", a->client.client_id);
        render_login_x(ctx, a, res, status, msg, rc == CB_AUTH_E_TOO_MANY ? retry_s : 0, p->username, true);
        return;
    }
    CB_INFO("oauth", "oauth recover: client %s: recovery code accepted, password set", a->client.client_id);
    render_consent(ctx, a, res, &row, 200, NULL);
}

// step=codes_saved: the person has written the codes down; the consent page, for the account the token names.
static void step_codes_saved(cb_ctx *ctx, azq *a, cb_http_res *res) {
    cb_user_row u;
    int rc = bound_account(ctx, a, CB_OAUTH_FORM_CODES, &u);
    if (rc == CB_E_NOT_FOUND || rc == CB_E_INVALID) {
        CB_INFO("oauth", "oauth codes: client %s: form token refused", a->client.client_id);
        expired_page(ctx, res);
        return;
    }
    if (rc != CB_OK) { send_server_page(ctx, res, rc); return; }
    render_consent(ctx, a, res, &u, 200, NULL);
}

// step=reset: the new password after the operator's one-time password, for the account the token names (the token
// was made only after that password was checked). The answer is the consent page.
static void step_reset(cb_ctx *ctx, azq *a, cb_http_res *res) {
    const cb_oauth_params *p = &a->p;
    cb_user_row u;
    int rc = bound_account(ctx, a, CB_OAUTH_FORM_RESET, &u);
    if (rc == CB_E_NOT_FOUND || rc == CB_E_INVALID) {
        CB_INFO("oauth", "oauth reset: client %s: form token refused", a->client.client_id);
        expired_page(ctx, res);
        return;
    }
    if (rc != CB_OK) { send_server_page(ctx, res, rc); return; }
    const char *msg = new_password_refusal(p);
    if (!msg) {
        rc = cb_auth_reset_finish(ctx->auth, p->user, p->new_password, &u);
        switch (rc) {
        case CB_OK: break;
        case CB_AUTH_E_WEAK_PASSWORD: msg = ERR_WEAK; break;
        case CB_AUTH_E_LONG_PASSWORD: msg = "That password is too long"; break;
        case CB_AUTH_E_BAD_LOGIN: expired_page(ctx, res); return;   // the mark is gone: set already, or reset again
        default: send_server_page(ctx, res, rc); return;
        }
    }
    if (msg) {
        render_bound(ctx, a, res, CB_OAUTH_FORM_RESET, CB_OAUTH_FORM_RESET_S, &u, 400, msg, NULL, cb_page_new_password);
        return;
    }
    CB_INFO("oauth", "oauth reset: client %s: new password set", a->client.client_id);
    render_consent(ctx, a, res, &u, 200, NULL);
}

// ---- the passkey steps ----------------------------------------------------------------------------

static const char ERR_PASSKEY[] = "That passkey did not work. Try again, or sign in with your password";
static const char ERR_PASSKEY_ADD[] = "The passkey could not be added. Try again, or continue without one";

// The passkey fields of a POST, base64url as the browser's client writes them, decoded. Read from the body beside the OAuth
// parameters (form.h): the one form reader, each key at most once.
enum { PF_ID, PF_CLIENT_DATA, PF_AUTH_DATA, PF_SIGNATURE, PF_USER_HANDLE, PF_ATTESTATION, PF__COUNT };
static const char *const PF_NAMES[PF__COUNT] = { "passkey_id", "passkey_client_data", "passkey_auth_data", "passkey_signature",
                                                  "passkey_user_handle", "passkey_attestation" };
// Each field's largest decoded size (a form value is at most CB_FORM_VAL_MAX characters, 1536 bytes of base64url).
static const size_t PF_CAP[PF__COUNT] = { CB_PASSKEY_ID_MAX, CB_WA_CLIENT_DATA_MAX, CB_WA_AUTH_DATA_MAX, CB_WA_SIG_MAX, 64,
                                          CB_WA_ATT_OBJ_MAX };
typedef struct {
    uint8_t *v[PF__COUNT];
    size_t   n[PF__COUNT];
    uint32_t seen;
    bool     bad;   // a value that is not canonical base64url of at most its cap
} pk_fields;

// base64url without padding, the canonical text of its bytes: what the browser's client writes, and nothing else.
static int b64url_strict(const char *s, size_t n, uint8_t *out, size_t cap) {
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= 'A' && s[i] <= 'Z') || (s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') || s[i] == '-' || s[i] == '_'))
            return -1;
    int k = b64_decode(s, n, out, cap);
    if (k < 0 || b64url_len((size_t)k) != n) return -1;
    // The last character's unused bits must be zero, or two texts would be the one value.
    char again[CB_FORM_VAL_MAX + 4];
    if (b64url_encode(out, (size_t)k, again, sizeof again) < 0 || memcmp(again, s, n) != 0) return -1;
    return k;
}

static int take_pk_field(const char *key, const char *val, size_t vlen, void *ud) {
    pk_fields *f = ud;
    for (int i = 0; i < PF__COUNT; i++) {
        if (strcmp(key, PF_NAMES[i]) != 0) continue;
        if (f->seen & (1u << i)) return CB_E_INVALID;   // given twice
        f->seen |= 1u << i;
        int k = b64url_strict(val, vlen, f->v[i], PF_CAP[i]);
        if (k < 0) f->bad = true;
        else f->n[i] = (size_t)k;
        return CB_OK;
    }
    return CB_OK;
}

static pk_fields *pk_fields_read(const cb_http_req *req) {
    pk_fields *f = calloc(1, sizeof *f);
    if (!f) return NULL;
    for (int i = 0; i < PF__COUNT; i++)
        if (!(f->v[i] = calloc(1, PF_CAP[i] + 3))) f->bad = true;   // +3: b64_decode's last group
    if (cb_form_each((const char *)req->body, req->body_len, take_pk_field, f) != CB_OK) f->bad = true;
    return f;
}

static void pk_fields_free(pk_fields *f) {
    if (!f) return;
    for (int i = 0; i < PF__COUNT; i++) free(f->v[i]);
    free(f);
}

// The relying party of this issuer, or false (logged) when there is none.
static bool rp_of(const cb_ctx *ctx, char *rp_id, size_t rp_cap, char *origin, size_t origin_cap) {
    if (cb_oauth_passkey_rp(ctx, rp_id, rp_cap, origin, origin_cap)) return true;
    CB_ERROR("oauth", "oauth passkey: no relying party: CBASE_PUBLIC_URL is not an http(s) URL that fits");
    return false;
}

// The client data's checks and the challenge's: the one issued for this kind, this request and (to register) this
// account, taken from the store so it is spent whatever happens next (L3 7.1 step 8, 7.2 step 12). CB_WA_OK, a
// refusal, or (in *rc) the store's failure.
static cb_wa_err challenge_check(cb_ctx *ctx, const azq *a, const cb_wa_rp *rp, const pk_fields *f, cb_passkey_kind kind,
                                 const char *user_id, int *rc) {
    *rc = CB_OK;
    uint8_t ch[CB_WA_CHALLENGE_LEN], hash[32];
    cb_wa_err e = cb_wa_client_data_check(rp, kind == CB_PASSKEY_REGISTER ? "webauthn.create" : "webauthn.get", f->v[PF_CLIENT_DATA],
                                          f->n[PF_CLIENT_DATA], ch);
    if (e != CB_WA_OK) return e;
    SHA256(ch, sizeof ch, hash);
    cb_passkey_challenge_row c;
    *rc = CB_STORE_CALL(ctx->store, passkey_challenge_take, hash, cb_auth_now(), &c);
    if (*rc == CB_E_NOT_FOUND) {   // never issued, used already, or past its five minutes
        *rc = CB_OK;
        return CB_WA_E_CHALLENGE;
    }
    if (*rc != CB_OK) return CB_WA_E_CHALLENGE;
    uint8_t bind[32];
    bind_of(a, bind);
    if (c.kind != (int)kind || CRYPTO_memcmp(c.bind, bind, sizeof bind) != 0 ||
        (kind == CB_PASSKEY_REGISTER && strcmp(c.user_id, user_id) != 0))
        return CB_WA_E_CHALLENGE;   // issued for another ceremony, another request or another account
    return CB_WA_OK;
}

// step=passkey: a passkey signs its account in, and the answer is the consent page, as a password's is.
static void step_passkey(cb_ctx *ctx, azq *a, const cb_http_req *req, cb_http_res *res) {
    uint8_t bind[32];
    bind_of(a, bind);
    if (!cb_oauth_form_verify(ctx, CB_OAUTH_FORM_LOGIN, a->p.csrf, bind, "", now_s())) {
        CB_INFO("oauth", "oauth passkey: client %s: form token refused", a->client.client_id);
        expired_page(ctx, res);
        return;
    }
    char rp_id[256], origin[300];
    if (!rp_of(ctx, rp_id, sizeof rp_id, origin, sizeof origin)) { send_server_page(ctx, res, CB_E_STATE); return; }
    cb_wa_rp rp = { rp_id, origin };
    pk_fields *f = pk_fields_read(req);
    cb_passkey_row cred;
    cb_user_row u;
    memset(&cred, 0, sizeof cred);
    int rc = CB_OK;
    cb_wa_err e = !f ? CB_WA_E_CLIENT_DATA : f->bad ? CB_WA_E_CLIENT_DATA : CB_WA_OK;
    if (e == CB_WA_OK) e = challenge_check(ctx, a, &rp, f, CB_PASSKEY_AUTHENTICATE, NULL, &rc);
    // 7.2 steps 6 and 7: the credential record by its id, and the account the userHandle names is its account.
    if (e == CB_WA_OK && rc == CB_OK) {
        rc = CB_STORE_CALL(ctx->store, passkey_get, f->v[PF_ID], f->n[PF_ID], &cred);
        if (rc == CB_E_NOT_FOUND) { rc = CB_OK; e = CB_WA_E_UNKNOWN_CREDENTIAL; }
    }
    if (e == CB_WA_OK && rc == CB_OK) {
        uint8_t id[CB_UUID_BYTES];
        if (!cb_uuid_pack(cred.user_id, id) || f->n[PF_USER_HANDLE] != sizeof id || CRYPTO_memcmp(id, f->v[PF_USER_HANDLE], sizeof id) != 0)
            e = CB_WA_E_USER_HANDLE;
    }
    // 7.2 steps 16 to 25.
    int64_t count = 0;
    bool bs = false;
    if (e == CB_WA_OK && rc == CB_OK)
        e = cb_wa_assert(&rp, &cred, f->v[PF_AUTH_DATA], f->n[PF_AUTH_DATA], f->v[PF_CLIENT_DATA], f->n[PF_CLIENT_DATA],
                         f->v[PF_SIGNATURE], f->n[PF_SIGNATURE], &count, &bs);
    // Step 27: the record moves on, only from the counter this check read (a sign-in that raced it is refused).
    if (e == CB_WA_OK && rc == CB_OK) {
        rc = CB_STORE_CALL(ctx->store, passkey_use, cred.cred_id, cred.cred_id_len, cred.sign_count, count, bs, cb_auth_now());
        if (rc == CB_E_CONFLICT || rc == CB_E_NOT_FOUND) { rc = CB_OK; e = CB_WA_E_SIGN_COUNT; }
    }
    if (e == CB_WA_OK && rc == CB_OK) {
        rc = cb_auth_user_row(ctx->auth, cred.user_id, &u);
        if (rc == CB_E_NOT_FOUND) { rc = CB_OK; e = CB_WA_E_UNKNOWN_CREDENTIAL; }   // the account is gone
    }
    pk_fields_free(f);
    if (rc != CB_OK) { send_server_page(ctx, res, rc); return; }
    if (e != CB_WA_OK) {
        if (e == CB_WA_E_SIGN_COUNT)
            CB_WARN("oauth", "oauth passkey: client %s: refused: sign count (the counter did not move forward: a cloned passkey?)",
                    a->client.client_id);
        else CB_INFO("oauth", "oauth passkey: client %s: refused: %s", a->client.client_id, cb_wa_err_name(e));
        render_login(ctx, a, res, 401, ERR_PASSKEY, 0, NULL);
        return;
    }
    CB_INFO("oauth", "oauth passkey: client %s: passkey accepted", a->client.client_id);
    render_consent(ctx, a, res, &u, 200, NULL);
}

// step=passkey_add: the account the consent page is for registers a passkey; the answer is the consent page again.
static void step_passkey_add(cb_ctx *ctx, azq *a, const cb_http_req *req, cb_http_res *res) {
    const cb_oauth_params *p = &a->p;
    uint8_t bind[32];
    bind_of(a, bind);
    if (!p->user[0] || !cb_oauth_form_verify(ctx, CB_OAUTH_FORM_CONSENT, p->csrf, bind, p->user, now_s())) {
        CB_INFO("oauth", "oauth passkey add: client %s: form token refused", a->client.client_id);
        expired_page(ctx, res);
        return;
    }
    cb_user_row u;
    int rc = cb_auth_user_row(ctx->auth, p->user, &u);
    if (rc == CB_E_NOT_FOUND) { expired_page(ctx, res); return; }
    if (rc != CB_OK) { send_server_page(ctx, res, rc); return; }
    char rp_id[256], origin[300];
    if (!rp_of(ctx, rp_id, sizeof rp_id, origin, sizeof origin)) { send_server_page(ctx, res, CB_E_STATE); return; }
    cb_wa_rp rp = { rp_id, origin };
    pk_fields *f = pk_fields_read(req);
    cb_passkey_row *row = calloc(1, sizeof *row);
    cb_wa_err e = !f || !row || f->bad ? CB_WA_E_CLIENT_DATA : CB_WA_OK;
    if (e == CB_WA_OK) e = challenge_check(ctx, a, &rp, f, CB_PASSKEY_REGISTER, u.id, &rc);
    // 7.1 steps 12 to 25.
    if (e == CB_WA_OK && rc == CB_OK) e = cb_wa_register(&rp, f->v[PF_ATTESTATION], f->n[PF_ATTESTATION], row);
    // Steps 26 and 27: stored for the account, refused when the credential id is registered already.
    bool taken = false;
    if (e == CB_WA_OK && rc == CB_OK) {
        cb_strlcpy(row->user_id, u.id, sizeof row->user_id);
        row->created_at = cb_auth_now();
        rc = CB_STORE_CALL(ctx->store, passkey_put, row);
        if (rc == CB_E_CONFLICT) { rc = CB_OK; taken = true; }
    }
    pk_fields_free(f);
    free(row);
    if (rc != CB_OK) { send_server_page(ctx, res, rc); return; }
    if (e != CB_WA_OK || taken) {
        CB_INFO("oauth", "oauth passkey add: client %s: refused: %s", a->client.client_id, taken ? "credential id registered" : cb_wa_err_name(e));
        render_consent(ctx, a, res, &u, 400, ERR_PASSKEY_ADD);
        return;
    }
    CB_INFO("oauth", "oauth passkey add: client %s: passkey added", a->client.client_id);
    render_consent(ctx, a, res, &u, 200, NULL);
}

void cb_oauth_h_authorize_post(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    if (!is_form(req)) {
        cb_page_notice(ctx, res, 415, BAD_LINK_HEAD, "The form could not be read.");
        return;
    }
    azq *a = calloc(1, sizeof *a);
    if (!a) { send_server_page(ctx, res, CB_E_NOMEM); return; }
    az_fail f;
    if (cb_oauth_params_parse((const char *)req->body, req->body_len, &a->p) != CB_OK) {
        cb_page_notice(ctx, res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);
        goto out;
    }
    if (answer_failure(ctx, res, a, validate(ctx, a, &f), &f)) goto out;
    // The address's login bucket, for every step: it bounds what a script can make this endpoint do.
    char ip[96];
    int retry = 0;
    cb_viewer_key(ctx, req, ip, sizeof ip);
    if (!within(CB_LIMIT_AUTHORIZE_IP, ip, &retry)) {
        render_login(ctx, a, res, 429, ERR_MANY, retry, NULL);
        goto out;
    }
    const char *step = a->p.step;
    if (strcmp(step, "login") == 0) step_login(ctx, a, res, ip, false);
    else if (strcmp(step, "signup") == 0 && ctx->cfg->oauth_allow_signup) step_login(ctx, a, res, ip, true);
    else if (strcmp(step, "consent") == 0) step_consent(ctx, a, res);
    else if (strcmp(step, "recover") == 0 && cb_auth_recovery_on(ctx->auth)) step_recover(ctx, a, res, ip);
    else if (strcmp(step, "codes_saved") == 0 && cb_auth_recovery_on(ctx->auth)) step_codes_saved(ctx, a, res);
    else if (strcmp(step, "reset") == 0) step_reset(ctx, a, res);
    else if (strcmp(step, "passkey") == 0 && passkeys_on(ctx)) step_passkey(ctx, a, req, res);
    else if (strcmp(step, "passkey_add") == 0 && passkeys_on(ctx)) step_passkey_add(ctx, a, req, res);
    else cb_page_notice(ctx, res, 400, BAD_LINK_HEAD, BAD_LINK_TEXT);   // no step, an unknown one, or sign-up or a passkey where it is off
out:
    cb_oauth_params_clear(&a->p);
    free(a);
}
