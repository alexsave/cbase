// unit_oauth_flow.c - the authorization endpoint, the token endpoint and the revocation endpoint (oauth/oauth_http.h),
// in process through cb_handle against the in-RAM store (lib_auth_fakestore.c): nothing here opens a socket.
//   * the whole flow a client runs: register, authorize, log in, consent, token, call, refresh, revoke;
//   * every refusal the endpoints make, and what each one does NOT do (a redirect to an unregistered URI, a
//     password check behind a bad form token, a session that outlives a replayed code);
//   * the pages' exact headers and escaping, and what the logs hold.
// The client's side is played here: its PKCE verifier and challenge, its redirect URI, its state.
#include "t.h"
#include "lib_proc.h"
#include "lib_platform_store.h"
#include "cbase/app.h"
#include "cbase/provider.h"

#include "auth/auth.h"
#include "auth/auth_http.h"
#include "b64/b64.h"
#include "handler.h"
#include "hex/hex.h"
#include "lib_auth_fakestore.h"
#include "net/router.h"
#include "oauth/oauth.h"
#include "oauth/oauth_http.h"
#include "oauth/oauth_pages.h"
#include "oauth/pkce.h"
#include "rate_limits.h"
#include "util/clock.h"
#include "util/err.h"
#include "util/log.h"
#include "util/str.h"

#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static cb_config g_cfg;
static cb_ctx    g_ctx;
static cb_app    g_app;
static int64_t   g_now;
static int64_t   fake_now(void) { return g_now; }

#define ISSUER   "https://api.example"
#define RESOURCE "https://api.example/mcp"
#define REDIRECT "https://claude.ai/api/mcp/auth_callback"
#define LOOPBACK "http://127.0.0.1:53119/callback"
#define DOMAIN   "accounts.example"
#define PASSWORD "correct-horse-battery"

static void mcp_route(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res);
static const cb_route MCP_ROUTES[] = {
    { "GET", "/mcp", CB_ROUTE_POOL, mcp_route, 0, 0 },
    { "GET", "/mcp-read", CB_ROUTE_POOL, mcp_route, 0, 0 },
};
static const cb_route_list MCP_LIST = { MCP_ROUTES, 2 };
static const cb_route_list *const MCP_LISTS[] = { &MCP_LIST };

static void mcp_route(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    cb_user who;
    if (!cb_oauth_require(ctx, req, res, strcmp(req->path, "/mcp") == 0 ? "mcp" : "read", &who)) return;
    char b[CB_USERNAME_MAX + 64];
    snprintf(b, sizeof b, "hello %s", who.username);
    cb_res_text(res, 200, b);
}

static const char *g_public_url = ISSUER "/";   // CBASE_PUBLIC_URL of the next setup

static void setup_with(bool signup) {
    memset(&g_cfg, 0, sizeof g_cfg);
    strcpy(g_cfg.jwt_secret, "unit-oauth-flow-secret-with-enough-bytes");
    strcpy(g_cfg.allowed_origins, "*");
    cb_strlcpy(g_cfg.public_url, g_public_url, sizeof g_cfg.public_url);
    strcpy(g_cfg.oauth_resource_path, "/mcp");
    strcpy(g_cfg.oauth_scopes, "mcp");
    strcpy(g_cfg.oauth_redirect_allow,
           "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback,http://localhost,http://127.0.0.1");
    g_cfg.oauth_register_burst = 20;
    g_cfg.oauth_code_ttl_s = 60;
    g_cfg.oauth_allow_signup = signup;
    g_cfg.jwt_ttl_s = 3600;
    memset(&g_app, 0, sizeof g_app);
    g_app.name = "unit-oauth-flow";
    g_app.account_domain = DOMAIN;
    g_app.health_route = true;
    g_app.auth_routes = true;
    g_app.oauth_server = true;
    g_app.routes = MCP_LISTS;
    g_app.n_route_lists = 1;
    memset(&g_ctx, 0, sizeof g_ctx);
    g_ctx.cfg = &g_cfg;
    g_ctx.prov = &cb_provider_local;
    g_ctx.app = &g_app;
    g_ctx.store = auth_fakestore_new();
    T_EQ_INT(cb_auth_new(&g_ctx, &g_ctx.auth), CB_OK);
    g_ctx.router = cb_router_new();
    T_EQ_INT(cb_routes_register(&g_ctx), CB_OK);
    cb_limits_reset();
    cb_limits_configure(&g_cfg);
    g_now = 1800000000000LL;
    cb_auth_now = fake_now;
}
static void setup(void) { setup_with(false); }

// The same server with sign-up on over the real SQL store in a fresh file (g_sql_db), for the rules that store
// decides (one_account: cbase/app.h, store.h user_create). teardown closes it.
static char g_sql_db[512];
static void setup_sql(bool one_account) {
    setup_with(true);
    cb_auth_free(g_ctx.auth);
    auth_fakestore_free(g_ctx.store);
    char dir[400];
    T_EQ_INT(tp_tempdir(dir, sizeof dir), 0);
    snprintf(g_sql_db, sizeof g_sql_db, "%s/oauth-flow.sqlite", dir);
    T_EQ_INT(t_open_sqlite(g_sql_db, &g_ctx.store), CB_OK);
    g_ctx.store->one_account = one_account;
    T_EQ_INT(cb_auth_new(&g_ctx, &g_ctx.auth), CB_OK);
}

static void teardown(void) {
    cb_auth_now = cb_now_ms;
    cb_router_free(g_ctx.router);
    cb_auth_free(g_ctx.auth);
    if (g_sql_db[0]) {
        cb_store_close(g_ctx.store);
        g_sql_db[0] = 0;
    } else {
        auth_fakestore_free(g_ctx.store);
    }
    memset(&g_ctx, 0, sizeof g_ctx);
}

// ---- one request ------------------------------------------------------------------------------------

typedef struct {
    int    status;
    char   body[24576];
    size_t len;
    char   headers[4096];
} answer;
static answer g_a;
static const char *g_peer = "203.0.113.9";

typedef struct {
    const char *method, *path, *query, *content_type, *authorization, *bearer, *body;
} rq;

static int g_oauth_answers;
static bool has_header(const char *name, const char *value);

static int send_rq(rq q) {
    cb_http_req r;
    memset(&r, 0, sizeof r);
    cb_strlcpy(r.method, q.method, sizeof r.method);
    r.meth = (uint8_t)cb_http_method_id(q.method);
    r.path = q.path;
    r.query = q.query ? q.query : "";
    r.minor = 1;
    char authz[2300];
    if (q.bearer) {
        snprintf(authz, sizeof authz, "Bearer %s", q.bearer);
        r.headers[r.n_headers++] = (cb_http_header){ "Authorization", authz };
    } else if (q.authorization) {
        r.headers[r.n_headers++] = (cb_http_header){ "Authorization", q.authorization };
    }
    if (q.content_type) r.headers[r.n_headers++] = (cb_http_header){ "Content-Type", q.content_type };
    if (g_peer) cb_strlcpy(r.peer, g_peer, sizeof r.peer);
    r.body = (const uint8_t *)q.body;
    r.body_len = q.body ? strlen(q.body) : 0;
    cb_http_res res;
    cb_res_init(&res);
    cb_handle(&g_ctx, &r, &res);
    memset(&g_a, 0, sizeof g_a);
    g_a.status = res.status;
    cb_strlcpy(g_a.headers, cb_buf_cstr(&res.headers), sizeof g_a.headers);
    g_a.len = res.body.len < sizeof g_a.body - 1 ? res.body.len : 0;
    if (g_a.len) memcpy(g_a.body, res.body.p, g_a.len);
    cb_res_free(&res);
    // EVERY answer of every OAuth route is no-store, whatever its outcome: checked on each request this file sends.
    if (g_a.status != 405 && strcmp(q.method, "OPTIONS") != 0 &&
        (strncmp(q.path, "/authorize", 10) == 0 || strncmp(q.path, "/token", 6) == 0 || strncmp(q.path, "/revoke", 7) == 0 ||
        strncmp(q.path, "/register", 9) == 0 || strncmp(q.path, "/.well-known/oauth", 18) == 0)) {
        g_oauth_answers++;
        t_report(has_header("Cache-Control", "no-store"), __FILE__, __LINE__, "an OAuth answer is Cache-Control: no-store");
    }
    return g_a.status;
}

#define FORM "application/x-www-form-urlencoded"
static int post(const char *path, const char *body) {
    return send_rq((rq){ .method = "POST", .path = path, .content_type = FORM, .body = body });
}
static int get_authorize(const char *query) { return send_rq((rq){ .method = "GET", .path = "/authorize", .query = query }); }

static bool has_header(const char *name, const char *value) {
    char line[1500];
    snprintf(line, sizeof line, "%s: %s\r\n", name, value);
    const char *p = g_a.headers;
    size_t n = strlen(line);
    while ((p = strstr(p, line)) != NULL) {
        if (p == g_a.headers || p[-1] == '\n') return true;
        p += n;
    }
    return false;
}
static bool no_header(const char *name) {
    char key[96];
    snprintf(key, sizeof key, "%s: ", name);
    for (const char *p = g_a.headers; (p = strstr(p, key)) != NULL; p++)
        if (p == g_a.headers || p[-1] == '\n') return false;
    return true;
}
static const char *header_value(const char *name, char *out, size_t cap) {
    char key[96];
    snprintf(key, sizeof key, "%s: ", name);
    out[0] = 0;
    for (const char *p = g_a.headers; (p = strstr(p, key)) != NULL; p++) {
        if (p != g_a.headers && p[-1] != '\n') continue;
        p += strlen(key);
        size_t n = strcspn(p, "\r");
        if (n >= cap) n = cap - 1;
        memcpy(out, p, n);
        out[n] = 0;
        break;
    }
    return out;
}

// ---- reading what came back --------------------------------------------------------------------------

// The value of a hidden field of the page in the last answer (as the page wrote it: escaped), or "".
static const char *hidden_of(const char *name, char *out, size_t cap) {
    char key[96];
    snprintf(key, sizeof key, "<input type=\"hidden\" name=\"%s\" value=\"", name);
    out[0] = 0;
    const char *p = strstr(g_a.body, key);
    if (!p) return out;
    p += strlen(key);
    size_t n = strcspn(p, "\"");
    if (n >= cap) n = cap - 1;
    memcpy(out, p, n);
    out[n] = 0;
    return out;
}

// A parameter of the Location header's query, percent-decoded, or "".
static const char *loc_param(const char *name, char *out, size_t cap) {
    char loc[2048];
    header_value("Location", loc, sizeof loc);
    out[0] = 0;
    const char *q = strchr(loc, '?');
    if (!q) return out;
    size_t nl = strlen(name);
    for (q++; *q;) {
        size_t n = strcspn(q, "&");
        if (n > nl && memcmp(q, name, nl) == 0 && q[nl] == '=') {
            int d = cb_url_decode(q + nl + 1, n - nl - 1, out, cap, false);
            if (d < 0) out[0] = 0;
            return out;
        }
        q += n + (q[n] == '&');
    }
    return out;
}

// A string member of the last JSON body (no escapes in what the tests read), or "".
static const char *member(const char *name, char *out, size_t cap) {
    char key[64];
    snprintf(key, sizeof key, "\"%s\":\"", name);
    out[0] = 0;
    const char *p = strstr(g_a.body, key);
    if (!p) return out;
    p += strlen(key);
    size_t n = strcspn(p, "\"");
    if (n >= cap) n = cap - 1;
    memcpy(out, p, n);
    out[n] = 0;
    return out;
}

// ---- building requests -------------------------------------------------------------------------------

// A form body or query being written: each value percent-encoded.
typedef struct { cb_buf b; } form;
static void f_init(form *f) { cb_buf_init(&f->b); }
static void f_add(form *f, const char *k, const char *v) {
    static const char HEX[] = "0123456789ABCDEF";
    if (f->b.len) cb_buf_putc(&f->b, '&');
    cb_buf_puts(&f->b, k);
    cb_buf_putc(&f->b, '=');
    for (const char *p = v; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~')
            cb_buf_putc(&f->b, (char)c);
        else {
            cb_buf_putc(&f->b, '%');
            cb_buf_putc(&f->b, HEX[c >> 4]);
            cb_buf_putc(&f->b, HEX[c & 15]);
        }
    }
}
static const char *f_str(form *f) { return cb_buf_cstr(&f->b); }
static void f_free(form *f) { cb_buf_free(&f->b); }

// The PKCE pair of RFC 7636 appendix B.
#define VERIFIER  "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
#define CHALLENGE "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

static void challenge_of(const char *verifier, char out[CB_PKCE_CHALLENGE_LEN + 1]) {
    unsigned char d[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char *)verifier, strlen(verifier), d);
    b64url_encode(d, sizeof d, out, CB_PKCE_CHALLENGE_LEN + 1);
}

// The authorization request a client sends, as a query. Each field given as NULL is left out.
typedef struct {
    const char *client_id, *redirect_uri, *response_type, *challenge, *method, *scope, *resource, *state;
} authz_args;

static authz_args args_for(const char *client_id) {
    return (authz_args){ .client_id = client_id, .redirect_uri = REDIRECT, .response_type = "code", .challenge = CHALLENGE,
                         .method = "S256", .scope = "mcp", .resource = RESOURCE, .state = "st-1 &x" };
}

static void args_to(const authz_args *a, form *f) {
    f_init(f);
    if (a->client_id) f_add(f, "client_id", a->client_id);
    if (a->redirect_uri) f_add(f, "redirect_uri", a->redirect_uri);
    if (a->response_type) f_add(f, "response_type", a->response_type);
    if (a->challenge) f_add(f, "code_challenge", a->challenge);
    if (a->method) f_add(f, "code_challenge_method", a->method);
    if (a->scope) f_add(f, "scope", a->scope);
    if (a->resource) f_add(f, "resource", a->resource);
    if (a->state) f_add(f, "state", a->state);
}

static int authorize(const authz_args *a) {
    form f;
    args_to(a, &f);
    int st = get_authorize(f_str(&f));
    f_free(&f);
    return st;
}

// ---- accounts and clients ----------------------------------------------------------------------------

static cb_user_row g_row;

static void make_user(const char *name) {
    char email[CB_EMAIL_MAX + 1];
    T_CHECK(cb_auth_name_email(DOMAIN, name, strlen(name), email) > 0);
    cb_session s;
    T_EQ_INT(cb_auth_signup(g_ctx.auth, email, PASSWORD, name, &s), CB_OK);
    T_EQ_INT(cb_auth_user_row(g_ctx.auth, s.user.id, &g_row), CB_OK);
}

// A client registered the way the route does; its id (and secret) are returned. `name` "" is no name.
static void make_client_full(const char *name, const char *method, const char *uris, bool refresh, char id[64], char secret[64]) {
    cb_oauth_register_req q;
    memset(&q, 0, sizeof q);
    char list[600];
    cb_strlcpy(list, uris, sizeof list);
    for (char *p = strtok(list, ","); p && q.n_redirect_uris < 5; p = strtok(NULL, ","))
        cb_strlcpy(q.redirect_uris[q.n_redirect_uris++], p, sizeof q.redirect_uris[0]);
    cb_strlcpy(q.client_name, name, sizeof q.client_name);
    strcpy(q.token_endpoint_auth_method, method);
    strcpy(q.application_type, "web");
    strcpy(q.scope, "mcp");
    q.refresh_token = refresh;
    cb_oauth_registered r;
    T_EQ_INT(cb_oauth_register_client(&g_ctx, &q, &r), CB_OK);
    cb_strlcpy(id, r.row.client_id, 64);
    cb_strlcpy(secret, r.secret, 64);
}
static void make_client(const char *method, const char *uris, char id[64], char secret[64]) {
    make_client_full("Test Client", method, uris, true, id, secret);
}

// ---- the steps of the flow --------------------------------------------------------------------------

#define N_FIELDS 8
static const char *const FIELD_KEYS[N_FIELDS] = { "response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method",
                                                  "resource", "scope", "state" };
typedef struct {
    char client_id[64], secret[64];
    char fields[N_FIELDS][1024];   // the request fields of the last page, decoded (the page escapes & < > " ' only)
    char csrf[128];                // the last page's csrf field
    char user[64];                 // the consent page's account
    char code[64];
    char access[CB_JWT_MAX], refresh[64];
} flow;

static void unescape(const char *raw, char *dec, size_t cap) {
    size_t n = 0;
    for (const char *p = raw; *p && n < cap - 1;) {
        if (strncmp(p, "&amp;", 5) == 0) { dec[n++] = '&'; p += 5; }
        else if (strncmp(p, "&lt;", 4) == 0) { dec[n++] = '<'; p += 4; }
        else if (strncmp(p, "&gt;", 4) == 0) { dec[n++] = '>'; p += 4; }
        else if (strncmp(p, "&quot;", 6) == 0) { dec[n++] = '"'; p += 6; }
        else if (strncmp(p, "&#39;", 5) == 0) { dec[n++] = '\''; p += 5; }
        else dec[n++] = *p++;
    }
    dec[n] = 0;
}

// Reads the hidden fields of the last page into fl: the request, the csrf, and (the consent page's) the account.
static void take_page(flow *fl) {
    char raw[1024];
    hidden_of("csrf", fl->csrf, sizeof fl->csrf);
    hidden_of("user", fl->user, sizeof fl->user);
    for (int i = 0; i < N_FIELDS; i++) {
        hidden_of(FIELD_KEYS[i], raw, sizeof raw);
        unescape(raw, fl->fields[i], sizeof fl->fields[i]);
    }
}

// Sets one request field of the form to be sent (a hidden field the client of the browser changed).
static void set_field(flow *fl, const char *key, const char *value) {
    for (int i = 0; i < N_FIELDS; i++)
        if (strcmp(FIELD_KEYS[i], key) == 0) cb_strlcpy(fl->fields[i], value, sizeof fl->fields[i]);
}

// The form of the page the client holds, filled in; every field as the page carried it.
static void login_body(const flow *fl, const char *username, const char *password, const char *step, form *f) {
    f_init(f);
    for (int i = 0; i < N_FIELDS; i++) f_add(f, FIELD_KEYS[i], fl->fields[i]);
    f_add(f, "csrf", fl->csrf);
    if (username) f_add(f, "username", username);
    if (password) f_add(f, "password", password);
    if (step) f_add(f, "step", step);
}

static int do_login(flow *fl, const char *username, const char *password) {
    form f;
    login_body(fl, username, password, "login", &f);
    int st = post("/authorize", f_str(&f));
    f_free(&f);
    return st;
}

// The consent form of the last consent page, answered.
static int do_consent(flow *fl, const char *decision) {
    form f;
    login_body(fl, NULL, NULL, "consent", &f);
    f_add(&f, "user", fl->user);
    f_add(&f, "decision", decision);
    int st = post("/authorize", f_str(&f));
    f_free(&f);
    return st;
}

// A client's whole trip to the point of holding a code: authorize, log in as `username`, allow.
static bool get_code(flow *fl, const authz_args *a, const char *username) {
    T_EQ_INT(authorize(a), 200);
    take_page(fl);
    T_EQ_INT(do_login(fl, username, PASSWORD), 200);
    take_page(fl);
    T_CHECK(strstr(g_a.body, "Allow access?") != NULL);
    T_EQ_INT(do_consent(fl, "allow"), 302);
    loc_param("code", fl->code, sizeof fl->code);
    T_EQ_INT(strlen(fl->code), 43);
    return fl->code[0] != 0;
}

static int token_post(const char *body, const char *authorization) {
    return send_rq((rq){ .method = "POST", .path = "/token", .content_type = FORM, .body = body, .authorization = authorization });
}

// Exchanges the code with the right verifier and redirect.
static int exchange(flow *fl, const char *verifier, const char *redirect_uri, const char *authorization) {
    form f;
    f_init(&f);
    f_add(&f, "grant_type", "authorization_code");
    f_add(&f, "code", fl->code);
    f_add(&f, "redirect_uri", redirect_uri);
    f_add(&f, "code_verifier", verifier);
    if (!authorization) f_add(&f, "client_id", fl->client_id);
    int st = token_post(f_str(&f), authorization);
    f_free(&f);
    if (st == 200) {
        member("access_token", fl->access, sizeof fl->access);
        member("refresh_token", fl->refresh, sizeof fl->refresh);
    }
    return st;
}

static int refresh_with(const char *refresh_token, const char *client_id, const char *extra_k, const char *extra_v) {
    form f;
    f_init(&f);
    f_add(&f, "grant_type", "refresh_token");
    f_add(&f, "refresh_token", refresh_token);
    if (client_id) f_add(&f, "client_id", client_id);
    if (extra_k) f_add(&f, extra_k, extra_v);
    int st = token_post(f_str(&f), NULL);
    f_free(&f);
    return st;
}

static int call_mcp(const char *path, const char *access) {
    return send_rq((rq){ .method = "GET", .path = path, .bearer = access });
}

static bool body_has(const char *s) { return strstr(g_a.body, s) != NULL; }

// ---- the exact headers --------------------------------------------------------------------------------

#define CSP "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
// The login and consent pages: their POST can end in the redirect to the client, which a browser holds to
// form-action too, so they name the request's redirect URI there.
#define CSP_TO "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' " REDIRECT "; frame-ancestors 'none'; base-uri 'none'"

// Every header a page of this endpoint carries, exactly, and no cache of it anywhere. A page with the sign-in's
// forms (a step or a decision to post) carries CSP_TO, every other answer CSP.
static void check_page_headers(void) {
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_CHECK(has_header("Pragma", "no-cache"));
    const bool forms = strstr(g_a.body, "name=\"step\"") || strstr(g_a.body, "name=\"decision\"");
    T_CHECK(has_header("Content-Security-Policy", forms ? CSP_TO : CSP));
    T_CHECK(has_header("X-Frame-Options", "DENY"));
    T_CHECK(has_header("Referrer-Policy", "no-referrer"));
    T_CHECK(has_header("X-Content-Type-Options", "nosniff"));
}
static void check_page(void) {
    check_page_headers();
    T_CHECK(has_header("Content-Type", "text/html; charset=utf-8"));
    T_CHECK(!body_has("<script"));
    // Nothing external: no image, frame, link, import or url() (an address appears only as a form's value).
    T_CHECK(!body_has("<img") && !body_has("<iframe") && !body_has("<link") && !body_has("src=") && !body_has("href="));
    T_CHECK(!body_has("url(") && !body_has("@import") && !body_has("<object") && !body_has("<embed"));
}
static void check_json(void) {
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_CHECK(has_header("Pragma", "no-cache"));
    T_CHECK(has_header("Access-Control-Allow-Origin", "*"));
    T_CHECK(has_header("Content-Type", "application/json"));
}

// ===========================================================================================================
// THE TESTS
// ===========================================================================================================

// Both pages' forms post to the issuer's authorize URL (so behind a path prefix they stay inside it), written through the
// page's one escape.
static void forms_post_to_the_issuers_authorize_url(void) {
    static const struct { const char *public_url, *action; } CASES[] = {
        { ISSUER "/", ISSUER "/authorize" },
        { ISSUER, ISSUER "/authorize" },
        { ISSUER "/openloops", ISSUER "/openloops/authorize" },
        { ISSUER "/a/b/", ISSUER "/a/b/authorize" },
        { ISSUER "/a&b", ISSUER "/a&amp;b/authorize" },   // an address goes through the escape like any value
    };
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        g_public_url = CASES[i].public_url;
        setup();
        make_user("ALICE");
        char id[64], secret[64];
        make_client("none", REDIRECT, id, secret);
        authz_args a = args_for(id);
        a.resource = NULL;   // left out: this server's resource, whatever the prefix is
        T_EQ_INT(authorize(&a), 200);
        char want[300];
        snprintf(want, sizeof want, "<form method=\"post\" action=\"%s\">", CASES[i].action);
        T_CHECK(body_has(want));
        flow fl;
        memset(&fl, 0, sizeof fl);
        take_page(&fl);
        T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
        T_CHECK(body_has("<h1>Allow access?</h1>"));
        T_CHECK(body_has(want));
        T_CHECK(!body_has("action=\"/authorize\""));
        teardown();
    }
    g_public_url = ISSUER "/";
}

// The whole trip, by the routes: register (JSON), authorize, log in, consent, exchange the code, call the protected
// route, refresh, revoke. Each step's answer is the one a client reads.
static void the_whole_flow(void) {
    char chal[CB_PKCE_CHALLENGE_LEN + 1];
    challenge_of(VERIFIER, chal);
    T_EQ_STR(chal, CHALLENGE);   // the pair the tests use is a pair
    setup();
    make_user("ALICE");
    T_EQ_INT(send_rq((rq){ .method = "POST", .path = "/register", .content_type = "application/json",
                           .body = "{\"redirect_uris\":[\"" REDIRECT "\"],\"client_name\":\"Claude\",\"token_endpoint_auth_method\":\"none\"}" }),
             201);
    flow fl;
    memset(&fl, 0, sizeof fl);
    member("client_id", fl.client_id, sizeof fl.client_id);
    authz_args a = args_for(fl.client_id);
    // The login page.
    T_EQ_INT(authorize(&a), 200);
    check_page();
    T_CHECK(body_has("<h1>Sign in</h1>"));
    T_CHECK(body_has("An app that calls itself <strong><bdi>Claude</bdi></strong> asks to use your account. "
                     "It sends you back to <strong class=\"host\">claude.ai</strong>."));
    T_CHECK(body_has("autocomplete=\"username\"") && body_has("autocomplete=\"current-password\""));
    T_CHECK(!body_has("Create account"));   // sign-up is off
    char v[1024];
    T_EQ_STR(hidden_of("client_id", v, sizeof v), fl.client_id);
    T_EQ_STR(hidden_of("redirect_uri", v, sizeof v), REDIRECT);
    T_EQ_STR(hidden_of("code_challenge", v, sizeof v), CHALLENGE);
    T_EQ_STR(hidden_of("code_challenge_method", v, sizeof v), "S256");
    T_EQ_STR(hidden_of("resource", v, sizeof v), RESOURCE);
    T_EQ_STR(hidden_of("scope", v, sizeof v), "mcp");
    T_EQ_STR(hidden_of("state", v, sizeof v), "st-1 &amp;x");   // the page's own escape
    T_EQ_INT(strlen(hidden_of("csrf", v, sizeof v)), 55);
    take_page(&fl);
    // The login, then the consent page.
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    check_page();
    T_CHECK(body_has("<h1>Allow access?</h1>"));
    T_CHECK(body_has("<dt>Account</dt><dd>ALICE</dd>"));
    T_CHECK(body_has("<dt>App</dt><dd><strong><bdi>Claude</bdi></strong><span class=\"muted\">The app chose this name. This server has not checked it.</span></dd>"));
    T_CHECK(body_has("<dt>Next</dt><dd>Your browser goes to <strong class=\"host\">claude.ai</strong></dd>"));
    T_CHECK(!body_has("runs on your own computer"));
    T_CHECK(body_has("<dt>Uses</dt><dd>This service&#39;s tools, on your behalf</dd>") && body_has("<dt>Keeps</dt><dd>This access, until it is ended</dd>"));
    T_CHECK(body_has("name=\"decision\" value=\"deny\"") && body_has("name=\"decision\" value=\"allow\""));
    take_page(&fl);
    T_EQ_STR(fl.user, g_row.id);
    T_EQ_INT(strlen(fl.csrf), 55);
    // Allow: a 302 to the redirect URI with a code, the state and the issuer, and nothing cached.
    T_EQ_INT(do_consent(&fl, "allow"), 302);
    check_page_headers();
    char loc[2048], st[256], iss[256];
    header_value("Location", loc, sizeof loc);
    T_CHECK(strncmp(loc, REDIRECT "?code=", sizeof REDIRECT "?code=" - 1) == 0);
    T_EQ_STR(loc_param("state", st, sizeof st), "st-1 &x");
    T_EQ_STR(loc_param("iss", iss, sizeof iss), ISSUER);
    T_EQ_STR(loc_param("error", v, sizeof v), "");
    loc_param("code", fl.code, sizeof fl.code);
    T_EQ_INT(strlen(fl.code), 43);
    // The store keeps the code's hash only.
    char hash[65];
    cb_oauth_sha256_hex(fl.code, hash);
    cb_oauth_code_row row;
    T_EQ_INT(auth_fakestore_code(g_ctx.store, hash, &row), CB_OK);
    T_EQ_STR(row.client_id, fl.client_id);
    T_EQ_STR(row.redirect_uri, REDIRECT);
    T_EQ_STR(row.challenge, CHALLENGE);
    T_EQ_STR(row.resource, RESOURCE);
    T_EQ_STR(row.scope, "mcp");
    T_EQ_STR(row.user_id, g_row.id);
    T_EQ_INT(row.created_at, g_now);
    T_EQ_INT(row.valid_until, g_now + 60000);
    T_EQ_INT(row.expires_at, g_now + 60000 + 600000);
    T_CHECK(!row.used);
    T_EQ_STR(row.session_id, "");
    T_EQ_INT(auth_fakestore_code(g_ctx.store, fl.code, &row), CB_E_NOT_FOUND);   // the code itself is nowhere
    // The token endpoint.
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 200);
    check_json();
    char scope[64], type[32], ttl[32];
    T_EQ_STR(member("token_type", type, sizeof type), "Bearer");
    T_EQ_STR(member("scope", scope, sizeof scope), "mcp");
    T_CHECK(strstr(g_a.body, "\"expires_in\":3600") != NULL);
    T_CHECK(strncmp(fl.refresh, "o1.", 3) == 0);
    T_CHECK(fl.access[0] != 0);
    (void)ttl;
    T_EQ_INT(auth_fakestore_code(g_ctx.store, hash, &row), CB_OK);
    T_CHECK(row.used);
    T_CHECK(row.session_id[0] != 0);                      // bound to the session it made
    // The protected route takes the token.
    T_EQ_INT(call_mcp("/mcp", fl.access), 200);
    T_EQ_STR(g_a.body, "hello ALICE");
    // Refresh: a new pair, the old refresh token spent, the new access token good.
    T_EQ_INT(refresh_with(fl.refresh, fl.client_id, NULL, NULL), 200);
    check_json();
    char access2[CB_JWT_MAX], refresh2[64];
    member("access_token", access2, sizeof access2);
    member("refresh_token", refresh2, sizeof refresh2);
    T_CHECK(strcmp(refresh2, fl.refresh) != 0 && strncmp(refresh2, "o1.", 3) == 0);
    T_EQ_STR(member("scope", scope, sizeof scope), "mcp");
    T_EQ_INT(call_mcp("/mcp", access2), 200);
    // Revoke the newest refresh token: the session ends, access tokens and all.
    form f;
    f_init(&f);
    f_add(&f, "token", refresh2);
    f_add(&f, "token_type_hint", "refresh_token");
    f_add(&f, "client_id", fl.client_id);
    T_EQ_INT(post("/revoke", f_str(&f)), 200);
    f_free(&f);
    T_EQ_INT(g_a.len, 0);
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_EQ_INT(call_mcp("/mcp", access2), 401);
    T_EQ_INT(call_mcp("/mcp", fl.access), 401);
    T_EQ_INT(refresh_with(refresh2, fl.client_id, NULL, NULL), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_grant");
    teardown();
}


// A new client and a user, ready for a trip: the id lands in fl.
static void fresh(flow *fl, const char *method, const char *uris) {
    memset(fl, 0, sizeof *fl);
    make_user("ALICE");
    make_client(method, uris, fl->client_id, fl->secret);
}

static bool answered_with_no_location(void) { return no_header("Location"); }

// A registered URI is matched exactly: each near miss is an error PAGE (400), never a redirect, and so is a client
// that is not registered; the page says nothing about which of the two it was.
static void redirect_and_client_are_judged_first(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    const char *bad[] = { REDIRECT "/", "https://claude.ai:443/api/mcp/auth_callback", "https://CLAUDE.ai/api/mcp/auth_callback",
                          REDIRECT "?x=1", REDIRECT "#frag", "http://claude.ai/api/mcp/auth_callback", "", "https://evil.example/cb" };
    char first[sizeof g_a.body] = "";
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        authz_args a = args_for(fl.client_id);
        a.redirect_uri = bad[i][0] ? bad[i] : NULL;
        T_EQ_INT(authorize(&a), 400);
        T_CHECK(answered_with_no_location());
        check_page();
        T_CHECK(body_has("This link is not valid") || body_has("not valid") || body_has("<h1>"));
        if (i == 0) cb_strlcpy(first, g_a.body, sizeof first);
        else T_EQ_STR(g_a.body, first);   // one page for every cause
    }
    authz_args a = args_for("c_unregistered0000000000");
    T_EQ_INT(authorize(&a), 400);
    T_CHECK(answered_with_no_location());
    T_EQ_STR(g_a.body, first);
    a = args_for(NULL);
    T_EQ_INT(authorize(&a), 400);
    T_CHECK(answered_with_no_location());
    // The same through the POST.
    form f;
    args_to(&(authz_args){ .client_id = "c_unregistered0000000000", .redirect_uri = REDIRECT, .response_type = "code",
                           .challenge = CHALLENGE, .method = "S256" }, &f);
    f_add(&f, "step", "login");
    T_EQ_INT(post("/authorize", f_str(&f)), 400);
    T_CHECK(answered_with_no_location());
    f_free(&f);
    // The registered one still gets its page.
    a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    teardown();
}

// After the client and the redirect are right, every refusal is a redirect to that URI with error, a sentence, the
// state and iss.
static void later_errors_redirect(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    struct { const char *what; authz_args a; const char *error; } cases[8];
    int n = 0;
    authz_args a = args_for(fl.client_id);
    a.response_type = "token"; cases[n++] = (typeof(cases[0])){ "implicit", a, "unsupported_response_type" };
    a = args_for(fl.client_id); a.method = "plain"; cases[n++] = (typeof(cases[0])){ "plain", a, "invalid_request" };
    a = args_for(fl.client_id); a.method = NULL; cases[n++] = (typeof(cases[0])){ "no method", a, "invalid_request" };
    a = args_for(fl.client_id); a.challenge = NULL; cases[n++] = (typeof(cases[0])){ "no challenge", a, "invalid_request" };
    a = args_for(fl.client_id); a.challenge = "short"; cases[n++] = (typeof(cases[0])){ "short challenge", a, "invalid_request" };
    a = args_for(fl.client_id); a.scope = "admin"; cases[n++] = (typeof(cases[0])){ "scope", a, "invalid_scope" };
    a = args_for(fl.client_id); a.resource = "https://other.example/mcp"; cases[n++] = (typeof(cases[0])){ "resource", a, "invalid_target" };
    a = args_for(fl.client_id); a.state = "bad\x01state"; cases[n++] = (typeof(cases[0])){ "state", a, "invalid_request" };
    for (int i = 0; i < n; i++) {
        T_EQ_INT(authorize(&cases[i].a), 302);
        check_page_headers();
        char loc[2048], v[512];
        header_value("Location", loc, sizeof loc);
        T_CHECK(strncmp(loc, REDIRECT "?error=", sizeof REDIRECT "?error=" - 1) == 0);
        T_EQ_STR(loc_param("error", v, sizeof v), cases[i].error);
        T_CHECK(loc_param("error_description", v, sizeof v)[0] != 0);
        T_EQ_STR(loc_param("iss", v, sizeof v), ISSUER);
        if (i == n - 1) T_EQ_STR(loc_param("state", v, sizeof v), "");   // an unprintable state is not echoed
        else T_EQ_STR(loc_param("state", v, sizeof v), "st-1 &x");
        T_CHECK(!strstr(loc, "code="));
    }
    // A missing resource and a missing scope take this server's.
    a = args_for(fl.client_id); a.resource = NULL; a.scope = NULL;
    T_EQ_INT(authorize(&a), 200);
    char v[256];
    T_EQ_STR(hidden_of("resource", v, sizeof v), RESOURCE);
    T_EQ_STR(hidden_of("scope", v, sizeof v), "mcp");
    // offline_access is accepted and dropped.
    a = args_for(fl.client_id); a.scope = "mcp offline_access";
    T_EQ_INT(authorize(&a), 200);
    T_EQ_STR(hidden_of("scope", v, sizeof v), "mcp");
    teardown();
}

// The code's checks at the token endpoint.
static void code_exchange_refusals(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT "," LOOPBACK);
    authz_args a = args_for(fl.client_id);
    char v[256];

    // The wrong verifier: invalid_grant, and the code is spent (a second try with the right one fails too).
    T_CHECK(get_code(&fl, &a, "alice"));
    T_EQ_INT(exchange(&fl, "x-wrong-verifier-wrong-verifier-wrong-verifier", REDIRECT, NULL), 400);
    check_json();
    T_EQ_STR(member("error", v, sizeof v), "invalid_grant");
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_grant");
    // A verifier that is not even the right shape.
    T_CHECK(get_code(&fl, &a, "alice"));
    T_EQ_INT(exchange(&fl, "short", REDIRECT, NULL), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_grant");

    // Another redirect_uri (registered, but not the one the code was issued for).
    T_CHECK(get_code(&fl, &a, "alice"));
    T_EQ_INT(exchange(&fl, VERIFIER, LOOPBACK, NULL), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_grant");

    // Another client presents the code.
    T_CHECK(get_code(&fl, &a, "alice"));
    char other[64], osecret[64];
    make_client("none", REDIRECT, other, osecret);
    flow of = fl;
    cb_strlcpy(of.client_id, other, sizeof of.client_id);
    T_EQ_INT(exchange(&of, VERIFIER, REDIRECT, NULL), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_grant");

    // An expired code (the clock past the ttl).
    T_CHECK(get_code(&fl, &a, "alice"));
    g_now += 61000;
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_grant");
    g_now -= 61000;
    // valid_until is the first moment it is no good: one millisecond before it works, at it does not.
    T_CHECK(get_code(&fl, &a, "alice"));
    g_now += 59999;
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 200);
    g_now -= 59999;
    T_CHECK(get_code(&fl, &a, "alice"));
    g_now += 60000;
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 400);
    g_now -= 60000;

    // The resource of the exchange must be this server's (invalid_target); the code is then spent.
    T_CHECK(get_code(&fl, &a, "alice"));
    form f;
    f_init(&f);
    f_add(&f, "grant_type", "authorization_code"); f_add(&f, "code", fl.code); f_add(&f, "redirect_uri", REDIRECT);
    f_add(&f, "code_verifier", VERIFIER); f_add(&f, "client_id", fl.client_id); f_add(&f, "resource", "https://other.example/mcp");
    T_EQ_INT(token_post(f_str(&f), NULL), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_target");
    f_free(&f);

    // Missing parts and a wrong grant type.
    T_EQ_INT(token_post("grant_type=authorization_code", NULL), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_request");
    {
        char b[160];
        snprintf(b, sizeof b, "grant_type=password&client_id=%s", fl.client_id);
        T_EQ_INT(token_post(b, NULL), 400);
        T_EQ_STR(member("error", v, sizeof v), "unsupported_grant_type");
    }
    T_EQ_INT(token_post("grant_type=password&client_id=c_nope0000000000000000", NULL), 401);   // the client is judged first
    T_EQ_STR(member("error", v, sizeof v), "invalid_client");
    T_EQ_INT(token_post("", NULL), 400);
    T_EQ_INT(send_rq((rq){ .method = "POST", .path = "/token", .content_type = "application/json", .body = "{}" }), 400);
    T_EQ_INT(token_post("grant_type=authorization_code&code=a&redirect_uri=b&code_verifier=c&client_id=c_nope0000000000000000", NULL), 401);
    T_EQ_STR(member("error", v, sizeof v), "invalid_client");
    teardown();
}

// A code that is presented twice: the second try is invalid_grant AND ends the session the first made.
static void replay_revokes_the_session(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_CHECK(get_code(&fl, &a, "alice"));
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 200);
    char access[CB_JWT_MAX], refresh[64];
    cb_strlcpy(access, fl.access, sizeof access);
    cb_strlcpy(refresh, fl.refresh, sizeof refresh);
    T_EQ_INT(call_mcp("/mcp", access), 200);
    uint64_t seq = cb_log_last_seq();
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 400);
    char v[64];
    T_EQ_STR(member("error", v, sizeof v), "invalid_grant");
    T_EQ_INT(call_mcp("/mcp", access), 401);                 // the first session is gone
    T_EQ_INT(refresh_with(refresh, fl.client_id, NULL, NULL), 400);
    // The log says it, by client, with no secret in it.
    cb_log_entry e[64];
    size_t n = cb_log_read(seq, CB_LOG_DEBUG, e, 64);
    bool seen = false;
    for (size_t i = 0; i < n; i++) if (strstr(e[i].msg, "oauth code used twice: client ")) seen = true;
    T_CHECK(seen);
    teardown();
}

// A forged code row (stored with a plain challenge, as no authorize could make): the token endpoint refuses it too.
static void plain_never_works(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    const char *code = "forged-code-forged-code-forged-code-0000000";
    char hash[65];
    cb_oauth_sha256_hex(code, hash);
    cb_oauth_code_row row;
    memset(&row, 0, sizeof row);
    cb_strlcpy(row.code_hash, hash, sizeof row.code_hash);
    cb_strlcpy(row.client_id, fl.client_id, sizeof row.client_id);
    cb_strlcpy(row.redirect_uri, REDIRECT, sizeof row.redirect_uri);
    cb_strlcpy(row.challenge, VERIFIER, sizeof row.challenge);   // the verifier itself: what "plain" would compare
    cb_strlcpy(row.resource, RESOURCE, sizeof row.resource);
    cb_strlcpy(row.scope, "mcp", sizeof row.scope);
    cb_strlcpy(row.user_id, g_row.id, sizeof row.user_id);
    row.created_at = g_now;
    row.valid_until = g_now + 60000;
    row.expires_at = g_now + 600000;
    T_EQ_INT(g_ctx.store->ops->oauth_code_put(g_ctx.store, &row), CB_OK);
    cb_strlcpy(fl.code, code, sizeof fl.code);
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 400);
    char v[64];
    T_EQ_STR(member("error", v, sizeof v), "invalid_grant");
    teardown();
}

// Refresh: the new pair, reuse of the spent token, the audience and the scope.
static void refresh_rotation_and_mismatches(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_CHECK(get_code(&fl, &a, "alice"));
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 200);
    char v[128];
    // A resource that is not this server's, a scope wider than granted: refused, and the token is NOT spent.
    T_EQ_INT(refresh_with(fl.refresh, fl.client_id, "resource", "https://other.example/mcp"), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_target");
    check_json();
    T_EQ_INT(refresh_with(fl.refresh, fl.client_id, "scope", "mcp admin"), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_scope");
    // Another client cannot use it.
    char other[64], osecret[64];
    make_client("none", REDIRECT, other, osecret);
    T_EQ_INT(refresh_with(fl.refresh, other, NULL, NULL), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_grant");
    // Still good for its own client: with a narrower scope, offline_access ignored.
    T_EQ_INT(refresh_with(fl.refresh, fl.client_id, "scope", "mcp offline_access"), 200);
    char r2[64], acc2[CB_JWT_MAX];
    member("refresh_token", r2, sizeof r2);
    member("access_token", acc2, sizeof acc2);
    T_EQ_INT(call_mcp("/mcp", acc2), 200);
    // The spent token inside the grace (a client that lost the answer retries): a new pair; past it, reuse is theft
    // and the session is revoked.
    g_now += 2000;
    T_EQ_INT(refresh_with(fl.refresh, fl.client_id, NULL, NULL), 200);
    g_now += 20000;
    T_EQ_INT(refresh_with(fl.refresh, fl.client_id, NULL, NULL), 400);
    T_EQ_INT(call_mcp("/mcp", acc2), 401);
    T_EQ_INT(refresh_with(r2, fl.client_id, NULL, NULL), 400);
    // A nonsense token; a missing one.
    T_EQ_INT(refresh_with("o1.nonsense", fl.client_id, NULL, NULL), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_grant");
    {
        char b[160];
        snprintf(b, sizeof b, "grant_type=refresh_token&client_id=%s", fl.client_id);
        T_EQ_INT(token_post(b, NULL), 400);
        T_EQ_STR(member("error", v, sizeof v), "invalid_request");
    }
    teardown();
}

// A client that is used never expires: the consent, a code exchange and a refresh each move its retention on.
// The times are the consent's C, the exchange's C+50 s and a refresh's: the first refresh comes after C + keep (so only
// the exchange's touch keeps the client), the second after the exchange's retention ended (so only the first refresh's does).
static void a_used_client_is_kept(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_CHECK(get_code(&fl, &a, "alice"));
    const int64_t consent = g_now;
    g_now += 50000;
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 200);
    g_now = consent + CB_OAUTH_CLIENT_KEEP_MS + 10000;
    T_EQ_INT(refresh_with(fl.refresh, fl.client_id, NULL, NULL), 200);
    member("refresh_token", fl.refresh, sizeof fl.refresh);
    g_now = consent + CB_OAUTH_CLIENT_KEEP_MS + 100000;
    T_EQ_INT(refresh_with(fl.refresh, fl.client_id, NULL, NULL), 200);
    // Unused for the whole retention, the client is gone.
    g_now += CB_OAUTH_CLIENT_KEEP_MS + 1000;
    member("refresh_token", fl.refresh, sizeof fl.refresh);
    char v[128];
    T_EQ_INT(refresh_with(fl.refresh, fl.client_id, NULL, NULL), 401);
    T_EQ_STR(member("error", v, sizeof v), "invalid_client");
    teardown();
}

// A store that fails answers the client with a page or an error it can act on: busy and unavailable are 503, the rest 500.
static int g_code_rc;
static int fail_code_put(cb_store *s, const cb_oauth_code_row *r) { (void)s; (void)r; return g_code_rc; }
static int fail_code_take(cb_store *s, const char *hash, int64_t now, cb_oauth_code_row *out) {
    (void)s; (void)hash; (void)now; (void)out;
    return g_code_rc;
}

static void a_failing_store_is_answered(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    take_page(&fl);
    const cb_store_ops *real = g_ctx.store->ops;
    cb_store_ops broken = *real;
    broken.oauth_code_put = fail_code_put;
    broken.oauth_code_take = fail_code_take;
    g_ctx.store->ops = &broken;
    // The consent page: the code cannot be saved.
    g_code_rc = CB_E_BUSY;
    T_EQ_INT(do_consent(&fl, "allow"), 503);
    T_CHECK(strstr(g_a.headers, "Retry-After") != NULL);
    T_CHECK(answered_with_no_location());
    g_code_rc = CB_E_STATE;
    T_EQ_INT(do_consent(&fl, "allow"), 503);
    g_code_rc = CB_E_DB;
    T_EQ_INT(do_consent(&fl, "allow"), 500);
    T_CHECK(body_has("Something went wrong"));
    T_CHECK(answered_with_no_location());
    // The token endpoint: the code cannot be read.
    g_ctx.store->ops = real;
    flow ok = fl;
    T_CHECK(get_code(&ok, &a, "alice"));
    g_ctx.store->ops = &broken;
    char v[128];
    g_code_rc = CB_E_BUSY;
    T_EQ_INT(exchange(&ok, VERIFIER, REDIRECT, NULL), 503);
    T_EQ_STR(member("error", v, sizeof v), "temporarily_unavailable");
    g_code_rc = CB_E_NOTIMPL;
    T_EQ_INT(exchange(&ok, VERIFIER, REDIRECT, NULL), 503);
    g_code_rc = CB_E_DB;
    T_EQ_INT(exchange(&ok, VERIFIER, REDIRECT, NULL), 500);
    T_EQ_STR(member("error", v, sizeof v), "server_error");
    g_ctx.store->ops = real;
    teardown();
}

// A client registered with no refresh_token grant cannot use it.
static void refresh_needs_the_grant(void) {
    setup();
    flow fl;
    memset(&fl, 0, sizeof fl);
    make_user("ALICE");
    make_client_full("", "none", REDIRECT, false, fl.client_id, fl.secret);
    authz_args a = args_for(fl.client_id);
    T_CHECK(get_code(&fl, &a, "alice"));
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 200);
    T_EQ_INT(refresh_with("o1.whatever", fl.client_id, NULL, NULL), 400);
    char v[64];
    T_EQ_STR(member("error", v, sizeof v), "unauthorized_client");
    teardown();
}

// The audience: a token for this server's resource is refused by a route that wants another (cb_oauth_require).
static void scopes_are_checked_by_the_route(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_CHECK(get_code(&fl, &a, "alice"));
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 200);
    T_EQ_INT(call_mcp("/mcp", fl.access), 200);
    T_EQ_INT(call_mcp("/mcp-read", fl.access), 403);   // needs "read", which was not granted
    char h[512];
    T_CHECK(strstr(header_value("WWW-Authenticate", h, sizeof h), "insufficient_scope") != NULL);
    T_EQ_INT(call_mcp("/mcp", NULL), 401);
    T_EQ_INT(call_mcp("/mcp", "garbage"), 401);
    teardown();
}

// The form token: what a login or consent POST needs.
static void csrf_is_required_and_bound(void) {
    setup();
    strcpy(g_cfg.oauth_scopes, "mcp read");   // a second scope, so the scope a form carries can change and still be valid
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    form f;
    int checks_before = auth_fakestore_fail_writes(g_ctx.store);
    // Missing.
    login_body(&fl, "alice", PASSWORD, "login", &f);
    {
        flow no = fl; no.csrf[0] = 0;
        f_free(&f);
        login_body(&no, "alice", PASSWORD, "login", &f);
    }
    int st = post("/authorize", f_str(&f));
    f_free(&f);
    T_EQ_INT(st, 403);
    check_page();
    T_CHECK(body_has("<h1>This page is too old</h1>") && body_has("Go back to the app and connect again."));
    T_CHECK(answered_with_no_location());
    // Wrong (garbage, and a flipped byte of a real one).
    flow bad = fl;
    cb_strlcpy(bad.csrf, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", sizeof bad.csrf);
    T_EQ_INT(do_login(&bad, "alice", PASSWORD), 403);
    bad = fl;
    bad.csrf[10] = bad.csrf[10] == 'A' ? 'B' : 'A';
    T_EQ_INT(do_login(&bad, "alice", PASSWORD), 403);
    // Made for another request: every field a different value breaks it.
    for (int i = 0; i < N_FIELDS; i++) {
        if (strcmp(FIELD_KEYS[i], "response_type") == 0 || strcmp(FIELD_KEYS[i], "code_challenge_method") == 0) continue;
        bad = fl;
        if (strcmp(FIELD_KEYS[i], "client_id") == 0) { char o[64], s[64]; make_client("none", REDIRECT, o, s); set_field(&bad, "client_id", o); }
        else if (strcmp(FIELD_KEYS[i], "redirect_uri") == 0) { char o[64], s[64]; make_client("none", REDIRECT "," LOOPBACK, o, s); set_field(&bad, "client_id", o); set_field(&bad, "redirect_uri", LOOPBACK); }
        else if (strcmp(FIELD_KEYS[i], "code_challenge") == 0) {
            char c2[CB_PKCE_CHALLENGE_LEN + 1];
            challenge_of("another-verifier-another-verifier-another-1234", c2);
            set_field(&bad, "code_challenge", c2);
        }
        else if (strcmp(FIELD_KEYS[i], "resource") == 0) continue;   // only this server's is valid: refused as a request, whatever the token
        else if (strcmp(FIELD_KEYS[i], "scope") == 0) set_field(&bad, "scope", "mcp read");
        else set_field(&bad, "state", "other");
        int s2 = do_login(&bad, "alice", PASSWORD);
        if (s2 != 403) fprintf(stderr, "     field %s gave %d\n", FIELD_KEYS[i], s2);
        T_EQ_INT(s2, 403);   // never a consent page for a request the token was not made for
    }
    // Expired: 15 minutes for the login form.
    g_now += 900000;
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);   // the last second
    g_now += 1000;
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 403);
    g_now -= 901000;
    // A consent token is not a login token, and the other way round.
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    flow consent = fl;
    take_page(&consent);
    flow cross = consent;
    cb_strlcpy(cross.csrf, fl.csrf, sizeof cross.csrf);   // the login token on the consent form
    T_EQ_INT(do_consent(&cross, "allow"), 403);
    T_EQ_INT(do_consent(&consent, "allow"), 302);
    // The consent token expires after 5 minutes.
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    take_page(&fl);
    g_now += 301000;
    T_EQ_INT(do_consent(&fl, "allow"), 403);
    // The consent token of one account does not allow another's (the user field is bound).
    g_now -= 301000;
    make_user("BOB");
    cb_user_row bob = g_row;
    cb_user_row al;
    T_EQ_INT(cb_auth_user_row(g_ctx.auth, bob.id, &al), CB_OK);
    flow swap = fl;
    cb_strlcpy(swap.user, bob.id, sizeof swap.user);
    T_EQ_INT(do_consent(&swap, "allow"), 403);
    (void)checks_before;
    teardown();
}

// Writes `page`, which gives back the name alice, into out as it gives back `name` instead.
static const char *with_name(const char *page, const char *name, char *out, size_t cap) {
    static const char FIELD[] = " required value=\"alice\">";
    const char *at = strstr(page, FIELD);
    T_CHECK(at != NULL);
    if (at) snprintf(out, cap, "%.*s required value=\"%s\">%s", (int)(at - page), page, name, at + strlen(FIELD));
    else out[0] = 0;
    return out;
}

// A wrong password and an unknown name look the same, a name that is no name too: the one thing that differs is the name
// that was typed, given back.
static void login_failures_look_alike(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "alice", "wrong-wrong-wrong"), 401);
    check_page();
    T_CHECK(body_has("Wrong username or password"));
    T_CHECK(body_has("name=\"password\""));
    static char wrong[sizeof g_a.body], want[sizeof g_a.body];
    cb_strlcpy(wrong, g_a.body, sizeof wrong);
    int64_t m0 = cb_mono_ms();
    T_EQ_INT(do_login(&fl, "nobody", "wrong-wrong-wrong"), 401);
    T_CHECK(cb_mono_ms() - m0 >= 10);                      // a miss costs a bcrypt too
    T_EQ_STR(g_a.body, with_name(wrong, "nobody", want, sizeof want));   // byte for byte
    T_EQ_INT(do_login(&fl, "not a name!", "wrong-wrong-wrong"), 401);
    T_EQ_STR(g_a.body, with_name(wrong, "not a name!", want, sizeof want));
    T_EQ_INT(do_login(&fl, "", ""), 401);
    T_EQ_INT(do_login(&fl, NULL, NULL), 401);
    teardown();
}

// Guessing through the form is counted as signin counts it: after the free tries the account is locked, and even
// the right password is refused (the same page as any other refusal that is a lock: 429).
static void lockout_through_the_form(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    for (int i = 0; i < CB_AUTH_FAIL_FREE + 1; i++) {
        g_now += 1000;
        T_EQ_INT(do_login(&fl, "alice", "wrong-wrong-wrong"), 401);
    }
    g_now += 1000;
    int64_t m0 = cb_mono_ms();
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 429);
    T_CHECK(cb_mono_ms() - m0 < 10);
    T_CHECK(body_has("Too many attempts"));
    check_page();
    g_now += CB_AUTH_LOCK_BASE_MS + 1000;
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    teardown();
}

// The per-address limit of POST /authorize: 20 per 5 minutes for every step, then the 429 login page, before any
// password check (the sign-in limits behind it are the account endpoints' own).
static void authorize_is_rate_limited(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    flow bad = fl;
    cb_strlcpy(bad.csrf, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", sizeof bad.csrf);
    int ok = 0, limited = 0;
    for (int i = 0; i < 25; i++) {
        int st = do_consent(&bad, "allow");
        if (st == 403) ok++;
        else if (st == 429) limited++;
    }
    T_EQ_INT(ok, 20);
    T_EQ_INT(limited, 5);
    T_CHECK(body_has("Too many attempts"));
    check_page();
    // Another address is its own bucket.
    g_peer = "198.51.100.7";
    T_EQ_INT(do_consent(&bad, "allow"), 403);
    g_peer = "203.0.113.9";
    // Five minutes later the bucket has refilled.
    g_now += 5 * 60000;
    T_EQ_INT(do_consent(&bad, "allow"), 403);
    // The token endpoint: 120 per 5 minutes.
    cb_limits_reset();
    int tok_ok = 0, tok_lim = 0;
    for (int i = 0; i < 125; i++) {
        int st = token_post("grant_type=refresh_token&refresh_token=o1.x&client_id=c_nope0000000000000000", NULL);
        if (st == 429) tok_lim++; else tok_ok++;
    }
    T_EQ_INT(tok_ok, 120);
    T_EQ_INT(tok_lim, 5);
    check_json();
    T_CHECK(has_header("Retry-After", "300") || strstr(g_a.headers, "Retry-After:") != NULL);
    teardown();
}

// Deny sends the client back with access_denied and no code; the sign-up button exists only when it is on.
static void consent_deny_and_signup(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    take_page(&fl);
    T_EQ_INT(do_consent(&fl, "deny"), 302);
    char v[256];
    T_EQ_STR(loc_param("error", v, sizeof v), "access_denied");
    T_EQ_STR(loc_param("code", v, sizeof v), "");
    T_EQ_STR(loc_param("state", v, sizeof v), "st-1 &x");
    T_EQ_STR(loc_param("iss", v, sizeof v), ISSUER);
    // A decision that is neither is an error page.
    T_EQ_INT(do_consent(&fl, "maybe"), 400);
    // Sign-up off: the step is refused and nothing is made.
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    form f;
    login_body(&fl, "newbie", "a-long-enough-password", "signup", &f);
    int rows = auth_fakestore_session_rows(g_ctx.store);
    T_EQ_INT(post("/authorize", f_str(&f)), 400);
    f_free(&f);
    T_EQ_INT(auth_fakestore_session_rows(g_ctx.store), rows);
    teardown();

    setup_with(true);
    memset(&fl, 0, sizeof fl);
    make_client("none", REDIRECT, fl.client_id, fl.secret);
    a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    T_CHECK(body_has("Create account"));
    take_page(&fl);
    login_body(&fl, "newbie", "a-long-enough-password", "signup", &f);
    T_EQ_INT(post("/authorize", f_str(&f)), 200);
    f_free(&f);
    T_CHECK(body_has("<dt>Account</dt><dd>NEWBIE</dd>") && body_has("Allow access?"));
    take_page(&fl);
    T_EQ_INT(do_consent(&fl, "allow"), 302);
    T_EQ_INT(strlen(loc_param("code", v, sizeof v)), 43);
    // A weak password and a taken name are a message on the login page, nothing made.
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    login_body(&fl, "another", "short", "signup", &f);
    T_CHECK(post("/authorize", f_str(&f)) >= 400);
    f_free(&f);
    check_page();
    login_body(&fl, "newbie", "a-long-enough-password", "signup", &f);
    T_CHECK(post("/authorize", f_str(&f)) >= 400);
    f_free(&f);
    teardown();
}

// ONE ACCOUNT (cbase/app.h one_account), on the SQL store: the login page offers sign-up while the store holds no
// account and makes the owner's; from then on it offers none, and a sign-up step sent anyway is the page's
// "Sign-up is closed" (403) with nothing made, while the owner still signs in.
static bool count_user(const cb_user_row *r, void *ud) {
    (void)r;
    (void)ud;
    return true;
}
static int users(void) { return CB_STORE_CALL(g_ctx.store, users_list, "", 0, 0, count_user, NULL); }

static void one_account_login_page(void) {
    setup_sql(true);
    flow fl;
    memset(&fl, 0, sizeof fl);
    make_client("none", REDIRECT, fl.client_id, fl.secret);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    T_CHECK(body_has("Create account"));   // no account yet: the owner's is made here
    take_page(&fl);
    form f;
    login_body(&fl, "owner", "a-long-enough-password", "signup", &f);
    T_EQ_INT(post("/authorize", f_str(&f)), 200);
    f_free(&f);
    T_CHECK(body_has("Allow access?"));
    T_EQ_INT(users(), 1);
    // The account exists: no sign-up offered.
    T_EQ_INT(authorize(&a), 200);
    T_CHECK(!body_has("Create account"));
    T_CHECK(body_has("Sign in"));
    // A sign-up step sent anyway: the store refuses it, the page says so, nothing is made.
    take_page(&fl);
    login_body(&fl, "second", "a-long-enough-password", "signup", &f);
    T_EQ_INT(post("/authorize", f_str(&f)), 403);
    f_free(&f);
    T_CHECK(body_has("Sign-up is closed"));
    T_CHECK(!body_has("Create account"));
    check_page();
    T_EQ_INT(users(), 1);
    // The owner signs in as ever.
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "owner", "a-long-enough-password"), 200);
    T_CHECK(body_has("Allow access?"));
    teardown();
}

// Without the rule, the same page on the same store keeps offering sign-up and makes a second account.
static void one_account_unset_login_page(void) {
    setup_sql(false);
    flow fl;
    memset(&fl, 0, sizeof fl);
    make_client("none", REDIRECT, fl.client_id, fl.secret);
    authz_args a = args_for(fl.client_id);
    form f;
    const char *const names[] = { "first", "second" };
    for (int i = 0; i < 2; i++) {
        T_EQ_INT(authorize(&a), 200);
        T_CHECK(body_has("Create account"));
        take_page(&fl);
        login_body(&fl, names[i], "a-long-enough-password", "signup", &f);
        T_EQ_INT(post("/authorize", f_str(&f)), 200);
        f_free(&f);
        T_EQ_INT(users(), i + 1);
    }
    teardown();
}

// A confidential client: the secret by Basic or in the body; wrong or missing is 401 invalid_client.
static void client_authentication(void) {
    setup();
    flow fl;
    fresh(&fl, "client_secret_basic", REDIRECT);
    T_CHECK(fl.secret[0] != 0);
    authz_args a = args_for(fl.client_id);
    char v[128], basic[272], raw[200];
    snprintf(raw, sizeof raw, "%s:%s", fl.client_id, fl.secret);
    char b64[260];
    b64_encode((const unsigned char *)raw, strlen(raw), b64, sizeof b64);
    snprintf(basic, sizeof basic, "Basic %s", b64);
    // Right secret by Basic.
    T_CHECK(get_code(&fl, &a, "alice"));
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, basic), 200);
    // The secret in the body.
    T_CHECK(get_code(&fl, &a, "alice"));
    form f;
    f_init(&f);
    f_add(&f, "grant_type", "authorization_code"); f_add(&f, "code", fl.code); f_add(&f, "redirect_uri", REDIRECT);
    f_add(&f, "code_verifier", VERIFIER); f_add(&f, "client_id", fl.client_id); f_add(&f, "client_secret", fl.secret);
    T_EQ_INT(token_post(f_str(&f), NULL), 200);
    f_free(&f);
    // None, wrong (Basic: with the challenge header), wrong in the body.
    T_CHECK(get_code(&fl, &a, "alice"));
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 401);
    T_EQ_STR(member("error", v, sizeof v), "invalid_client");
    T_CHECK(no_header("WWW-Authenticate"));
    snprintf(raw, sizeof raw, "%s:%s", fl.client_id, "wrong-secret");
    b64_encode((const unsigned char *)raw, strlen(raw), b64, sizeof b64);
    snprintf(basic, sizeof basic, "Basic %s", b64);
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, basic), 401);
    T_CHECK(has_header("WWW-Authenticate", "Basic realm=\"oauth\""));
    check_json();
    // A failed authentication did not spend the code.
    snprintf(raw, sizeof raw, "%s:%s", fl.client_id, fl.secret);
    b64_encode((const unsigned char *)raw, strlen(raw), b64, sizeof b64);
    snprintf(basic, sizeof basic, "Basic %s", b64);
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, basic), 200);
    // Basic and a body client_id that differ: invalid_request.
    T_CHECK(get_code(&fl, &a, "alice"));
    f_init(&f);
    f_add(&f, "grant_type", "authorization_code"); f_add(&f, "code", fl.code); f_add(&f, "redirect_uri", REDIRECT);
    f_add(&f, "code_verifier", VERIFIER); f_add(&f, "client_id", "c_someoneelse00000000000");
    T_EQ_INT(token_post(f_str(&f), basic), 400);
    T_EQ_STR(member("error", v, sizeof v), "invalid_request");
    f_free(&f);
    // Revoking needs the client's authentication as well.
    form r;
    f_init(&r);
    f_add(&r, "token", fl.access);
    f_add(&r, "client_id", fl.client_id);
    T_EQ_INT(post("/revoke", f_str(&r)), 401);
    f_free(&r);
    teardown();
}

// /revoke: the access token ends the session; another client's token is left alone; a nonsense token is a 200.
static void revoke_rules(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_CHECK(get_code(&fl, &a, "alice"));
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 200);
    char other[64], osecret[64];
    make_client("none", REDIRECT, other, osecret);
    form f;
    f_init(&f); f_add(&f, "token", fl.access); f_add(&f, "client_id", other);
    T_EQ_INT(post("/revoke", f_str(&f)), 200);
    f_free(&f);
    T_EQ_INT(call_mcp("/mcp", fl.access), 200);            // not the other client's to revoke
    f_init(&f); f_add(&f, "token", "not-a-token"); f_add(&f, "client_id", fl.client_id);
    T_EQ_INT(post("/revoke", f_str(&f)), 200);
    f_free(&f);
    f_init(&f); f_add(&f, "client_id", fl.client_id);
    T_EQ_INT(post("/revoke", f_str(&f)), 400);             // no token
    f_free(&f);
    f_init(&f); f_add(&f, "token", fl.access); f_add(&f, "client_id", fl.client_id);
    T_EQ_INT(post("/revoke", f_str(&f)), 200);
    f_free(&f);
    T_EQ_INT(call_mcp("/mcp", fl.access), 401);
    T_EQ_INT(refresh_with(fl.refresh, fl.client_id, NULL, NULL), 400);
    teardown();
}

// The pages escape what they are given, and carry exactly the same headers every time.
// The policy of a page whose form can end in the redirect to the client: 'self' and that exact URI as a CSP source
// (a loopback port changes per request, RFC 8252), its query left out, CSP's separators and anything else outside
// a path's characters percent-encoded; a URI that is not a redirect URI adds nothing.
static void form_action_names_the_redirect_uri(void) {
    static const struct { const char *uri, *source; bool ok; } CASES[] = {
        { "http://127.0.0.1:57002/callback", " http://127.0.0.1:57002/callback", true },
        { "http://localhost:57002/callback?x=1", " http://localhost:57002/callback", true },
        { "https://claude.ai/api/mcp/auth_callback", " https://claude.ai/api/mcp/auth_callback", true },
        { "http://[::1]:8080/cb", " http://[::1]:8080/cb", true },
        { "https://app.example/a;b,c", " https://app.example/a%3Bb%2Cc", true },
        { "https://app.example/a%20b", " https://app.example/a%20b", true },
        { "https://app.example", " https://app.example", true },
        { "javascript:alert(1)", "", false },
        { "https://app.example/x'; script-src *", "", false },
        { "", "", false },
        { NULL, "", false },
    };
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        cb_buf b;
        cb_buf_init(&b);
        T_EQ_INT(cb_page_csp(&b, CASES[i].uri, 0), CASES[i].ok);
        char want[512];
        snprintf(want, sizeof want, "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'%s; frame-ancestors 'none'; base-uri 'none'",
                 CASES[i].source);
        T_EQ_STR(cb_buf_cstr(&b), want);
        cb_buf_free(&b);
    }
}

// cb_page_csp_source refuses parts the parse never gives (a port past 65535 or of 0, a host with a separator, another
// scheme) without writing a byte, so cb_page_csp's one refusal path leaves 'self' alone and never the origin.
static void csp_source_refuses_whole(void) {
    static const struct { const char *scheme, *host; int port; bool ok; const char *src; } CASES[] = {
        { "http", "127.0.0.1", 57002, true, "http://127.0.0.1:57002/cb" },
        { "https", "app.example", -1, true, "https://app.example/cb" },
        { "http", "127.0.0.1", 65535, true, "http://127.0.0.1:65535/cb" },
        { "http", "127.0.0.1", 70000, false, "" },
        { "http", "127.0.0.1", 0, false, "" },
        { "http", "127.0.0.1", -2, false, "" },
        { "http", "a.example;b", 80, false, "" },
        { "http", "", 80, false, "" },
        { "ftp", "app.example", 21, false, "" },
    };
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        cb_redirect r;
        memset(&r, 0, sizeof r);
        snprintf(r.scheme, sizeof r.scheme, "%s", CASES[i].scheme);
        snprintf(r.host, sizeof r.host, "%s", CASES[i].host);
        r.port = CASES[i].port;
        snprintf(r.path, sizeof r.path, "/cb");
        cb_buf b;
        cb_buf_init(&b);
        T_EQ_INT(cb_page_csp_source(&b, &r), CASES[i].ok);
        T_EQ_STR(cb_buf_cstr(&b), CASES[i].src);
        cb_buf_free(&b);
    }
}

static void pages_escape_and_carry_headers(void) {
    setup();
    flow fl;
    memset(&fl, 0, sizeof fl);
    make_user("ALICE");
    make_client_full("<script>alert(1)</script> \"q\" 'a' &amp;", "none", "https://claude.ai/api/mcp/auth_callback", true, fl.client_id, fl.secret);
    authz_args a = args_for(fl.client_id);
    a.state = "\"><script>x</script>";
    T_EQ_INT(authorize(&a), 200);
    check_page();
    T_CHECK(!body_has("<script>"));
    T_CHECK(body_has("&lt;script&gt;alert(1)&lt;/script&gt; &quot;q&quot; &#39;a&#39; &amp;amp;"));
    T_CHECK(body_has("value=\"&quot;&gt;&lt;script&gt;x&lt;/script&gt;\""));
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    check_page();
    T_CHECK(!body_has("<script>"));
    T_CHECK(body_has("&lt;script&gt;alert(1)&lt;/script&gt;"));
    // The page of a wrong password carries the same headers and the same escape.
    T_EQ_INT(do_login(&fl, "alice", "x"), 401);
    check_page();
    teardown();
}

// A loopback redirect says so on the consent page; a client with no name is said to have given none.
static void consent_page_notes(void) {
    setup();
    flow fl;
    memset(&fl, 0, sizeof fl);
    make_user("ALICE");
    make_client_full("", "none", LOOPBACK, true, fl.client_id, fl.secret);
    authz_args a = args_for(fl.client_id);
    a.redirect_uri = LOOPBACK;
    T_EQ_INT(authorize(&a), 200);
    T_CHECK(body_has("An app that gave no name asks to use your account."));
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    T_CHECK(body_has("This app runs on your own computer. Allow it only if you started it yourself."));
    T_CHECK(body_has("Your browser goes to <strong class=\"host\">127.0.0.1</strong>") && body_has("<dt>App</dt><dd>It gave no name</dd>"));
    teardown();
}

// A refused sign-in gives back the username as it was typed, through the escape, with the cursor at the password. The password
// never comes back, and a name in the address of a GET fills in nothing. (login_failures_look_alike: the page tells nobody
// whether the name has an account.)
static void a_refused_sign_in_keeps_the_typed_name(void) {
    setup();
    flow fl;
    memset(&fl, 0, sizeof fl);
    make_user("ALICE");
    make_client("none", REDIRECT, fl.client_id, fl.secret);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    T_CHECK(body_has("spellcheck=\"false\" required autofocus>"));   // an empty name: the cursor waits there
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "alice", "wrong-pass"), 401);
    check_page();
    T_CHECK(body_has("Wrong username or password"));
    T_CHECK(body_has("spellcheck=\"false\" required value=\"alice\"></label>"));
    T_CHECK(body_has("autocomplete=\"current-password\" required autofocus></label>"));
    T_CHECK(!body_has("wrong-pass"));
    T_EQ_INT(do_login(&fl, "\"><script>x</script>", "wrong-pass"), 401);
    check_page();
    T_CHECK(body_has("value=\"&quot;&gt;&lt;script&gt;x&lt;/script&gt;\"></label>"));
    char q[2048];
    snprintf(q, sizeof q, "response_type=code&client_id=%s&redirect_uri=https%%3A%%2F%%2Fclaude.ai%%2Fapi%%2Fmcp%%2Fauth_callback&code_challenge=" CHALLENGE
             "&code_challenge_method=S256&scope=mcp&state=s&username=planted", fl.client_id);
    send_rq((rq){ .method = "GET", .path = "/authorize", .query = q });
    T_CHECK(body_has("name=\"username\"") && !body_has("planted"));
    teardown();
}

// The logs hold client ids and outcomes, never a secret: run a busy session and search every line.
static void logs_hold_no_secrets(void) {
    setup();
    flow fl;
    fresh(&fl, "client_secret_basic", REDIRECT);
    uint64_t seq = cb_log_last_seq();
    authz_args a = args_for(fl.client_id);
    T_CHECK(get_code(&fl, &a, "alice"));
    char basic[272], raw[200], b64[260];
    snprintf(raw, sizeof raw, "%s:%s", fl.client_id, fl.secret);
    b64_encode((const unsigned char *)raw, strlen(raw), b64, sizeof b64);
    snprintf(basic, sizeof basic, "Basic %s", b64);
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, basic), 200);
    char code[64], access[CB_JWT_MAX], refresh[64], csrf[128];
    cb_strlcpy(code, fl.code, sizeof code);
    cb_strlcpy(access, fl.access, sizeof access);
    cb_strlcpy(refresh, fl.refresh, sizeof refresh);
    cb_strlcpy(csrf, fl.csrf, sizeof csrf);
    // Failures and a second use, to make the log talk.
    T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, basic), 400);
    (void)do_login(&fl, "alice", "a-password-that-is-wrong");
    T_EQ_INT(refresh_with(refresh, fl.client_id, "client_secret", fl.secret), 400);
    authz_args bad = args_for(fl.client_id);
    bad.redirect_uri = REDIRECT "/x";
    authorize(&bad);
    bad = args_for(fl.client_id); bad.method = "plain";
    authorize(&bad);
    const char *secrets[] = { code, VERIFIER, access, refresh, csrf, PASSWORD, "a-password-that-is-wrong", fl.secret, CHALLENGE, b64 };
    cb_log_entry e[512];
    size_t n = cb_log_read(seq, CB_LOG_DEBUG, e, 512);
    T_CHECK(n > 0);
    for (size_t i = 0; i < n; i++) {
        for (size_t k = 0; k < sizeof secrets / sizeof secrets[0]; k++)
            if (secrets[k][0] && strstr(e[i].msg, secrets[k])) { fprintf(stderr, "LEAK in log: %s\n", e[i].msg); T_CHECK(0); }
        T_CHECK(!strstr(e[i].msg, "redirect_uri") || !strstr(e[i].msg, "?"));
        T_CHECK(!strstr(e[i].msg, "auth_callback"));
    }
    teardown();
}

// ---- invites, the account cap, recovery codes and the operator's reset (docs/OAUTH.md) ----------------

// The SQL store with sign-up on and the settings asked for (as boot sets them: cb_auth_new reads the first two,
// cb_auth_features_check the cap).
static void setup_gates(bool invites, bool codes, int64_t cap) {
    setup_sql(false);
    cb_auth_free(g_ctx.auth);
    g_cfg.signup_invites = invites;
    g_cfg.recovery_codes = codes;
    g_cfg.max_accounts = cap;
    T_EQ_INT(cb_auth_new(&g_ctx, &g_ctx.auth), CB_OK);
    char err[256] = "";
    T_EQ_INT(cb_auth_features_check(&g_ctx, err, sizeof err), CB_OK);
    T_EQ_INT(g_ctx.store->max_accounts, cap);
}

// No log line since seq holds any of the n secrets.
static void log_keeps_none(uint64_t seq, const char *const *secrets, size_t n) {
    static cb_log_entry e[512];
    size_t got = cb_log_read(seq, CB_LOG_DEBUG, e, 512);
    T_CHECK(got > 0);
    for (size_t i = 0; i < got; i++)
        for (size_t k = 0; k < n; k++)
            if (secrets[k][0] && strstr(e[i].msg, secrets[k])) { fprintf(stderr, "LEAK in log: %s\n", e[i].msg); T_CHECK(0); }
}

static int64_t invites_left(void) {
    int64_t n = -1;
    T_EQ_INT(CB_STORE_CALL(g_ctx.store, invites_count, g_now, &n), CB_OK);
    return n;
}

static int signup_with_invite(flow *fl, const char *name, const char *password, const char *invite) {
    form f;
    login_body(fl, name, password, "signup", &f);
    if (invite) f_add(&f, "invite", invite);
    int st = post("/authorize", f_str(&f));
    f_free(&f);
    return st;
}

// The codes of a codes page, in order, into out (as many as it shows).
static int codes_on_page(char out[][CB_CODE_TEXT], int cap) {
    int n = 0;
    for (const char *p = strstr(g_a.body, "<li><code>"); p && n < cap; p = strstr(p, "<li><code>")) {
        p += strlen("<li><code>");
        const char *e = strstr(p, "</code>");
        if (!e || (size_t)(e - p) >= CB_CODE_TEXT) break;
        memcpy(out[n], p, (size_t)(e - p));
        out[n][e - p] = 0;
        n++;
    }
    return n;
}

static int recover_post(flow *fl, const char *name, const char *code, const char *pw1, const char *pw2) {
    form f;
    login_body(fl, name, NULL, "recover", &f);
    f_add(&f, "recovery_code", code);
    f_add(&f, "new_password", pw1);
    f_add(&f, "new_password2", pw2);
    int st = post("/authorize", f_str(&f));
    f_free(&f);
    return st;
}

// Invites on: the login page asks for one beside "Create account", and a sign-up without one, with a wrong one,
// or with a used one is one line (403) whether or not the name is taken; a right one makes the account and is spent.
static void signup_takes_an_invite(void) {
    setup_gates(true, false, 0);
    uint64_t seq = cb_log_last_seq();
    flow fl;
    memset(&fl, 0, sizeof fl);
    make_client("none", REDIRECT, fl.client_id, fl.secret);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    T_CHECK(body_has("name=\"invite\"") && body_has("Create account"));
    T_CHECK(!body_has("Use a recovery code"));   // recovery codes off
    take_page(&fl);
    char inv[2][CB_CODE_TEXT];
    T_EQ_INT(cb_auth_invites_make(g_ctx.store, 2, g_now, inv), CB_OK);
    T_EQ_INT(invites_left(), 2);
    // None, a wrong one: refused with the invite's line, nothing made, nothing spent.
    T_EQ_INT(signup_with_invite(&fl, "first", "a-long-enough-password", NULL), 403);
    T_CHECK(body_has("That invite code does not work"));
    T_CHECK(body_has("value=\"first\""));   // the name as typed comes back
    T_EQ_INT(signup_with_invite(&fl, "first", "a-long-enough-password", "AAAAA-AAAAA-AAAAA-AAAAA"), 403);
    T_EQ_INT(users(), 0);
    T_EQ_INT(invites_left(), 2);
    // The right one, typed in lower case without its dashes: the account, then the consent page.
    char loose[CB_CODE_TEXT];
    size_t k = 0;
    for (const char *c = inv[0]; *c; c++)
        if (*c != '-') loose[k++] = (char)(*c >= 'A' && *c <= 'Z' ? *c + 32 : *c);
    loose[k] = 0;
    T_EQ_INT(signup_with_invite(&fl, "first", "a-long-enough-password", loose), 200);
    T_CHECK(body_has("Allow access?") && body_has("<dd>FIRST</dd>"));
    T_EQ_INT(users(), 1);
    T_EQ_INT(invites_left(), 1);
    // Used: the same line, for a new name and for the taken one alike (from another address: the sign-up bucket is 5).
    g_peer = "203.0.113.20";
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(signup_with_invite(&fl, "second", "a-long-enough-password", inv[0]), 403);
    T_CHECK(body_has("That invite code does not work"));
    T_EQ_INT(signup_with_invite(&fl, "first", "a-long-enough-password", inv[0]), 403);
    T_CHECK(body_has("That invite code does not work") && !body_has("taken"));
    // A good invite at a taken name: the name's answer, and the invite is not spent.
    T_EQ_INT(signup_with_invite(&fl, "first", "a-long-enough-password", inv[1]), 409);
    T_EQ_INT(invites_left(), 1);
    // Past its 14 days: refused.
    g_now += CB_INVITE_TTL_MS + 1;
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(signup_with_invite(&fl, "third", "a-long-enough-password", inv[1]), 403);
    T_CHECK(body_has("That invite code does not work"));
    T_EQ_INT(users(), 1);
    g_peer = "203.0.113.9";
    const char *const secrets[] = { inv[0], inv[1], loose, "a-long-enough-password" };
    log_keeps_none(seq, secrets, 4);
    teardown();
}

// The cap: the account past CBASE_MAX_ACCOUNTS is "Sign-up is full" (403), with its invite unspent.
static void signup_is_full_at_the_cap(void) {
    setup_gates(true, false, 1);
    flow fl;
    memset(&fl, 0, sizeof fl);
    make_client("none", REDIRECT, fl.client_id, fl.secret);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    char inv[2][CB_CODE_TEXT];
    T_EQ_INT(cb_auth_invites_make(g_ctx.store, 2, g_now, inv), CB_OK);
    T_EQ_INT(signup_with_invite(&fl, "first", "a-long-enough-password", inv[0]), 200);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(signup_with_invite(&fl, "second", "a-long-enough-password", inv[1]), 403);
    T_CHECK(body_has("Sign-up is full"));
    T_EQ_INT(users(), 1);
    T_EQ_INT(invites_left(), 1);
    teardown();
}

// Recovery codes on: a sign-up shows ten codes once, and "I saved these codes" goes on to the consent page; a code
// then signs in once with a new password, which ends the old one, and every refusal is one line.
static void recovery_codes_through_the_pages(void) {
    setup_gates(false, true, 0);
    uint64_t seq = cb_log_last_seq();
    flow fl;
    memset(&fl, 0, sizeof fl);
    make_client("none", REDIRECT, fl.client_id, fl.secret);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    T_CHECK(body_has("<summary>Use a recovery code</summary>") && body_has("value=\"recover\""));
    T_CHECK(!body_has("name=\"invite\""));   // invites off
    take_page(&fl);
    T_EQ_INT(signup_with_invite(&fl, "carol", PASSWORD, NULL), 200);
    T_CHECK(body_has("Save your recovery codes") && body_has("I saved these codes") && body_has("only by the server's operator"));
    check_page();
    char codes[CB_RECOVERY_CODES + 1][CB_CODE_TEXT];
    T_EQ_INT(codes_on_page(codes, CB_RECOVERY_CODES + 1), CB_RECOVERY_CODES);
    T_EQ_INT(strlen(codes[0]), 23);
    int64_t n = 0;
    take_page(&fl);
    char carol[64];
    cb_strlcpy(carol, fl.user, sizeof carol);
    T_EQ_INT(CB_STORE_CALL(g_ctx.store, recovery_codes_count, carol, &n), CB_OK);
    T_EQ_INT(n, CB_RECOVERY_CODES);
    // The codes page's token is its own kind: it is no consent token.
    T_EQ_INT(do_consent(&fl, "allow"), 403);
    form f;
    login_body(&fl, NULL, NULL, "codes_saved", &f);
    f_add(&f, "user", fl.user);
    T_EQ_INT(post("/authorize", f_str(&f)), 200);
    f_free(&f);
    T_CHECK(body_has("Allow access?") && body_has("<dd>CAROL</dd>"));
    // A wrong code, and a right code at a name with no account: one line, the form open, the name given back.
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(recover_post(&fl, "carol", "AAAAA-AAAAA-AAAAA-AAAAA", "a-new-long-password", "a-new-long-password"), 401);
    T_CHECK(body_has("Wrong username or recovery code") && body_has("<details open>"));
    // The cursor waits at the code: one autofocus on the page, and it is the code's.
    T_CHECK(body_has("name=\"recovery_code\" type=\"text\" autocomplete=\"off\" autocapitalize=\"characters\" "
                     "autocorrect=\"off\" spellcheck=\"false\" required autofocus>"));
    {
        const char *first = strstr(g_a.body, "autofocus");
        T_CHECK(first && !strstr(first + 1, "autofocus") && first > strstr(g_a.body, "name=\"recovery_code\""));
    }
    static char wrong[sizeof g_a.body], want[sizeof g_a.body];
    cb_strlcpy(wrong, g_a.body, sizeof wrong);
    T_EQ_INT(recover_post(&fl, "nobody", codes[0], "a-new-long-password", "a-new-long-password"), 401);
    // Byte for byte the page of the wrong code, but for the name given back (in both forms).
    size_t w = 0;
    for (const char *p = wrong; *p && w < sizeof want - 16;) {
        if (strncmp(p, "value=\"carol\"", 13) == 0) { w += (size_t)snprintf(want + w, sizeof want - w, "value=\"nobody\""); p += 13; }
        else want[w++] = *p++;
    }
    want[w] = 0;
    T_EQ_STR(g_a.body, want);
    // The two new passwords differ: refused before anything is read, the code not spent.
    T_EQ_INT(recover_post(&fl, "carol", codes[0], "a-new-long-password", "a-new-long-passwore"), 400);
    T_CHECK(body_has("The two new passwords are not the same"));
    // Right: the consent page; the code is spent and the old password is no more.
    g_peer = "203.0.113.10";
    T_EQ_INT(recover_post(&fl, "carol", codes[0], "a-new-long-password", "a-new-long-password"), 200);
    T_CHECK(body_has("Allow access?") && body_has("<dd>CAROL</dd>"));
    T_EQ_INT(CB_STORE_CALL(g_ctx.store, recovery_codes_count, carol, &n), CB_OK);
    T_EQ_INT(n, CB_RECOVERY_CODES - 1);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(recover_post(&fl, "carol", codes[0], "another-long-password", "another-long-password"), 401);
    T_EQ_INT(do_login(&fl, "carol", PASSWORD), 401);
    T_EQ_INT(do_login(&fl, "carol", "a-new-long-password"), 200);
    // The address's recovery bucket: five tries an hour, then 429 with the form open.
    g_peer = "203.0.113.11";
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    for (int i = 0; i < 5; i++) T_EQ_INT(recover_post(&fl, "zed", "AAAAA-AAAAA-AAAAA-AAAAA", "a-new-long-password", "a-new-long-password"), 401);
    T_EQ_INT(recover_post(&fl, "carol", codes[1], "a-new-long-password", "a-new-long-password"), 429);
    T_CHECK(strstr(g_a.headers, "Retry-After") != NULL);
    g_peer = "203.0.113.9";
    const char *secrets[CB_RECOVERY_CODES + 2];
    for (int i = 0; i < CB_RECOVERY_CODES; i++) secrets[i] = codes[i];
    secrets[CB_RECOVERY_CODES] = "a-new-long-password";
    secrets[CB_RECOVERY_CODES + 1] = PASSWORD;
    log_keeps_none(seq, secrets, CB_RECOVERY_CODES + 2);
    teardown();
}

// The operator's reset: the old password is gone, the one-time password leads to "Choose a new password" and
// nowhere else, and the new password signs in from then on.
static void operator_reset_through_the_pages(void) {
    setup_gates(false, false, 0);
    uint64_t seq = cb_log_last_seq();
    flow fl;
    memset(&fl, 0, sizeof fl);
    make_client("none", REDIRECT, fl.client_id, fl.secret);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(signup_with_invite(&fl, "dave", PASSWORD, NULL), 200);
    take_page(&fl);
    char user[64];
    cb_strlcpy(user, fl.user, sizeof user);
    char one[CB_CODE_TEXT];
    T_EQ_INT(cb_auth_operator_reset(g_ctx.auth, user, one), CB_OK);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "dave", PASSWORD), 401);
    T_EQ_INT(do_login(&fl, "dave", one), 200);
    T_CHECK(body_has("Choose a new password") && !body_has("Allow access?"));
    check_page();
    take_page(&fl);
    T_EQ_STR(fl.user, user);
    // Its token is its own kind: no consent.
    T_EQ_INT(do_consent(&fl, "allow"), 403);
    form f;
    login_body(&fl, NULL, NULL, "reset", &f);
    f_add(&f, "user", fl.user);
    f_add(&f, "new_password", "the-chosen-password");
    f_add(&f, "new_password2", "the-chosen-passwordx");
    T_EQ_INT(post("/authorize", f_str(&f)), 400);
    f_free(&f);
    T_CHECK(body_has("The two new passwords are not the same") && body_has("Choose a new password"));
    take_page(&fl);
    login_body(&fl, NULL, NULL, "reset", &f);
    f_add(&f, "user", fl.user);
    f_add(&f, "new_password", "short");
    f_add(&f, "new_password2", "short");
    T_EQ_INT(post("/authorize", f_str(&f)), 400);
    f_free(&f);
    T_CHECK(body_has("Choose a stronger password"));
    take_page(&fl);
    char csrf[128];
    cb_strlcpy(csrf, fl.csrf, sizeof csrf);
    login_body(&fl, NULL, NULL, "reset", &f);
    f_add(&f, "user", fl.user);
    f_add(&f, "new_password", "the-chosen-password");
    f_add(&f, "new_password2", "the-chosen-password");
    T_EQ_INT(post("/authorize", f_str(&f)), 200);
    T_CHECK(body_has("Allow access?") && body_has("<dd>DAVE</dd>"));
    // The same form again: the mark is gone, so it sets nothing.
    T_EQ_INT(post("/authorize", f_str(&f)), 403);
    f_free(&f);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "dave", one), 401);
    T_EQ_INT(do_login(&fl, "dave", "the-chosen-password"), 200);
    T_CHECK(body_has("Allow access?"));
    // A reset token for another account than its own field: refused.
    T_EQ_INT(cb_auth_operator_reset(g_ctx.auth, user, one), CB_OK);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "dave", one), 200);
    take_page(&fl);
    login_body(&fl, NULL, NULL, "reset", &f);
    f_add(&f, "user", "00000000-0000-4000-8000-000000000000");
    f_add(&f, "new_password", "the-chosen-password");
    f_add(&f, "new_password2", "the-chosen-password");
    T_EQ_INT(post("/authorize", f_str(&f)), 403);
    f_free(&f);
    // A new password page from before the operator's next reset: refused, though the account carries a mark again.
    // Example: the first one-time password leaked, so the operator reset the account a second time.
    char one2[CB_CODE_TEXT];
    T_EQ_INT(cb_auth_operator_reset(g_ctx.auth, user, one2), CB_OK);
    login_body(&fl, NULL, NULL, "reset", &f);
    f_add(&f, "user", fl.user);
    f_add(&f, "new_password", "the-thief-password");
    f_add(&f, "new_password2", "the-thief-password");
    T_EQ_INT(post("/authorize", f_str(&f)), 403);
    f_free(&f);
    T_EQ_INT(authorize(&a), 200);
    take_page(&fl);
    T_EQ_INT(do_login(&fl, "dave", "the-thief-password"), 401);
    T_EQ_INT(do_login(&fl, "dave", one2), 200);
    T_CHECK(body_has("Choose a new password"));
    const char *const secrets[] = { one, "the-chosen-password", PASSWORD, one2 };
    log_keeps_none(seq, secrets, 4);
    teardown();
}

// With the settings off the new steps are what they were: unknown (400), and a reset form with no token of its kind
// is refused (403); the login page has neither field (its bytes: unit_oauth_passkey.c's golden pages).
static void the_new_steps_are_off_by_default(void) {
    setup_with(true);
    flow fl;
    memset(&fl, 0, sizeof fl);
    make_client("none", REDIRECT, fl.client_id, fl.secret);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    T_CHECK(!body_has("name=\"invite\"") && !body_has("recovery"));
    take_page(&fl);
    T_EQ_INT(recover_post(&fl, "x", "AAAAA-AAAAA-AAAAA-AAAAA", "a-new-long-password", "a-new-long-password"), 400);
    form f;
    login_body(&fl, NULL, NULL, "codes_saved", &f);
    f_add(&f, "user", "00000000-0000-4000-8000-000000000000");
    T_EQ_INT(post("/authorize", f_str(&f)), 400);
    f_free(&f);
    login_body(&fl, NULL, NULL, "reset", &f);
    f_add(&f, "user", "00000000-0000-4000-8000-000000000000");
    T_EQ_INT(post("/authorize", f_str(&f)), 403);
    f_free(&f);
    // A sign-up sent with an invite field anyway: made as before (the field is not read).
    T_EQ_INT(signup_with_invite(&fl, "plain", "a-long-enough-password", "anything"), 200);
    T_CHECK(body_has("Allow access?"));
    teardown();
}

// Nothing but the authorization page is cached or framed: the JSON answers of every outcome are no-store.
static void every_token_answer_is_no_store(void) {
    setup();
    T_EQ_INT(token_post("", NULL), 400);
    check_json();
    T_EQ_INT(post("/revoke", ""), 400);
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_EQ_INT(send_rq((rq){ .method = "GET", .path = "/token" }), 405);
    T_EQ_INT(send_rq((rq){ .method = "OPTIONS", .path = "/token" }) / 100, 2);
    T_CHECK(has_header("Access-Control-Allow-Origin", "*") || strstr(g_a.headers, "Access-Control-Allow-Origin") != NULL);
    T_EQ_INT(send_rq((rq){ .method = "POST", .path = "/authorize", .content_type = "application/json", .body = "{}" }), 415);
    check_page();
    T_EQ_INT(post("/authorize", ""), 400);
    teardown();
}

int main(void) {
    cb_log_init(CB_LOG_DEBUG, 2048);
    T_RUN(the_whole_flow);
    T_RUN(forms_post_to_the_issuers_authorize_url);
    T_RUN(redirect_and_client_are_judged_first);
    T_RUN(later_errors_redirect);
    T_RUN(code_exchange_refusals);
    T_RUN(replay_revokes_the_session);
    T_RUN(plain_never_works);
    T_RUN(refresh_rotation_and_mismatches);
    T_RUN(refresh_needs_the_grant);
    T_RUN(a_failing_store_is_answered);
    T_RUN(a_used_client_is_kept);
    T_RUN(scopes_are_checked_by_the_route);
    T_RUN(csrf_is_required_and_bound);
    T_RUN(login_failures_look_alike);
    T_RUN(lockout_through_the_form);
    T_RUN(authorize_is_rate_limited);
    T_RUN(consent_deny_and_signup);
    T_RUN(one_account_login_page);
    T_RUN(one_account_unset_login_page);
    T_RUN(client_authentication);
    T_RUN(revoke_rules);
    T_RUN(pages_escape_and_carry_headers);
    T_RUN(form_action_names_the_redirect_uri);
    T_RUN(csp_source_refuses_whole);
    T_RUN(consent_page_notes);
    T_RUN(a_refused_sign_in_keeps_the_typed_name);
    T_RUN(logs_hold_no_secrets);
    T_RUN(every_token_answer_is_no_store);
    T_RUN(signup_takes_an_invite);
    T_RUN(signup_is_full_at_the_cap);
    T_RUN(recovery_codes_through_the_pages);
    T_RUN(operator_reset_through_the_pages);
    T_RUN(the_new_steps_are_off_by_default);
    return T_DONE();
}
