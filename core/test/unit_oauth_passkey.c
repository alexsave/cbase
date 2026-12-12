// unit_oauth_passkey.c - passkeys on the OAuth login page (CBASE_OAUTH_PASSKEYS; docs/OAUTH.md "Passkeys"), in process
// through cb_handle against the in-RAM store (lib_auth_fakestore.c), with a software authenticator
// (lib_soft_authn.h) playing the browser's navigator.credentials:
//   * off, the pages are byte for byte what they were, and there is no script, no route and no step;
//   * on, a passkey is added after a password sign-in and then signs its account in, to a code and a token;
//   * every refusal of the two steps, each named by the log line the endpoint writes;
//   * the passkey steps take the address's login bucket, and a store that keeps no passkeys refuses to start.
// The harness (one request, the page's fields, the client's side) is unit_oauth_flow.c's.
#include "t.h"
#include "cbase/app.h"
#include "cbase/provider.h"

#include "auth/auth.h"
#include "auth/auth_http.h"
#include "auth/webauthn.h"
#include "b64/b64.h"
#include "handler.h"
#include "hex/hex.h"
#include "lib_auth_fakestore.h"
#include "lib_soft_authn.h"
#include "lib_tree.h"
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
#include <stdlib.h>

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

static bool g_passkeys = true;   // CBASE_OAUTH_PASSKEYS of the next setup

static void setup_with(bool signup) {
    memset(&g_cfg, 0, sizeof g_cfg);
    strcpy(g_cfg.jwt_secret, "unit-oauth-passkey-secret-with-enough-bytes");
    strcpy(g_cfg.allowed_origins, "*");
    cb_strlcpy(g_cfg.public_url, g_public_url, sizeof g_cfg.public_url);
    strcpy(g_cfg.oauth_resource_path, "/mcp");
    strcpy(g_cfg.oauth_scopes, "mcp");
    strcpy(g_cfg.oauth_redirect_allow,
           "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback,http://localhost,http://127.0.0.1");
    g_cfg.oauth_register_burst = 20;
    g_cfg.oauth_code_ttl_s = 60;
    g_cfg.oauth_allow_signup = signup;
    g_cfg.oauth_passkeys = g_passkeys;
    g_cfg.jwt_ttl_s = 3600;
    memset(&g_app, 0, sizeof g_app);
    g_app.name = "unit-oauth-passkey";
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

static void teardown(void) {
    cb_auth_now = cb_now_ms;
    cb_router_free(g_ctx.router);
    cb_auth_free(g_ctx.auth);
    auth_fakestore_free(g_ctx.store);
    memset(&g_ctx, 0, sizeof g_ctx);
}

// ---- one request ------------------------------------------------------------------------------------

typedef struct {
    int    status;
    char   body[65536];   // a page that carries the browser client is about 40 KB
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


// The authorization request a client sends, as a query. Each field given as NULL is left out.
typedef struct {
    const char *client_id, *redirect_uri, *response_type, *challenge, *method, *scope, *resource, *state;
} authz_args;

static const char *g_resource = RESOURCE;   // the protected resource's URL under the issuer of the next setup

static authz_args args_for(const char *client_id) {
    return (authz_args){ .client_id = client_id, .redirect_uri = REDIRECT, .response_type = "code", .challenge = CHALLENGE,
                         .method = "S256", .scope = "mcp", .resource = g_resource, .state = "st-1 &x" };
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


static int call_mcp(const char *path, const char *access) {
    return send_rq((rq){ .method = "GET", .path = path, .bearer = access });
}

static bool body_has(const char *s) { return strstr(g_a.body, s) != NULL; }

// ---- the exact headers --------------------------------------------------------------------------------

#define CSP "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
// The login and consent pages: their POST can end in the redirect to the client, which a browser holds to
// form-action too, so they name the request's redirect URI there (oauth_pages.h cb_page_csp_for).
#define CSP_TO "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' " REDIRECT "; frame-ancestors 'none'; base-uri 'none'"

// The page's inline scripts as a policy names them: for each <script> element, in page order, ` 'sha256-<base64 of the
// SHA-256 of its text>'`. Worked out here from the page itself, with OpenSSL, so the server's list is held to what the
// browser will hash and not to the server's own reading of its client. The number of scripts is returned.
static int script_sources(const char *html, char *out, size_t cap) {
    int n = 0;
    out[0] = 0;
    for (const char *p = html; (p = strstr(p, "<script>")) != NULL;) {
        p += strlen("<script>");
        const char *end = strstr(p, "</script>");
        T_CHECK(end != NULL);
        if (!end) break;
        uint8_t d[SHA256_DIGEST_LENGTH];
        SHA256((const uint8_t *)p, (size_t)(end - p), d);
        char b[64];
        T_CHECK(b64_encode(d, sizeof d, b, sizeof b) > 0);
        size_t used = strlen(out);
        snprintf(out + used, cap - used, " 'sha256-%s'", b);
        n++;
        p = end;
    }
    return n;
}

// The policy of a page that carries the browser client, exactly: its two scripts by hash (never 'unsafe-inline'), the
// module's compile and its data: URL, and the request's redirect URI in form-action (the string docs/OAUTH.md section 4.2 shows).
static void csp_client(const char *redirect, char *out, size_t cap) {
    char src[256];
    T_EQ_INT(script_sources(g_a.body, src, sizeof src), 2);
    snprintf(out, cap,
             "default-src 'none'; style-src 'unsafe-inline'; script-src%s 'wasm-unsafe-eval'; connect-src data:; "
             "form-action 'self' %s; frame-ancestors 'none'; base-uri 'none'",
             src, redirect);
}

// Every header a page of this endpoint carries, exactly, and no cache of it anywhere. A page with the sign-in's
// forms (a step or a decision to post) and no passkey carries CSP_TO, every other answer CSP; a page that offers a
// passkey carries the browser client and the policy that lets it run (csp_client).
static void check_page_headers(void) {
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_CHECK(has_header("Pragma", "no-cache"));
    const bool forms = strstr(g_a.body, "name=\"step\"") || strstr(g_a.body, "name=\"decision\"");
    if (strstr(g_a.body, "data-passkey")) {
        char want[1024];
        csp_client(REDIRECT, want, sizeof want);
        T_CHECK(has_header("Content-Security-Policy", want));
    } else {
        T_CHECK(has_header("Content-Security-Policy", forms ? CSP_TO : CSP));
    }
    T_CHECK(has_header("X-Frame-Options", "DENY"));
    T_CHECK(has_header("Referrer-Policy", "no-referrer"));
    T_CHECK(has_header("X-Content-Type-Options", "nosniff"));
}
static void check_page(void) {
    check_page_headers();
    T_CHECK(has_header("Content-Type", "text/html; charset=utf-8"));
    // A script only on a page that offers a passkey: the two inline scripts of the browser client, and nothing else.
    char src[256];
    T_EQ_INT(script_sources(g_a.body, src, sizeof src), body_has("data-passkey") ? 2 : 0);
    T_EQ_INT(body_has("<script"), body_has("data-passkey"));
    // Nothing external: no image, frame, link, import or url() (an address appears only as a form's value). The
    // client's scripts are text the policy hashes, so what they hold is not the page's markup.
    static char markup[sizeof g_a.body];
    cb_strlcpy(markup, g_a.body, sizeof markup);
    for (char *s = strstr(markup, "<script>"); s; s = strstr(s, "<script>")) {
        char *e = strstr(s, "</script>");
        if (!e) break;
        memmove(s, e + strlen("</script>"), strlen(e + strlen("</script>")) + 1);
    }
    T_CHECK(!strstr(markup, "<img") && !strstr(markup, "<iframe") && !strstr(markup, "<link") && !strstr(markup, "src=") &&
            !strstr(markup, "href="));
    T_CHECK(!strstr(markup, "url(") && !strstr(markup, "@import") && !strstr(markup, "<object") && !strstr(markup, "<embed"));
}



#define RP_ID       "api.example"

// A new client and a user, ready for a trip: the id lands in fl.
static void fresh(flow *fl, const char *method, const char *uris) {
    memset(fl, 0, sizeof *fl);
    make_user("ALICE");
    make_client(method, uris, fl->client_id, fl->secret);
}

// ---- reading a passkey form ---------------------------------------------------------------------------

// The value of a data- attribute of the last page (as written: escaped), or "".
static const char *attr_of(const char *name, char *out, size_t cap) {
    char key[96];
    snprintf(key, sizeof key, " data-%s=\"", name);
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

// The log since `seq` holds a line with `text`.
static bool logged(uint64_t seq, const char *text) {
    static cb_log_entry e[512];
    size_t n = cb_log_read(seq, CB_LOG_DEBUG, e, 512);
    for (size_t i = 0; i < n; i++)
        if (strstr(e[i].msg, text)) return true;
    return false;
}

static void b64url(const void *p, size_t n, char *out, size_t cap) { T_CHECK(b64url_encode(p, n, out, cap) >= 0); }

// ---- the authenticator's side ---------------------------------------------------------------------

#define ORIGIN ISSUER

// What a ceremony may get wrong on purpose; a zero struct is a ceremony done right.
typedef struct {
    const char *type, *origin, *rp_id, *extra, *challenge, *user_handle;
    bool        cross_origin;   // crossOrigin written true (in the place a browser writes false)
    bool        flags_set;
    uint8_t     flags;
    bool        count_set;
    uint32_t    count;
    bool        bad_signature;
    const uint8_t *cred_id;
    size_t      cred_id_len;
    const char  *fmt;
    const uint8_t *cose;     // the key registration writes
    size_t      cose_len;
    const uint8_t *att;      // the attestation object sent in place of the one made
    size_t      att_len;
    int         att_cut;     // bytes cut off the end of the one made
} ceremony;

// "crossOrigin":false made true, in place.
static void cross_origin_true(char *cdj, size_t *n) {
    char *p = strstr(cdj, "\"crossOrigin\":false");
    T_CHECK(p != NULL);
    if (!p) return;
    memmove(p + 18, p + 19, strlen(p + 19) + 1);
    memcpy(p + 14, "true", 4);
    *n = strlen(cdj);
}

// The consent page's "Add a passkey", answered by authenticator c: POST step=passkey_add. The status.
static int add_passkey(flow *fl, sa_cred *c, const ceremony *m) {
    char challenge[64], cdj[600], b_cdj[900], b_att[2100];
    attr_of("challenge", challenge, sizeof challenge);
    size_t cn = sa_client_data(cdj, sizeof cdj, m->type ? m->type : "webauthn.create", m->challenge ? m->challenge : challenge,
                               m->origin ? m->origin : ORIGIN, m->extra);
    if (m->cross_origin) cross_origin_true(cdj, &cn);
    uint8_t cose[128], ad[1200], att[1400];
    size_t kn = m->cose ? m->cose_len : sa_cose_key(c, cose, sizeof cose);
    sa_auth_data a = { .rp_id = m->rp_id ? m->rp_id : RP_ID, .flags = (uint8_t)((m->flags_set ? m->flags : CB_WA_FLAG_UP | CB_WA_FLAG_UV) | CB_WA_FLAG_AT),
                       .count = c->count, .attested = true, .cred_id = c->id, .cred_id_len = c->id_len, .cose = m->cose ? m->cose : cose,
                       .cose_len = kn };
    size_t an = sa_auth_data_write(ad, sizeof ad, &a);
    size_t on = sa_att_obj(att, sizeof att, m->fmt ? m->fmt : "none", ad, an);
    b64url(cdj, cn, b_cdj, sizeof b_cdj);
    if (m->att) b64url(m->att, m->att_len, b_att, sizeof b_att);
    else b64url(att, on - (size_t)m->att_cut, b_att, sizeof b_att);
    form f;
    login_body(fl, NULL, NULL, "passkey_add", &f);
    f_add(&f, "user", fl->user);
    f_add(&f, "passkey_client_data", b_cdj);
    f_add(&f, "passkey_attestation", b_att);
    int st = post("/authorize", f_str(&f));
    f_free(&f);
    return st;
}

// The login page's "Sign in with a passkey", answered by authenticator c for the account whose user handle is
// `handle` (base64url): POST step=passkey. The status. The counter moves on first, as an authenticator's does.
static int sign_in(flow *fl, sa_cred *c, const char *handle, const ceremony *m) {
    char challenge[64], cdj[600], b_cdj[900], b_ad[200], b_sig[200], b_id[200];
    attr_of("challenge", challenge, sizeof challenge);
    size_t cn = sa_client_data(cdj, sizeof cdj, m->type ? m->type : "webauthn.get", m->challenge ? m->challenge : challenge,
                               m->origin ? m->origin : ORIGIN, m->extra);
    if (m->cross_origin) cross_origin_true(cdj, &cn);
    c->count++;
    uint8_t ad[64], sig[128];
    sa_auth_data a = { .rp_id = m->rp_id ? m->rp_id : RP_ID, .flags = m->flags_set ? m->flags : CB_WA_FLAG_UP | CB_WA_FLAG_UV,
                       .count = m->count_set ? m->count : c->count };
    size_t an = sa_auth_data_write(ad, sizeof ad, &a);
    size_t sn = sa_sign(c, ad, an, cdj, cn, sig, sizeof sig);
    T_CHECK(sn > 0);
    if (m->bad_signature) sig[sn - 1] ^= 0x01;
    b64url(cdj, cn, b_cdj, sizeof b_cdj);
    b64url(ad, an, b_ad, sizeof b_ad);
    b64url(sig, sn, b_sig, sizeof b_sig);
    b64url(m->cred_id ? m->cred_id : c->id, m->cred_id ? m->cred_id_len : c->id_len, b_id, sizeof b_id);
    form f;
    login_body(fl, NULL, NULL, "passkey", &f);
    f_add(&f, "passkey_id", b_id);
    f_add(&f, "passkey_client_data", b_cdj);
    f_add(&f, "passkey_auth_data", b_ad);
    f_add(&f, "passkey_signature", b_sig);
    f_add(&f, "passkey_user_handle", m->user_handle ? m->user_handle : handle);
    int st = post("/authorize", f_str(&f));
    f_free(&f);
    return st;
}

// Signs in with the password as `name` and adds authenticator c's passkey from the consent page; the account's user
// handle (base64url) into handle. The flow is then at the consent page again.
static void enroll(flow *fl, const char *name, sa_cred *c, char handle[32]) {
    authz_args a = args_for(fl->client_id);
    T_EQ_INT(authorize(&a), 200);
    take_page(fl);
    T_EQ_INT(do_login(fl, name, PASSWORD), 200);
    take_page(fl);
    T_CHECK(body_has("Add a passkey for next time"));
    attr_of("user-id", handle, 32);
    ceremony ok = { 0 };
    T_EQ_INT(add_passkey(fl, c, &ok), 200);
    take_page(fl);
    T_CHECK(body_has("<h1>Allow access?</h1>"));
}

// A new five minutes for the address's login bucket (20 POSTs), for a test that sends more than that.
static void refill(void) {
    cb_limits_reset();
    cb_limits_configure(&g_cfg);
}

// A fresh authorization request's login page, its fields taken: what sign_in answers.
static void login_page(flow *fl) {
    authz_args a = args_for(fl->client_id);
    T_EQ_INT(authorize(&a), 200);
    take_page(fl);
}

// ===========================================================================================================
// THE TESTS
// ===========================================================================================================

// A golden page (core/test/golden/), read whole.
static size_t golden(const char *name, char *out, size_t cap) {
    char rel[128], path[TT_PATH_MAX];
    snprintf(rel, sizeof rel, "core/test/golden/%s", name);
    FILE *f = fopen(tt_path(path, sizeof path, rel), "rb");
    T_CHECK(f != NULL);
    if (!f) return 0;
    size_t n = fread(out, 1, cap - 1, f);
    fclose(f);
    out[n] = 0;
    return n;
}

// The view the goldens were written from: no passkey, and a product with no look.
static void golden_view(cb_page_view *v) {
    memset(v, 0, sizeof *v);
    v->client_id = "c_AAAAAAAAAAAAAAAAAAAAAA";
    v->redirect_uri = REDIRECT;
    v->code_challenge = CHALLENGE;
    v->resource = RESOURCE;
    v->scope = "mcp";
    v->state = "st-1 &x";
    v->authorize_url = ISSUER "/authorize";
    v->csrf = "CSRF-TOKEN";
    v->client_name = "Test <Client>";
    v->redirect_host = "claude.ai";
}

// OFF and no look: both pages whole, byte for byte, so a change to the look or to passkeys that reaches the plain page shows here.
static void off_pages_match_the_golden(void) {
    static char want[8192];
    cb_page_view v;
    golden_view(&v);
    v.error = "Wrong username or password";
    v.offer_signup = true;
    cb_buf b;
    cb_buf_init(&b);
    cb_page_login(&b, &v);
    size_t n = golden("oauth_login_page.html", want, sizeof want);
    T_EQ_INT((int)b.len, (int)n);
    T_CHECK(b.len == n && memcmp(b.p, want, n) == 0);
    cb_buf_free(&b);
    golden_view(&v);
    v.redirect_host = "claude.ai";
    v.localhost = true;
    v.username = "ada";
    v.user_id = "11111111-2222-4333-8444-555555555555";
    cb_buf_init(&b);
    cb_page_consent(&b, &v);
    n = golden("oauth_consent_page.html", want, sizeof want);
    T_EQ_INT((int)b.len, (int)n);
    T_CHECK(b.len == n && memcmp(b.p, want, n) == 0);
    cb_buf_free(&b);
}

// OFF, through the endpoint: each page is exactly the renderer's page of its own fields with no passkey in the view,
// its CSP is the one without a script, and no challenge is written.
static void off_endpoint_pages_are_as_before(void) {
    g_passkeys = false;
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    T_EQ_INT(authorize(&a), 200);
    check_page();
    take_page(&fl);
    cb_page_view v;
    memset(&v, 0, sizeof v);
    v.client_id = fl.client_id;
    v.redirect_uri = REDIRECT;
    v.code_challenge = CHALLENGE;
    v.resource = RESOURCE;
    v.scope = "mcp";
    v.state = "st-1 &x";
    v.authorize_url = ISSUER "/authorize";
    v.csrf = fl.csrf;
    v.client_name = "Test Client";
    v.redirect_host = "claude.ai";
    cb_buf b;
    cb_buf_init(&b);
    cb_page_login(&b, &v);
    T_CHECK(b.len == g_a.len && memcmp(b.p, g_a.body, b.len) == 0);
    cb_buf_free(&b);
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    check_page();
    take_page(&fl);
    v.csrf = fl.csrf;
    v.username = "ALICE";
    v.user_id = fl.user;
    cb_buf_init(&b);
    cb_page_consent(&b, &v);
    T_CHECK(b.len == g_a.len && memcmp(b.p, g_a.body, b.len) == 0);
    cb_buf_free(&b);
    T_EQ_INT(auth_fakestore_challenges(g_ctx.store), 0);
    teardown();
    g_passkeys = true;
}

// OFF: the two steps are answered as any unknown step is.
static void off_has_no_steps(void) {
    g_passkeys = false;
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    login_page(&fl);
    form f;
    login_body(&fl, NULL, NULL, "no-such-step", &f);
    T_EQ_INT(post("/authorize", f_str(&f)), 400);
    f_free(&f);
    char unknown[4096];
    cb_strlcpy(unknown, g_a.body, sizeof unknown);
    login_body(&fl, NULL, NULL, "passkey", &f);
    T_EQ_INT(post("/authorize", f_str(&f)), 400);
    f_free(&f);
    T_EQ_STR(g_a.body, unknown);
    login_body(&fl, NULL, NULL, "passkey_add", &f);
    T_EQ_INT(post("/authorize", f_str(&f)), 400);
    f_free(&f);
    T_EQ_STR(g_a.body, unknown);
    teardown();
    g_passkeys = true;
}

// ON: the login page offers a passkey beside the password and carries the browser client, with the policy that lets
// exactly that client run: the header as one whole string (the two scripts by hash, 'wasm-unsafe-eval', connect-src
// data:, and the request's redirect URI in form-action), and no route serves a script.
static void on_the_pages_offer_a_passkey(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    login_page(&fl);
    {
        char src[256], want[1024], got[1024];
        T_EQ_INT(script_sources(g_a.body, src, sizeof src), 2);
        T_CHECK(strlen(src) > 2 * strlen(" 'sha256-'") + 2 * 43);   // two digests, each 44 characters of base64
        snprintf(want, sizeof want,
                 "default-src 'none'; style-src 'unsafe-inline'; script-src%s 'wasm-unsafe-eval'; connect-src data:; "
                 "form-action 'self' " REDIRECT "; frame-ancestors 'none'; base-uri 'none'", src);
        T_EQ_STR(header_value("Content-Security-Policy", got, sizeof got), want);
        // cb_page_csp writes that policy itself; a URI that is not a redirect URI gets false and CB_PAGE_CSP
        // alone, with no script-src: a page that could not name its form's target runs none of its scripts.
        static const struct { const char *uri; bool ok; } CASES[] = {
            { REDIRECT, true }, { "javascript:alert(1)", false }, { "", false }, { NULL, false },
        };
        for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
            cb_buf b;
            cb_buf_init(&b);
            T_EQ_INT(cb_page_csp(&b, CASES[i].uri, CB_PAGE_CLIENT), CASES[i].ok);
            T_EQ_STR(cb_buf_cstr(&b), CASES[i].ok ? want : CB_PAGE_CSP);
            cb_buf_free(&b);
        }
        // 'unsafe-inline' is style-src's alone, and no script may be eval'd as text.
        const char *inl = strstr(got, "'unsafe-inline'");
        T_CHECK(inl && inl == strstr(got, "style-src 'unsafe-inline'") + strlen("style-src ") && !strstr(inl + 1, "'unsafe-inline'"));
        T_CHECK(!strstr(got, "'unsafe-eval'") && !strstr(got, "script-src *") && !strstr(got, "script-src 'self'"));
        // The scripts follow the markup of the page: the form it reads is parsed before they run.
        T_CHECK(strstr(g_a.body, "<script>") > strstr(g_a.body, "Sign in with a passkey"));
        T_CHECK(strstr(g_a.body, "</script>\n</body></html>\n") != NULL);
    }
    T_CHECK(body_has("<form method=\"post\" action=\"" ISSUER "/authorize\" data-passkey=\"get\""));
    T_CHECK(body_has(" hidden>\n"));   // shown by the browser's client only
    T_CHECK(body_has("<input type=\"hidden\" name=\"step\" value=\"passkey\">"));
    T_CHECK(body_has("autocomplete=\"current-password\" required"));   // the password form, as it was
    char v[128];
    T_EQ_INT((int)strlen(attr_of("challenge", v, sizeof v)), 43);
    T_EQ_STR(attr_of("rp-id", v, sizeof v), RP_ID);
    T_EQ_INT(auth_fakestore_challenges(g_ctx.store), 1);
    T_EQ_INT(send_rq((rq){ .method = "GET", .path = "/oauth/passkey.js" }), 404);
    teardown();
    // Under a path prefix: the form's action is inside it, the relying party is the host.
    g_public_url = ISSUER "/openloops";
    setup();
    fresh(&fl, "none", REDIRECT);
    authz_args a = args_for(fl.client_id);
    a.resource = NULL;
    T_EQ_INT(authorize(&a), 200);
    T_CHECK(body_has("<form method=\"post\" action=\"" ISSUER "/openloops/authorize\" data-passkey=\"get\""));
    T_EQ_STR(attr_of("rp-id", v, sizeof v), RP_ID);
    teardown();
    g_public_url = ISSUER "/";
}

// The relying party of an issuer: its host in lowercase for the RP ID, and its origin as a browser writes one.
static void relying_party_of_the_issuer(void) {
    static const struct { const char *public_url, *rp_id, *origin; } CASES[] = {
        { "https://api.example/", "api.example", "https://api.example" },
        { "https://API.Example:8443/openloops", "api.example", "https://api.example:8443" },
        { "https://api.example:443/a/b", "api.example", "https://api.example" },
        { "http://localhost:8642", "localhost", "http://localhost:8642" },
        { "http://[::1]:8642", "[::1]", "http://[::1]:8642" },
    };
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        memset(&g_cfg, 0, sizeof g_cfg);
        cb_strlcpy(g_cfg.public_url, CASES[i].public_url, sizeof g_cfg.public_url);
        cb_ctx ctx = { .cfg = &g_cfg };
        char rp[64], origin[128];
        T_CHECK(cb_oauth_passkey_rp(&ctx, rp, sizeof rp, origin, sizeof origin));
        T_EQ_STR(rp, CASES[i].rp_id);
        T_EQ_STR(origin, CASES[i].origin);
    }
    memset(&g_cfg, 0, sizeof g_cfg);
    cb_ctx none = { .cfg = &g_cfg };
    char rp[64], origin[128];
    T_CHECK(!cb_oauth_passkey_rp(&none, rp, sizeof rp, origin, sizeof origin));   // no issuer
    cb_strlcpy(g_cfg.public_url, "ftp://api.example", sizeof g_cfg.public_url);
    T_CHECK(!cb_oauth_passkey_rp(&none, rp, sizeof rp, origin, sizeof origin));   // not http(s)
    cb_strlcpy(g_cfg.public_url, "https://api.example", sizeof g_cfg.public_url);
    T_CHECK(!cb_oauth_passkey_rp(&none, rp, 5, origin, sizeof origin));           // does not fit
    T_EQ_STR(origin, "");
}

// ON, the whole trip: a password sign-in, a passkey added from the consent page, then a sign-in with the passkey alone
// to a code, a token and the protected route.
// The whole trip for both algorithms: sign in with the password, add a passkey, sign in with it alone, consent, a code,
// a token, the protected route. `prefix` is the issuer's path ("" for none): the same host and origin either way.
static void whole_trip(const char *public_url, const char *resource) {
    g_public_url = public_url;
    g_resource = resource;
    for (int alg = -8; alg <= -7; alg++) {
        setup();
        flow fl;
        fresh(&fl, "none", REDIRECT);
        authz_args a = args_for(fl.client_id);
        T_EQ_INT(authorize(&a), 200);
        take_page(&fl);
        T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
        take_page(&fl);
        // The consent page offers the passkey for this account, and carries the client that runs the ceremony.
        check_page_headers();
        T_CHECK(body_has("<script>"));
        T_CHECK(body_has("data-passkey=\"create\""));
        char v[128], handle[32];
        uint8_t id[CB_UUID_BYTES];
        T_CHECK(cb_uuid_pack(g_row.id, id));
        b64url(id, sizeof id, handle, sizeof handle);
        T_EQ_STR(attr_of("user-id", v, sizeof v), handle);
        T_EQ_STR(attr_of("user-name", v, sizeof v), "ALICE");
        T_EQ_STR(attr_of("algs", v, sizeof v), "-7 -8");
        sa_cred c;
        T_CHECK(sa_new(&c, alg, 7, 32));
        ceremony ok = { 0 };
        T_EQ_INT(add_passkey(&fl, &c, &ok), 200);
        take_page(&fl);
        T_CHECK(body_has("<h1>Allow access?</h1>") && !body_has("data-passkey") && !body_has("<script"));
        T_CHECK(has_header("Content-Security-Policy", CSP_TO));   // nothing offered: the page without a script
        cb_passkey_row row;
        T_EQ_INT(auth_fakestore_passkey_at(g_ctx.store, 0, &row), CB_OK);
        T_EQ_STR(row.user_id, g_row.id);
        T_EQ_INT(row.alg, alg);
        T_EQ_STR(row.fmt, "none");
        // A new authorization, the passkey alone.
        login_page(&fl);
        T_EQ_INT(sign_in(&fl, &c, handle, &ok), 200);
        take_page(&fl);
        T_CHECK(body_has("<h1>Allow access?</h1>") && body_has("<dt>Account</dt><dd>ALICE</dd>"));
        T_EQ_STR(fl.user, g_row.id);
        T_EQ_INT(auth_fakestore_passkey_at(g_ctx.store, 0, &row), CB_OK);
        T_EQ_INT((int)row.sign_count, (int)c.count);
        T_CHECK(row.last_used_at == g_now);
        T_EQ_INT(do_consent(&fl, "allow"), 302);
        loc_param("code", fl.code, sizeof fl.code);
        T_EQ_INT(exchange(&fl, VERIFIER, REDIRECT, NULL), 200);
        T_EQ_INT(call_mcp("/mcp", fl.access), 200);
        T_EQ_STR(g_a.body, "hello ALICE");
        sa_free(&c);
        teardown();
    }
    g_public_url = ISSUER "/";
    g_resource = RESOURCE;
}

static void add_then_sign_in_with_the_passkey(void) { whole_trip(ISSUER "/", RESOURCE); }

// The same trip under a path prefix (issuer https://api.example/openloops): its form actions, the
// relying party, the challenge's binding and the token's resource all hold with the prefix on the issuer.
static void whole_trip_under_a_path_prefix(void) { whole_trip(ISSUER "/openloops", ISSUER "/openloops/mcp"); }

// Each refusal of step=passkey: the login page again (401, its error line), and the log names the step that refused.
static void sign_in_refusals(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    sa_cred c;
    T_CHECK(sa_new(&c, -7, 8, 32));
    char handle[32];
    enroll(&fl, "alice", &c, handle);
    static const struct {
        const char *why;
        ceremony    m;
    } CASES[] = {
        { "refused: origin", { .origin = "https://evil.example" } },
        { "refused: rp id", { .rp_id = "evil.example" } },
        { "refused: type", { .type = "webauthn.create" } },
        { "refused: user verification", { .flags_set = true, .flags = CB_WA_FLAG_UP } },
        { "refused: user presence", { .flags_set = true, .flags = CB_WA_FLAG_UV } },
        { "refused: signature", { .bad_signature = true } },
        { "refused: cross origin", { .cross_origin = true } },
        { "refused: top origin", { .extra = ",\"topOrigin\":\"https://api.example\"" } },
        { "refused: client data", { .extra = ",\"type\":\"webauthn.get\"" } },   // a member twice
        { "refused: unknown credential", { .cred_id = (const uint8_t *)"no-such-credential", .cred_id_len = 18 } },
        { "refused: challenge", { .challenge = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } },   // never issued
    };
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        refill();   // the page's GET and the POST each take the address's bucket
        login_page(&fl);
        uint64_t seq = cb_log_last_seq();
        T_EQ_INT(sign_in(&fl, &c, handle, &CASES[i].m), 401);
        if (!logged(seq, CASES[i].why)) fprintf(stderr, "case %zu: no log line \"%s\"\n", i, CASES[i].why);
        T_CHECK(logged(seq, CASES[i].why));
        T_CHECK(body_has("That passkey did not work"));
    }
    // The userHandle of another account (bob, who has no passkey of this credential).
    refill();
    make_user("BOB");
    uint8_t bob[CB_UUID_BYTES];
    char bob_handle[32];
    T_CHECK(cb_uuid_pack(g_row.id, bob));
    b64url(bob, sizeof bob, bob_handle, sizeof bob_handle);
    login_page(&fl);
    uint64_t seq = cb_log_last_seq();
    ceremony other = { .user_handle = bob_handle };
    T_EQ_INT(sign_in(&fl, &c, handle, &other), 401);
    T_CHECK(logged(seq, "refused: user handle"));
    // The same assertion twice: its challenge is spent by the first.
    login_page(&fl);
    ceremony ok = { 0 };
    T_EQ_INT(sign_in(&fl, &c, handle, &ok), 200);
    seq = cb_log_last_seq();
    {
        // Replay the page that was answered: the same fields, the same challenge.
        login_page(&fl);
        char spent[64];
        attr_of("challenge", spent, sizeof spent);
        T_EQ_INT(sign_in(&fl, &c, handle, &ok), 200);
        login_page(&fl);
        ceremony again = { .challenge = spent };
        T_EQ_INT(sign_in(&fl, &c, handle, &again), 401);
        T_CHECK(logged(seq, "refused: challenge"));
    }
    // A challenge past its five minutes.
    login_page(&fl);
    g_now += 5 * 60000;
    seq = cb_log_last_seq();
    T_EQ_INT(sign_in(&fl, &c, handle, &ok), 401);
    T_CHECK(logged(seq, "refused: challenge"));
    // A challenge issued for another authorization request (another state): its binding is not this one's.
    authz_args b = args_for(fl.client_id);
    b.state = "another-state";
    T_EQ_INT(authorize(&b), 200);
    char foreign[64];
    attr_of("challenge", foreign, sizeof foreign);
    login_page(&fl);
    seq = cb_log_last_seq();
    ceremony cross = { .challenge = foreign };
    T_EQ_INT(sign_in(&fl, &c, handle, &cross), 401);
    T_CHECK(logged(seq, "refused: challenge"));
    // The counter: one that does not move forward is refused, and logged as a warning (a cloned passkey?).
    login_page(&fl);
    seq = cb_log_last_seq();
    cb_passkey_row stored;
    T_EQ_INT(auth_fakestore_passkey_at(g_ctx.store, 0, &stored), CB_OK);
    ceremony same = { .count_set = true, .count = (uint32_t)stored.sign_count };
    T_EQ_INT(sign_in(&fl, &c, handle, &same), 401);
    T_CHECK(logged(seq, "refused: sign count"));
    T_CHECK(logged(seq, "cloned passkey"));
    // A login form token that is not this page's: refused before a passkey byte is read.
    refill();
    login_page(&fl);
    cb_strlcpy(fl.csrf, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", sizeof fl.csrf);
    ceremony wrong_csrf = { 0 };
    T_EQ_INT(sign_in(&fl, &c, handle, &wrong_csrf), 403);
    // After all of that, the passkey still signs in.
    login_page(&fl);
    T_EQ_INT(sign_in(&fl, &c, handle, &ok), 200);
    sa_free(&c);
    teardown();
}

// Each refusal of step=passkey_add: the consent page again (400, its error line), nothing stored.
static void add_refusals(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    sa_cred c;
    T_CHECK(sa_new(&c, -7, 9, 32));
    // An RS256 key, which this server does not take.
    uint8_t rsa[16];
    size_t at = 0;
    sa_cbor_head(rsa, &at, 5, 3);
    rsa[at++] = 0x01; rsa[at++] = 0x03;
    rsa[at++] = 0x03; rsa[at++] = 0x39; rsa[at++] = 0x01; rsa[at++] = 0x00;
    rsa[at++] = 0x20; rsa[at++] = 0x41; rsa[at++] = 0x01;
    static const struct {
        const char *why;
        ceremony    m;
    } CASES[] = {
        { "refused: origin", { .origin = "https://evil.example" } },
        { "refused: type", { .type = "webauthn.get" } },
        { "refused: rp id", { .rp_id = "evil.example" } },
        { "refused: user verification", { .flags_set = true, .flags = CB_WA_FLAG_UP } },
        { "refused: challenge", { .challenge = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" } },
    };
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        login_page(&fl);
        T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
        take_page(&fl);
        uint64_t seq = cb_log_last_seq();
        T_EQ_INT(add_passkey(&fl, &c, &CASES[i].m), 400);
        if (!logged(seq, CASES[i].why)) fprintf(stderr, "case %zu: no log line \"%s\"\n", i, CASES[i].why);
        T_CHECK(logged(seq, CASES[i].why));
        T_CHECK(body_has("The passkey could not be added") && body_has("<h1>Allow access?</h1>"));
        T_CHECK(body_has("data-passkey=\"create\""));   // still offered: the account has none
    }
    login_page(&fl);
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    take_page(&fl);
    uint64_t seq = cb_log_last_seq();
    ceremony rs = { .cose = rsa, .cose_len = at };
    T_EQ_INT(add_passkey(&fl, &c, &rs), 400);
    T_CHECK(logged(seq, "refused: algorithm"));
    cb_passkey_row row;
    T_EQ_INT(auth_fakestore_passkey_at(g_ctx.store, 0, &row), CB_E_NOT_FOUND);
    // A challenge issued to another account: bob's consent page answered on alice's form.
    refill();
    take_page(&fl);
    char alices_challenge[64];
    attr_of("challenge", alices_challenge, sizeof alices_challenge);
    make_user("BOB");
    login_page(&fl);
    T_EQ_INT(do_login(&fl, "bob", PASSWORD), 200);
    take_page(&fl);
    seq = cb_log_last_seq();
    ceremony stolen = { .challenge = alices_challenge };
    T_EQ_INT(add_passkey(&fl, &c, &stolen), 400);
    T_CHECK(logged(seq, "refused: challenge"));
    // A register challenge offered to the sign-in step: another ceremony's. Bob adds the passkey, then signs in with it
    // over the challenge alice's consent page was issued to register one.
    refill();
    login_page(&fl);
    T_EQ_INT(do_login(&fl, "bob", PASSWORD), 200);
    take_page(&fl);
    T_EQ_INT(add_passkey(&fl, &c, &(ceremony){ 0 }), 200);   // bob has this passkey now
    login_page(&fl);
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    char reg_challenge[64];
    attr_of("challenge", reg_challenge, sizeof reg_challenge);
    login_page(&fl);
    seq = cb_log_last_seq();
    char bob_handle[32];
    uint8_t bob[CB_UUID_BYTES];
    T_CHECK(cb_uuid_pack(g_row.id, bob));
    b64url(bob, sizeof bob, bob_handle, sizeof bob_handle);
    ceremony kind = { .challenge = reg_challenge };
    T_EQ_INT(sign_in(&fl, &c, bob_handle, &kind), 401);
    T_CHECK(logged(seq, "refused: challenge"));
    T_EQ_INT(sign_in(&fl, &c, bob_handle, &(ceremony){ 0 }), 200);   // the page's own challenge: bob's passkey holds
    // The same credential id again, for alice: refused, the first stays bob's.
    login_page(&fl);
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    take_page(&fl);
    seq = cb_log_last_seq();
    T_EQ_INT(add_passkey(&fl, &c, &(ceremony){ 0 }), 400);
    T_CHECK(logged(seq, "refused: credential id registered"));
    // Malformed fields: not base64url, a field given twice.
    refill();
    login_page(&fl);
    T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
    take_page(&fl);
    static const char *const BAD[] = { "passkey_attestation=!!!!", "passkey_attestation=A&passkey_attestation=A" };
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) {
        form f;
        login_body(&fl, NULL, NULL, "passkey_add", &f);
        f_add(&f, "user", fl.user);
        cb_buf_putc(&f.b, '&');
        cb_buf_puts(&f.b, BAD[i]);
        seq = cb_log_last_seq();
        int st = post("/authorize", f_str(&f));
        f_free(&f);
        T_CHECK(st == 400 && logged(seq, "refused: client data"));
    }
    // Malformed CBOR in the attestation object, each with client data and a challenge that hold: an indefinite map,
    // a map with a key twice, a float, an object cut short, and authenticator data whose key is cut short.
    static const uint8_t INDEF[] = { 0xbf, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0xff };
    static const uint8_t DUP[] = { 0xa3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e', 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e',
                                   0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0 };
    static const uint8_t FLOAT[] = { 0xa3, 0x63, 'f', 'm', 't', 0xf9, 0x3c, 0x00, 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0,
                                     0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a', 0x40 };
    const ceremony MALFORMED[] = { { .att = INDEF, .att_len = sizeof INDEF }, { .att = DUP, .att_len = sizeof DUP },
                                   { .att = FLOAT, .att_len = sizeof FLOAT }, { .att_cut = 1 } };
    refill();
    for (size_t i = 0; i < sizeof MALFORMED / sizeof MALFORMED[0]; i++) {
        login_page(&fl);
        T_EQ_INT(do_login(&fl, "alice", PASSWORD), 200);
        take_page(&fl);
        seq = cb_log_last_seq();
        T_EQ_INT(add_passkey(&fl, &c, &MALFORMED[i]), 400);
        T_CHECK(logged(seq, "refused: attestation object"));
    }
    sa_free(&c);
    teardown();
}

// The passkey steps take the address's login bucket (CB_LIMIT_AUTHORIZE_IP), as the password does.
static void passkey_attempts_are_limited(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    sa_cred c;
    T_CHECK(sa_new(&c, -7, 10, 16));
    login_page(&fl);
    int refused = 0, limited = 0;
    ceremony bad = { .bad_signature = true };
    char handle[32] = "AAAAAAAAAAAAAAAAAAAAAA";
    for (int i = 0; i < 25; i++) {
        int st = sign_in(&fl, &c, handle, &bad);
        if (st == 401) refused++;
        else if (st == 429) limited++;
    }
    T_EQ_INT(refused, 19);   // the page's GET took one of the address's 20
    T_EQ_INT(limited, 6);
    T_CHECK(body_has("Too many attempts") && !body_has("data-passkey"));   // a limited page issues no ceremony
    sa_free(&c);
    teardown();
}

// The login page's GET takes the same bucket when passkeys are on: past it the page is a 429 and writes no challenge
// row, so an address cannot grow the challenge table by fetching the page.
static void the_login_page_get_is_limited_and_writes_no_row(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    login_page(&fl);
    int n = auth_fakestore_challenges(g_ctx.store);
    T_CHECK(n >= 1);
    authz_args a = args_for(fl.client_id);
    int ok = 0, limited = 0;
    for (int i = 0; i < 40; i++) {
        int st = authorize(&a);
        if (st == 200) { ok++; n = auth_fakestore_challenges(g_ctx.store); }
        else if (st == 429) limited++;
    }
    T_EQ_INT(ok, 19);        // the page above took one of the address's 20
    T_EQ_INT(limited, 21);
    T_CHECK(body_has("Too many attempts") && !body_has("data-passkey"));
    T_EQ_INT(auth_fakestore_challenges(g_ctx.store), n);   // a 429 page wrote no row
    // With passkeys off the GET takes no bucket (the page is as before): the same 40 fetches all answer 200.
    g_cfg.oauth_passkeys = false;
    refill();
    int off_ok = 0;
    for (int i = 0; i < 40; i++) if (authorize(&a) == 200) off_ok++;
    T_EQ_INT(off_ok, 40);
    teardown();
}

// Boot says, next to the admin token's warning, when passkeys are on where they cannot work: an issuer whose host is an
// IP address (a browser refuses one as an RP ID), and an app that has no OAuth server (no login page at all).
static void boot_warns_where_passkeys_cannot_work(void) {
    static const struct { const char *url; const char *warn; } IPS[] = {
        { "http://127.0.0.1:8642", "is an IP address" },
        { "https://203.0.113.9/openloops", "is an IP address" },
        { "https://[::1]:8443", "is an IP address" },
        { "http://localhost:8642", NULL },
        { "https://api.example", NULL },
        { "https://203.0.113.9.example", NULL },   // a name that starts like an address is a name
    };
    const char *saved = g_public_url;
    for (size_t i = 0; i < sizeof IPS / sizeof IPS[0]; i++) {
        g_public_url = IPS[i].url;
        uint64_t seq = cb_log_last_seq();
        setup();
        T_CHECK(logged(seq, "CBASE_OAUTH_PASSKEYS=1") == (IPS[i].warn != NULL));
        if (IPS[i].warn) T_CHECK(logged(seq, IPS[i].warn));
        T_CHECK(!logged(seq, "declares no oauth_server"));
        teardown();
    }
    g_public_url = saved;
    // No oauth_server in the app: the setting does nothing, and the line says so (and no other).
    setup();
    cb_router_free(g_ctx.router);
    g_ctx.router = cb_router_new();
    g_app.oauth_server = false;
    uint64_t seq = cb_log_last_seq();
    T_EQ_INT(cb_routes_register(&g_ctx), CB_OK);
    T_CHECK(logged(seq, "declares no oauth_server"));
    T_CHECK(!logged(seq, "is an IP address"));
    // Passkeys off: neither line, whatever the app and the issuer are.
    g_cfg.oauth_passkeys = false;
    cb_router_free(g_ctx.router);
    g_ctx.router = cb_router_new();
    seq = cb_log_last_seq();
    T_EQ_INT(cb_routes_register(&g_ctx), CB_OK);
    T_CHECK(!logged(seq, "CBASE_OAUTH_PASSKEYS=1"));
    teardown();
}

// A store that keeps no passkeys (its entries NULL, as the item layout's) refuses to start with passkeys on, naming
// the setting; with them off it starts.
static void a_store_without_passkeys_refuses_to_start(void) {
    setup();
    cb_router_free(g_ctx.router);
    g_ctx.router = cb_router_new();
    auth_fakestore_drop_passkey_ops(g_ctx.store);
    uint64_t seq = cb_log_last_seq();
    T_EQ_INT(cb_oauth_routes(&g_ctx), CB_E_STATE);
    T_CHECK(logged(seq, "CBASE_OAUTH_PASSKEYS=1"));
    g_cfg.oauth_passkeys = false;
    cb_router_free(g_ctx.router);
    g_ctx.router = cb_router_new();
    T_EQ_INT(cb_oauth_routes(&g_ctx), CB_OK);
    teardown();
}

// Nothing a ceremony carries reaches the log: no challenge, no client data, no signature.
static void logs_hold_no_passkey_bytes(void) {
    setup();
    flow fl;
    fresh(&fl, "none", REDIRECT);
    sa_cred c;
    T_CHECK(sa_new(&c, -7, 11, 32));
    char handle[32], challenge[64];
    uint64_t seq = cb_log_last_seq();
    enroll(&fl, "alice", &c, handle);
    login_page(&fl);
    attr_of("challenge", challenge, sizeof challenge);
    T_EQ_INT(sign_in(&fl, &c, handle, &(ceremony){ 0 }), 200);
    char id[100];
    b64url(c.id, c.id_len, id, sizeof id);
    static cb_log_entry e[512];
    size_t n = cb_log_read(seq, CB_LOG_DEBUG, e, 512);
    T_CHECK(n > 0);
    for (size_t i = 0; i < n; i++) T_CHECK(!strstr(e[i].msg, challenge) && !strstr(e[i].msg, id) && !strstr(e[i].msg, handle));
    sa_free(&c);
    teardown();
}

int main(void) {
    cb_log_init(CB_LOG_DEBUG, 2048);
    T_RUN(off_pages_match_the_golden);
    T_RUN(off_endpoint_pages_are_as_before);
    T_RUN(off_has_no_steps);
    T_RUN(relying_party_of_the_issuer);
    T_RUN(on_the_pages_offer_a_passkey);
    T_RUN(add_then_sign_in_with_the_passkey);
    T_RUN(whole_trip_under_a_path_prefix);
    T_RUN(sign_in_refusals);
    T_RUN(add_refusals);
    T_RUN(passkey_attempts_are_limited);
    T_RUN(the_login_page_get_is_limited_and_writes_no_row);
    T_RUN(boot_warns_where_passkeys_cannot_work);
    T_RUN(a_store_without_passkeys_refuses_to_start);
    T_RUN(logs_hold_no_passkey_bytes);
    return T_DONE();
}
