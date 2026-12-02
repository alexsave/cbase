// fz_oauth_authorize.c - the OAuth endpoints (oauth/oauth_http.h) as anyone can reach them: GET and POST
// /authorize, POST /token and POST /revoke, through the router and the real handlers, on the in-RAM store.
//
// Input: [route][rest]. route % 4: 0 GET /authorize with `rest` as the query; 1 POST /authorize, 2 POST /token,
// 3 POST /revoke, each with `rest` as an application/x-www-form-urlencoded body. Two clients are registered under
// fixed ids (seeds name them): c_fuzzclient000000000000, public, redirect https://claude.ai/api/mcp/auth_callback
// and http://127.0.0.1:53119/callback; c_fuzzsecret000000000000, secret "fuzz-secret", redirect
// https://example.test/cb?keep=1. An account ALICE exists with the password in PASSWORD.
// Invariants, whatever the bytes: the handler returns (no crash, ASan and UBSan clean); a Location header is only
// ever a registered redirect URI (byte for byte up to its query) followed by a query that starts with '?' or '&'
// and holds an iss; an HTML body never holds a raw "<script"; a page and every JSON answer is no-store; a status
// is one the endpoints name; an error page or a redirect is never an answer to a request whose client is not
// registered (no Location without a known client).
#include "fz.h"

#include "auth/auth.h"
#include "cbase/app.h"
#include "cbase/provider.h"
#include "config.h"
#include "handler.h"
#include "lib_auth_fakestore.h"
#include "net/router.h"
#include "oauth/oauth.h"
#include "rate_limits.h"
#include "util/clock.h"
#include "util/err.h"

#include <strings.h>

#define PUBLIC_ID "c_fuzzclient000000000000"
#define SECRET_ID "c_fuzzsecret000000000000"
#define PASSWORD  "correct-horse-battery"
#define NOW_MS    1800000000000LL

static cb_config g_cfg;
static cb_app    g_app;
static cb_ctx    g_ctx;
static bool      g_ready;

static int64_t fixed_now(void) { return NOW_MS; }

static void put_client(const char *id, const char *secret, const char *const *uris, int n) {
    cb_oauth_client_row r;
    memset(&r, 0, sizeof r);
    snprintf(r.client_id, sizeof r.client_id, "%s", id);
    if (secret) {
        cb_oauth_sha256_hex(secret, r.secret_hash);
        r.auth_method = 2;
    }
    snprintf(r.name, sizeof r.name, "Fuzz <b>client</b>");
    for (int i = 0; i < n; i++) snprintf(r.redirect_uris[i], sizeof r.redirect_uris[i], "%s", uris[i]);
    r.n_redirects = n;
    snprintf(r.scope, sizeof r.scope, "mcp");
    r.refresh_token = true;
    r.created_at = NOW_MS;
    r.expires_at = NOW_MS + 30LL * 24 * 3600 * 1000;
    if (g_ctx.store->ops->oauth_client_put(g_ctx.store, &r) != CB_OK) abort();
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    return 0;
}

static void setup(void) {
    if (g_ready) return;
    snprintf(g_cfg.jwt_secret, sizeof g_cfg.jwt_secret, "fuzz-oauth-secret-with-enough-bytes");
    snprintf(g_cfg.allowed_origins, sizeof g_cfg.allowed_origins, "*");
    snprintf(g_cfg.public_url, sizeof g_cfg.public_url, "https://api.example/");
    snprintf(g_cfg.oauth_resource_path, sizeof g_cfg.oauth_resource_path, "/mcp");
    snprintf(g_cfg.oauth_scopes, sizeof g_cfg.oauth_scopes, "mcp");
    snprintf(g_cfg.oauth_redirect_allow, sizeof g_cfg.oauth_redirect_allow, "https://claude.ai/api/mcp/auth_callback,http://127.0.0.1,https://example.test/cb");
    g_cfg.oauth_register_burst = 20;
    g_cfg.oauth_code_ttl_s = 60;
    g_cfg.oauth_allow_signup = true;
    g_cfg.jwt_ttl_s = 3600;
    g_app.name = "fz-oauth";
    g_app.account_domain = "accounts.example";
    g_app.auth_routes = true;
    g_app.oauth_server = true;
    g_ctx.cfg = &g_cfg;
    g_ctx.prov = &cb_provider_local;
    g_ctx.app = &g_app;
    g_ctx.store = auth_fakestore_new();
    cb_auth_now = fixed_now;
    if (cb_auth_new(&g_ctx, &g_ctx.auth) != CB_OK) abort();
    g_ctx.router = cb_router_new();
    if (cb_routes_register(&g_ctx) != CB_OK) abort();
    cb_session s;
    if (cb_auth_signup(g_ctx.auth, "alice@accounts.example", PASSWORD, "ALICE", &s) != CB_OK) abort();
    const char *pub[] = { "https://claude.ai/api/mcp/auth_callback", "http://127.0.0.1:53119/callback" };
    const char *sec[] = { "https://example.test/cb?keep=1" };
    put_client(PUBLIC_ID, NULL, pub, 2);
    put_client(SECRET_ID, "fuzz-secret", sec, 1);
    g_ready = true;
}

static const char *const REGISTERED[] = { "https://claude.ai/api/mcp/auth_callback", "http://127.0.0.1:53119/callback",
                                          "https://example.test/cb?keep=1" };

static bool header_has(const char *headers, const char *name, const char *value) {
    char line[1200];
    snprintf(line, sizeof line, "%s: %s\r\n", name, value);
    for (const char *p = headers; (p = strstr(p, line)) != NULL; p++)
        if (p == headers || p[-1] == '\n') return true;
    return false;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    setup();
    cb_limits_reset();
    cb_limits_configure(&g_cfg);
    int route = data[0] % 4;
    char *rest = malloc(size);
    if (!rest) abort();
    memcpy(rest, data + 1, size - 1);
    rest[size - 1] = 0;

    cb_http_req r;
    memset(&r, 0, sizeof r);
    static const char *const METHOD[] = { "GET", "POST", "POST", "POST" };
    static const char *const PATH[] = { "/authorize", "/authorize", "/token", "/revoke" };
    snprintf(r.method, sizeof r.method, "%s", METHOD[route]);
    r.meth = (uint8_t)cb_http_method_id(METHOD[route]);
    r.path = PATH[route];
    r.query = route == 0 ? rest : "";
    r.minor = 1;
    snprintf(r.peer, sizeof r.peer, "203.0.113.9");
    if (route != 0) {
        r.headers[r.n_headers++] = (cb_http_header){ "Content-Type", "application/x-www-form-urlencoded" };
        r.body = (const uint8_t *)rest;
        r.body_len = size - 1;
    }
    cb_http_res res;
    cb_res_init(&res);
    cb_handle(&g_ctx, &r, &res);
    const char *headers = cb_buf_cstr(&res.headers);

    FZ_CHECK(res.status == 200 || res.status == 302 || (res.status >= 400 && res.status <= 429) || res.status == 500 || res.status == 503);
    // Every answer of these routes is no-store (the router's own 404/405/413 for a body too big are not these routes').
    bool ours = res.status != 404 && res.status != 405 && res.status != 413;
    if (ours) FZ_CHECK(header_has(headers, "Cache-Control", "no-store"));
    // An HTML page holds no raw script, no external reference, and carries the CSP.
    if (header_has(headers, "Content-Type", "text/html; charset=utf-8")) {
        char *body = malloc(res.body.len + 1);
        if (!body) abort();
        memcpy(body, res.body.p, res.body.len);
        body[res.body.len] = 0;
        FZ_CHECK(strcasestr(body, "<script") == NULL);
        FZ_CHECK(strstr(body, "<img") == NULL && strstr(body, "<iframe") == NULL);
        free(body);
        FZ_CHECK(strstr(headers, "Content-Security-Policy: default-src 'none';") != NULL);
    }
    // A redirect goes only to a registered URI, byte for byte, then a query that carries the issuer.
    const char *loc = strstr(headers, "Location: ");
    if (loc) {
        loc += 10;
        size_t n = strcspn(loc, "\r");
        FZ_CHECK(res.status == 302);
        bool ok = false;
        for (size_t i = 0; i < sizeof REGISTERED / sizeof REGISTERED[0]; i++) {
            size_t k = strlen(REGISTERED[i]);
            if (n > k && memcmp(loc, REGISTERED[i], k) == 0 && (loc[k] == '?' || loc[k] == '&')) ok = true;
        }
        FZ_CHECK(ok);
        char *copy = malloc(n + 1);
        if (!copy) abort();
        memcpy(copy, loc, n);
        copy[n] = 0;
        FZ_CHECK(strstr(copy, "iss=https%3A%2F%2Fapi.example") != NULL || strstr(copy, "iss=https://api.example") != NULL);
        FZ_CHECK(strchr(copy, ' ') == NULL && strchr(copy, '"') == NULL && strchr(copy, '<') == NULL);
        free(copy);
    }
    cb_res_free(&res);
    free(rest);
    return 0;
}
