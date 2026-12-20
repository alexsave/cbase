// unit_oauth_http.c - the OAuth server's routes (oauth/oauth_http.h) and cb_oauth_require, in process
// through cb_handle against the in-RAM store (lib_auth_fakestore.c): nothing here opens a socket.
//   * with cb_app.oauth_server off, no OAuth route exists and every other answer is what it was;
//   * the two metadata documents, byte for byte, with their headers;
//   * POST /register: the content type, the body, the allow list, the limit, the answer, the log;
//   * cb_oauth_require: the exact WWW-Authenticate strings.
#include "t.h"
#include "cbase/app.h"
#include "cbase/provider.h"

#include "auth/auth.h"
#include "auth/auth_http.h"
#include "handler.h"
#include "lib_auth_fakestore.h"
#include "net/router.h"
#include "oauth/oauth.h"
#include "oauth/oauth_http.h"
#include "rate_limits.h"
#include "util/clock.h"
#include "util/err.h"
#include "util/log.h"
#include "util/str.h"

#include <openssl/sha.h>
#include <stdlib.h>

#include "hex/hex.h"

static cb_config g_cfg;
static cb_ctx g_ctx;

static void mcp_route(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res);
static const cb_route MCP_ROUTES[] = {
    { "GET", "/mcp", CB_ROUTE_POOL, mcp_route, 0, 0 },
    { "GET", "/mcp-read", CB_ROUTE_POOL, mcp_route, 0, 0 },
    { "GET", "/mcp-two", CB_ROUTE_POOL, mcp_route, 0, 0 },
    { "GET", "/mcp-open", CB_ROUTE_POOL, mcp_route, 0, 0 },
    { "GET", "/mcp-nowho", CB_ROUTE_POOL, mcp_route, 0, 0 },
};
static const cb_route_list MCP_LIST = { MCP_ROUTES, 5 };
static const cb_route_list *const MCP_LISTS[] = { &MCP_LIST };

static cb_app g_app;

static void app_with(bool oauth_server) {
    memset(&g_app, 0, sizeof g_app);
    g_app.name = "unit-oauth-http";
    g_app.account_domain = "accounts.example";
    g_app.health_route = true;
    g_app.auth_routes = true;
    g_app.oauth_server = oauth_server;
    g_app.routes = MCP_LISTS;
    g_app.n_route_lists = 1;
}

static int64_t g_now;
static int64_t fake_now(void) { return g_now; }

static void setup_cfg(const char *public_url, const char *path, const char *scopes, const char *origins) {
    memset(&g_cfg, 0, sizeof g_cfg);
    strcpy(g_cfg.jwt_secret, "unit-oauth-http-secret-with-enough-bytes");
    cb_strlcpy(g_cfg.allowed_origins, origins, sizeof g_cfg.allowed_origins);
    cb_strlcpy(g_cfg.public_url, public_url, sizeof g_cfg.public_url);
    cb_strlcpy(g_cfg.oauth_resource_path, path, sizeof g_cfg.oauth_resource_path);
    cb_strlcpy(g_cfg.oauth_scopes, scopes, sizeof g_cfg.oauth_scopes);
    strcpy(g_cfg.oauth_redirect_allow,
           "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback,http://localhost,http://127.0.0.1");
    g_cfg.oauth_register_burst = 20;
    g_cfg.jwt_ttl_s = 3600;
}

static void setup_full(bool oauth_server, const char *public_url, const char *path, const char *scopes, const char *origins) {
    setup_cfg(public_url, path, scopes, origins);
    app_with(oauth_server);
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
static void setup(void) { setup_full(true, "https://api.example/", "/mcp", "mcp", "*"); }

static void teardown(void) {
    cb_auth_now = cb_now_ms;
    cb_router_free(g_ctx.router);
    cb_auth_free(g_ctx.auth);
    auth_fakestore_free(g_ctx.store);
    memset(&g_ctx, 0, sizeof g_ctx);
}

// ---- one request ------------------------------------------------------------------------

typedef struct {
    int     status;
    char    body[4096];
    size_t  len;
    char    headers[2048];
    bool    to_pool;
} answer;
static answer g_a;
static const char *g_peer;

typedef struct {
    const char *method, *path, *content_type, *bearer, *origin, *body;
    size_t      body_len;   // 0: strlen(body)
    cb_user    *auth_user;
} rq;

static int send_rq(rq q) {
    cb_http_req r;
    memset(&r, 0, sizeof r);
    cb_strlcpy(r.method, q.method, sizeof r.method);
    r.path = q.path;
    r.query = "";
    r.minor = 1;
    char authz[2300];
    if (q.bearer) {
        snprintf(authz, sizeof authz, "Bearer %s", q.bearer);
        r.headers[r.n_headers++] = (cb_http_header){ "Authorization", authz };
    }
    if (q.content_type) r.headers[r.n_headers++] = (cb_http_header){ "Content-Type", q.content_type };
    if (q.origin) r.headers[r.n_headers++] = (cb_http_header){ "Origin", q.origin };
    if (g_peer) cb_strlcpy(r.peer, g_peer, sizeof r.peer);
    r.body = (const uint8_t *)q.body;
    r.body_len = q.body ? (q.body_len ? q.body_len : strlen(q.body)) : 0;
    r.auth_user = q.auth_user;
    cb_http_res res;
    cb_res_init(&res);
    cb_handle(&g_ctx, &r, &res);
    memset(&g_a, 0, sizeof g_a);
    g_a.status = res.status;
    g_a.to_pool = res.to_pool;
    cb_strlcpy(g_a.headers, cb_buf_cstr(&res.headers), sizeof g_a.headers);
    g_a.len = res.body.len < sizeof g_a.body - 1 ? res.body.len : 0;
    if (g_a.len) memcpy(g_a.body, res.body.p, g_a.len);
    cb_res_free(&res);
    return g_a.status;
}
static int get(const char *path) { return send_rq((rq){ .method = "GET", .path = path }); }

// Is `Name: value` one whole header line of the last answer?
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
// The value of the first header of that name, or "" when none.
static const char *header_value(const char *name, char *out, size_t cap) {
    char key[96];
    snprintf(key, sizeof key, "\r\n%s: ", name);
    char all[2100];
    snprintf(all, sizeof all, "\r\n%s", g_a.headers);
    const char *p = strstr(all, key);
    out[0] = 0;
    if (!p) return out;
    p += strlen(key);
    size_t n = strcspn(p, "\r");
    if (n >= cap) n = cap - 1;
    memcpy(out, p, n);
    out[n] = 0;
    return out;
}

// ---- OAuth off: nothing is there, and nothing else moved ---------------------------------------

typedef struct { const char *method, *path; bool built; } probe;   // built: this step serves it when on
static const probe OAUTH_PROBES[] = {
    { "GET", "/.well-known/oauth-protected-resource", true },
    { "GET", "/.well-known/oauth-protected-resource/mcp", true },
    { "HEAD", "/.well-known/oauth-protected-resource/mcp", true },
    { "GET", "/.well-known/oauth-authorization-server", true },
    { "POST", "/.well-known/oauth-authorization-server", true },
    { "POST", "/register", true },
    { "GET", "/register", true },
    { "GET", "/authorize", true },
    { "POST", "/authorize", true },
    { "POST", "/token", true },
    { "GET", "/token", true },     // POST only: the path is known, so the answer is the wrong-method one, not a 404
    { "POST", "/revoke", true },
    { "GET", "/.well-known/openid-configuration", false },   // never served (OAUTH_PLAN.md section 3)
};
typedef struct { const char *method, *path; } plain;
static const plain OTHER_PROBES[] = {
    { "GET", "/health" },
    { "HEAD", "/health" },
    { "POST", "/health" },
    { "GET", "/ready" },
    { "GET", "/metrics" },
    { "GET", "/" },
    { "GET", "/nope" },
    { "OPTIONS", "/mcp" },
    { "POST", "/v1/auth/signin" },
    { "GET", "/v1/auth/signin" },
    { "POST", "/v1/auth/refresh" },
    { "POST", "/v1/auth/signup" },
    { "POST", "/v1/auth/signout" },
    { "OPTIONS", "/v1/auth/signin" },
    { "GET", "/.well-known/other" },
};

typedef struct { int status; char headers[2048]; char body[256]; size_t len; } snap;
static snap snapshot(const char *method, const char *path) {
    snap s;
    memset(&s, 0, sizeof s);
    cb_limits_reset();
    send_rq((rq){ .method = method, .path = path, .origin = "https://app.example",
                  .content_type = "application/json", .body = "{}" });
    s.status = g_a.status;
    cb_strlcpy(s.headers, g_a.headers, sizeof s.headers);
    s.len = g_a.len < sizeof s.body ? g_a.len : sizeof s.body;
    memcpy(s.body, g_a.body, s.len);
    return s;
}
static bool same(const snap *a, const snap *b) {
    return a->status == b->status && a->len == b->len && strcmp(a->headers, b->headers) == 0 && memcmp(a->body, b->body, a->len) == 0;
}

static void oauth_off_changes_nothing(void) {
    enum { N_OAUTH = sizeof OAUTH_PROBES / sizeof OAUTH_PROBES[0], N_OTHER = sizeof OTHER_PROBES / sizeof OTHER_PROBES[0] };
    // The world with the OAuth server on: every probe recorded.
    static snap on_oauth[N_OAUTH], on_other[N_OTHER], off_oauth[N_OAUTH], off_other[N_OTHER], missing[N_OAUTH];
    setup_full(true, "https://api.example", "/mcp", "mcp", "*");
    for (int i = 0; i < N_OTHER; i++) on_other[i] = snapshot(OTHER_PROBES[i].method, OTHER_PROBES[i].path);
    for (int i = 0; i < N_OAUTH; i++) on_oauth[i] = snapshot(OAUTH_PROBES[i].method, OAUTH_PROBES[i].path);
    teardown();
    // Off. The routes the platform had before the OAuth server are answered as they were ...
    setup_full(false, "https://api.example", "/mcp", "mcp", "*");
    for (int i = 0; i < N_OTHER; i++) off_other[i] = snapshot(OTHER_PROBES[i].method, OTHER_PROBES[i].path);
    for (int i = 0; i < N_OAUTH; i++) off_oauth[i] = snapshot(OAUTH_PROBES[i].method, OAUTH_PROBES[i].path);
    // ... a path no route has, with the same method, answers every OAuth path's way ...
    for (int i = 0; i < N_OAUTH; i++) {
        missing[i] = snapshot(OAUTH_PROBES[i].method, "/no-such-route");
    }
    teardown();
    for (int i = 0; i < N_OTHER; i++) {
        if (!same(&on_other[i], &off_other[i])) fprintf(stderr, "differs on: %s %s\n", OTHER_PROBES[i].method, OTHER_PROBES[i].path);
        T_CHECK(same(&on_other[i], &off_other[i]));
    }
    for (int i = 0; i < N_OAUTH; i++) {
        // the unrouted answer, 404 for a path nobody serves (HEAD and OPTIONS follow the same rule)
        if (!same(&off_oauth[i], &missing[i])) fprintf(stderr, "routed while off: %s %s\n", OAUTH_PROBES[i].method, OAUTH_PROBES[i].path);
        T_CHECK(same(&off_oauth[i], &missing[i]));
        T_EQ_INT(off_oauth[i].status, 404);
        // and on, something answers (for the same probes the answer is not the missing one)
        T_CHECK(same(&on_oauth[i], &missing[i]) != OAUTH_PROBES[i].built);
    }
    // The sample is not vacuous: the platform's own answers are real ones.
    T_EQ_INT(off_other[0].status, 200);
    T_CHECK(strstr(off_other[0].body, "ok cbase") != NULL);
    T_EQ_INT(off_other[8].status, 400);   // POST /v1/auth/signin with a body that is not a CBW request
}

static void oauth_routes_exist_only_when_on(void) {
    setup();
    const char *paths[] = { "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp",
                            "/.well-known/oauth-authorization-server", "/register" };
    for (int i = 0; i < 4; i++) {
        bool known = false;
        const cb_route *r = cb_router_match(g_ctx.router, i == 3 ? CB_M_POST : CB_M_GET, paths[i], &known);
        T_CHECK(r != NULL);
        if (!r) continue;
        if (i < 3) T_CHECK(r->flags == CB_ROUTE_INLINE);   // a cheap pure read of the configuration
        else {
            T_CHECK(r->flags == CB_ROUTE_POOL);             // the store and a limit
            T_EQ_INT(r->max_body, 4096);
        }
    }
    bool known = false;
    T_CHECK(cb_router_match(g_ctx.router, CB_M_GET, "/register", &known) == NULL);   // POST only
    T_CHECK(known);
    // The authorization endpoint (GET: the page; POST: the forms, up to 8 KiB), the token endpoint and the
    // revocation endpoint (POST, up to 4 KiB): each on the pool, since each reads or writes the store.
    const cb_route *r = cb_router_match(g_ctx.router, CB_M_GET, "/authorize", &known);
    T_CHECK(r != NULL && r->flags == CB_ROUTE_POOL);
    r = cb_router_match(g_ctx.router, CB_M_POST, "/authorize", &known);
    T_CHECK(r != NULL && r->flags == CB_ROUTE_POOL);
    if (r) T_EQ_INT(r->max_body, 8192);
    r = cb_router_match(g_ctx.router, CB_M_POST, "/token", &known);
    T_CHECK(r != NULL && r->flags == CB_ROUTE_POOL);
    if (r) T_EQ_INT(r->max_body, 4096);
    r = cb_router_match(g_ctx.router, CB_M_POST, "/revoke", &known);
    T_CHECK(r != NULL && r->flags == CB_ROUTE_POOL);
    if (r) T_EQ_INT(r->max_body, 4096);
    T_CHECK(cb_router_match(g_ctx.router, CB_M_GET, "/token", &known) == NULL);
    T_CHECK(known);
    T_CHECK(cb_router_match(g_ctx.router, CB_M_GET, "/nope", &known) == NULL);
    T_CHECK(!known);
    teardown();
}

// ---- the metadata -----------------------------------------------------------------------------

#define PRM_MCP "{\"resource\":\"https://api.example/mcp\",\"authorization_servers\":[\"https://api.example\"]," \
                "\"scopes_supported\":[\"mcp\"],\"bearer_methods_supported\":[\"header\"]}"
#define AS_META "{\"issuer\":\"https://api.example\",\"authorization_endpoint\":\"https://api.example/authorize\"," \
                "\"token_endpoint\":\"https://api.example/token\",\"registration_endpoint\":\"https://api.example/register\"," \
                "\"revocation_endpoint\":\"https://api.example/revoke\",\"response_types_supported\":[\"code\"]," \
                "\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"]," \
                "\"code_challenge_methods_supported\":[\"S256\"]," \
                "\"token_endpoint_auth_methods_supported\":[\"none\",\"client_secret_post\",\"client_secret_basic\"]," \
                "\"revocation_endpoint_auth_methods_supported\":[\"none\",\"client_secret_post\",\"client_secret_basic\"]," \
                "\"scopes_supported\":[\"mcp\",\"offline_access\"],\"authorization_response_iss_parameter_supported\":true}"

static void metadata_documents(void) {
    setup();
    // Both spellings of the protected resource's metadata answer the same document.
    const char *prm[] = { "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp" };
    for (int i = 0; i < 2; i++) {
        T_EQ_INT(get(prm[i]), 200);
        T_EQ_STR(g_a.body, PRM_MCP);
        T_CHECK(has_header("Content-Type", "application/json"));
        T_CHECK(has_header("Cache-Control", "no-store"));
        T_CHECK(has_header("Access-Control-Allow-Origin", "*"));
        T_CHECK(!g_a.to_pool);
    }
    T_EQ_INT(get("/.well-known/oauth-authorization-server"), 200);
    T_EQ_STR(g_a.body, AS_META);
    T_CHECK(has_header("Content-Type", "application/json"));
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_CHECK(has_header("Access-Control-Allow-Origin", "*"));
    // The PRM never lists offline_access; the server's metadata does, once, last.
    T_CHECK(strstr(PRM_MCP, "offline_access") == NULL);
    // Another resource path names its own metadata path, and the resource.
    teardown();
    setup_full(true, "https://API.example:443/", "/api/mcp/", "mcp read", "*");
    T_EQ_INT(get("/.well-known/oauth-protected-resource/api/mcp/"), 200);
    T_EQ_STR(g_a.body, "{\"resource\":\"https://api.example/api/mcp\",\"authorization_servers\":[\"https://API.example:443\"],"
                       "\"scopes_supported\":[\"mcp\",\"read\"],\"bearer_methods_supported\":[\"header\"]}");
    T_EQ_INT(get("/.well-known/oauth-protected-resource"), 200);
    T_EQ_INT(get("/.well-known/oauth-protected-resource/mcp"), 404);   // not this server's resource path
    T_EQ_INT(get("/.well-known/oauth-authorization-server"), 200);
    T_CHECK(strstr(g_a.body, "\"scopes_supported\":[\"mcp\",\"read\",\"offline_access\"]") != NULL);
    T_CHECK(strstr(g_a.body, "\"issuer\":\"https://API.example:443\"") != NULL);   // the configuration, as given
    teardown();
}

// ---- behind a path prefix ---------------------------------------------------------------------

// An issuer with a path (a proxy strips it for every route but the two well-known documents, which it forwards as the
// RFCs name them): RFC 9728 section 3.1 and RFC 8414 section 3.1 insert the well-known segment ahead of the path.
static void metadata_behind_a_path_prefix(void) {
    setup_full(true, "https://api.example/openloops/", "/mcp", "mcp", "*");
    static const char PRM[] = "{\"resource\":\"https://api.example/openloops/mcp\","
                              "\"authorization_servers\":[\"https://api.example/openloops\"],"
                              "\"scopes_supported\":[\"mcp\"],\"bearer_methods_supported\":[\"header\"]}";
    // The three spellings of the protected resource's metadata: bare, with the resource path, and with the issuer's path
    // inserted (the one a client builds from the resource URL).
    const char *prm[] = { "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp",
                          "/.well-known/oauth-protected-resource/openloops/mcp" };
    for (int i = 0; i < 3; i++) {
        T_EQ_INT(get(prm[i]), 200);
        T_EQ_STR(g_a.body, PRM);
        T_CHECK(has_header("Access-Control-Allow-Origin", "*"));
        T_CHECK(has_header("Cache-Control", "no-store"));
        T_CHECK(!g_a.to_pool);
    }
    T_EQ_INT(get("/.well-known/oauth-protected-resource/openloops"), 404);        // the path alone is no resource path
    T_EQ_INT(get("/.well-known/oauth-protected-resource/other/mcp"), 404);        // nor another prefix's
    // The server's own document, at the bare path and with the issuer's path inserted.
    const char *as[] = { "/.well-known/oauth-authorization-server", "/.well-known/oauth-authorization-server/openloops" };
    char first[4096] = "";
    for (int i = 0; i < 2; i++) {
        T_EQ_INT(get(as[i]), 200);
        T_CHECK(strstr(g_a.body, "\"issuer\":\"https://api.example/openloops\"") != NULL);
        T_CHECK(strstr(g_a.body, "\"authorization_endpoint\":\"https://api.example/openloops/authorize\"") != NULL);
        T_CHECK(strstr(g_a.body, "\"token_endpoint\":\"https://api.example/openloops/token\"") != NULL);
        T_CHECK(strstr(g_a.body, "\"registration_endpoint\":\"https://api.example/openloops/register\"") != NULL);
        T_CHECK(strstr(g_a.body, "\"revocation_endpoint\":\"https://api.example/openloops/revoke\"") != NULL);
        T_CHECK(has_header("Access-Control-Allow-Origin", "*"));
        if (i == 0) cb_strlcpy(first, g_a.body, sizeof first);
        else T_EQ_STR(g_a.body, first);   // the same document under both
    }
    T_EQ_INT(get("/.well-known/oauth-authorization-server/other"), 404);
    // The endpoints themselves stay at the app's root (the proxy strips the prefix before them).
    bool known = false;
    T_CHECK(cb_router_match(g_ctx.router, CB_M_POST, "/register", &known) != NULL);
    T_CHECK(cb_router_match(g_ctx.router, CB_M_GET, "/authorize", &known) != NULL);
    T_CHECK(cb_router_match(g_ctx.router, CB_M_POST, "/openloops/register", &known) == NULL);
    teardown();
}

// With no path in the issuer the two inserted forms are the plain ones: registered once (the router refuses a pattern
// twice, so a second registration would fail the whole set), and nothing else answers.
static void metadata_without_an_issuer_path_registers_each_form_once(void) {
    static const char *const URLS[] = { "https://api.example", "https://api.example/", "http://127.0.0.1:8642", "" };
    for (size_t i = 0; i < sizeof URLS / sizeof URLS[0]; i++) {
        setup_full(true, URLS[i], "/mcp", "mcp", "*");   // setup_full asserts that the routes registered
        T_EQ_INT(get("/.well-known/oauth-authorization-server/openloops"), 404);
        T_EQ_INT(get("/.well-known/oauth-protected-resource/openloops/mcp"), 404);
        T_EQ_INT(get("/.well-known/oauth-protected-resource/mcp"), URLS[i][0] ? 200 : 503);
        T_EQ_INT(get("/.well-known/oauth-authorization-server"), URLS[i][0] ? 200 : 503);
        teardown();
    }
}

static void metadata_headers_methods_and_cors(void) {
    setup();
    // HEAD: the same headers, no body.
    T_EQ_INT(send_rq((rq){ .method = "HEAD", .path = "/.well-known/oauth-authorization-server" }), 200);
    T_CHECK(has_header("Access-Control-Allow-Origin", "*"));
    T_CHECK(has_header("Content-Type", "application/json"));
    // Only GET (and HEAD): another method is 405 with Allow.
    T_EQ_INT(send_rq((rq){ .method = "POST", .path = "/.well-known/oauth-authorization-server", .body = "{}" }), 405);
    T_CHECK(strstr(g_a.headers, "Allow: GET, HEAD") != NULL);
    T_EQ_INT(send_rq((rq){ .method = "DELETE", .path = "/.well-known/oauth-protected-resource" }), 405);
    // A page from a listed origin: the handler's own "*" stays (the router adds nothing over it).
    T_EQ_INT(send_rq((rq){ .method = "GET", .path = "/.well-known/oauth-authorization-server", .origin = "https://app.example" }), 200);
    T_CHECK(has_header("Access-Control-Allow-Origin", "*"));
    // The router answers a preflight for the app's listed origins ("*" here) ...
    T_EQ_INT(send_rq((rq){ .method = "OPTIONS", .path = "/.well-known/oauth-authorization-server", .origin = "https://app.example" }), 200);
    T_CHECK(has_header("Access-Control-Allow-Origin", "*"));
    teardown();
    // ... and only for them: the router has no per-route CORS policy, so with the origin unlisted the
    // GET still carries "*" (a simple GET needs no preflight) and a preflight is refused (oauth_http.h).
    setup_full(true, "https://api.example", "/mcp", "mcp", "https://listed.example");
    T_EQ_INT(send_rq((rq){ .method = "GET", .path = "/.well-known/oauth-protected-resource", .origin = "https://other.example" }), 200);
    T_CHECK(has_header("Access-Control-Allow-Origin", "*"));
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_EQ_INT(send_rq((rq){ .method = "GET", .path = "/.well-known/oauth-protected-resource/mcp", .origin = "https://other.example" }), 200);
    T_CHECK(has_header("Access-Control-Allow-Origin", "*"));
    T_EQ_INT(send_rq((rq){ .method = "GET", .path = "/.well-known/oauth-authorization-server", .origin = "https://other.example" }), 200);
    T_CHECK(has_header("Access-Control-Allow-Origin", "*"));   // the handler's own: no listed origin makes it
    T_EQ_INT(send_rq((rq){ .method = "GET", .path = "/.well-known/oauth-authorization-server" }), 200);   // and with no Origin at all
    T_CHECK(has_header("Access-Control-Allow-Origin", "*"));
    T_EQ_INT(send_rq((rq){ .method = "OPTIONS", .path = "/.well-known/oauth-protected-resource", .origin = "https://other.example" }), 403);
    T_CHECK(strstr(g_a.headers, "Access-Control-Allow-Origin") == NULL);
    T_EQ_INT(send_rq((rq){ .method = "OPTIONS", .path = "/.well-known/oauth-protected-resource", .origin = "https://listed.example" }), 200);
    T_CHECK(has_header("Access-Control-Allow-Origin", "https://listed.example"));
    teardown();
}

static void metadata_without_an_issuer_is_the_servers_failure(void) {
    setup_full(true, "", "/mcp", "mcp", "*");
    T_EQ_INT(get("/.well-known/oauth-protected-resource"), 503);
    T_EQ_INT(get("/.well-known/oauth-authorization-server"), 503);
    T_CHECK(strstr(g_a.headers, "Access-Control-Allow-Origin") == NULL || has_header("Access-Control-Allow-Origin", "*"));
    teardown();
}

// ---- POST /register ---------------------------------------------------------------------------

#define REG_OK "{\"redirect_uris\":[\"https://claude.ai/api/mcp/auth_callback\"],\"client_name\":\"Claude\"," \
               "\"token_endpoint_auth_method\":\"none\",\"grant_types\":[\"authorization_code\",\"refresh_token\"]," \
               "\"response_types\":[\"code\"]}"

static int reg(const char *ct, const char *body) {
    return send_rq((rq){ .method = "POST", .path = "/register", .content_type = ct, .body = body });
}

// A string member of the last body (no escapes in what the tests read), or "".
static const char *member(const char *name, char *out, size_t cap) {
    char key[64];
    snprintf(key, sizeof key, "\"%s\":\"", name);
    const char *p = strstr(g_a.body, key);
    out[0] = 0;
    if (!p) return out;
    p += strlen(key);
    size_t n = strcspn(p, "\"");
    if (n >= cap) n = cap - 1;
    memcpy(out, p, n);
    out[n] = 0;
    return out;
}

static void register_a_public_client(void) {
    setup();
    uint64_t seq = cb_log_last_seq();
    T_EQ_INT(reg("application/json", REG_OK), 201);
    T_CHECK(has_header("Content-Type", "application/json"));
    T_CHECK(has_header("Cache-Control", "no-store"));
    char id[64], v[256];
    member("client_id", id, sizeof id);
    T_EQ_INT(strlen(id), 24);
    T_CHECK(strncmp(id, "c_", 2) == 0);
    T_CHECK(cb_oauth_client_id_valid(id));
    T_CHECK(strstr(g_a.body, "\"client_secret\"") == NULL);          // a public client has none
    T_CHECK(strstr(g_a.body, "\"client_id_issued_at\":1800000000,") != NULL);   // seconds, not ms
    T_CHECK(strstr(g_a.body, "\"redirect_uris\":[\"https://claude.ai/api/mcp/auth_callback\"]") != NULL);   // echoed exactly
    T_EQ_STR(member("client_name", v, sizeof v), "Claude");
    T_EQ_STR(member("token_endpoint_auth_method", v, sizeof v), "none");
    // Stored, with its retention.
    cb_oauth_client_row row;
    T_EQ_INT(cb_oauth_client_find(&g_ctx, id, &row), CB_OK);
    T_EQ_INT(row.expires_at, g_now + 30LL * 24 * 3600 * 1000);
    T_EQ_INT(row.n_redirects, 1);
    T_EQ_STR(row.name, "Claude");
    // The log names the client and the number of URIs, nothing else about them.
    cb_log_entry e[64];
    size_t n = cb_log_read(seq, CB_LOG_INFO, e, 64);
    bool logged = false;
    char want[96];
    snprintf(want, sizeof want, "oauth register: client %s", id);
    for (size_t i = 0; i < n; i++) {
        if (strstr(e[i].msg, "oauth register:") == NULL) continue;
        logged = strncmp(e[i].msg, want, strlen(want)) == 0;
        T_CHECK(strstr(e[i].msg, "claude.ai") == NULL);
        T_CHECK(strstr(e[i].msg, "(1 redirect URIs)") != NULL);
    }
    T_CHECK(logged);
    // The content type may carry parameters and any case.
    T_EQ_INT(reg("Application/JSON; charset=utf-8", REG_OK), 201);
    T_EQ_INT(reg("application/json ;charset=utf-8", REG_OK), 201);
    // Loopback with a port, a native client with a scope and an application type.
    T_EQ_INT(reg("application/json", "{\"redirect_uris\":[\"http://127.0.0.1:53119/callback\",\"http://localhost:1/cb\"],"
                                      "\"application_type\":\"native\",\"scope\":\"mcp\"}"), 201);
    T_CHECK(strstr(g_a.body, "\"redirect_uris\":[\"http://127.0.0.1:53119/callback\",\"http://localhost:1/cb\"]") != NULL);
    T_EQ_STR(member("application_type", v, sizeof v), "native");
    teardown();
}

static void register_a_client_with_a_secret(void) {
    setup();
    uint64_t seq = cb_log_last_seq();
    const char *methods[] = { "client_secret_post", "client_secret_basic" };
    for (int m = 0; m < 2; m++) {
        char body[512];
        snprintf(body, sizeof body, "{\"redirect_uris\":[\"https://claude.ai/api/mcp/auth_callback\"],\"token_endpoint_auth_method\":\"%s\"}",
                 methods[m]);
        T_EQ_INT(reg("application/json", body), 201);
        char id[64], secret[128], v[64];
        member("client_id", id, sizeof id);
        member("client_secret", secret, sizeof secret);
        T_EQ_INT(strlen(secret), 43);
        T_CHECK(strstr(g_a.body, "\"client_secret_expires_at\":0") != NULL);
        T_EQ_STR(member("token_endpoint_auth_method", v, sizeof v), methods[m]);
        unsigned char d[SHA256_DIGEST_LENGTH];
        char h[65];
        SHA256((const unsigned char *)secret, strlen(secret), d);
        hex_encode(d, sizeof d, h, sizeof h);
        cb_oauth_client_row row;
        T_EQ_INT(cb_oauth_client_find(&g_ctx, id, &row), CB_OK);
        T_EQ_STR(row.secret_hash, h);
        T_EQ_INT(row.auth_method, m + 1);
        // No log line carries the secret.
        cb_log_entry e[64];
        size_t n = cb_log_read(seq, CB_LOG_DEBUG, e, 64);
        for (size_t i = 0; i < n; i++) T_CHECK(strstr(e[i].msg, secret) == NULL);
    }
    teardown();
}

static void register_refusals(void) {
    setup();
    int clients = auth_fakestore_clients(g_ctx.store);
    // The content type must be application/json.
    T_EQ_INT(reg(NULL, REG_OK), 400);
    T_CHECK(strstr(g_a.body, "\"error\":\"invalid_client_metadata\"") != NULL);
    T_CHECK(has_header("Content-Type", "application/json"));
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_EQ_INT(reg("text/plain", REG_OK), 400);
    T_EQ_INT(reg("application/x-www-form-urlencoded", REG_OK), 400);
    T_EQ_INT(reg("application/jsonx", REG_OK), 400);
    T_EQ_INT(reg("application/json-seq", REG_OK), 400);
    T_EQ_INT(reg("application/ json", REG_OK), 400);
    T_CHECK(strstr(g_a.body, "invalid_client_metadata") != NULL);
    // A body the reader refuses.
    T_EQ_INT(reg("application/json", ""), 400);
    T_EQ_INT(reg("application/json", "not json"), 400);
    T_CHECK(strstr(g_a.body, "\"error\":\"invalid_client_metadata\"") != NULL);
    T_CHECK(strstr(g_a.body, "\"error_description\"") != NULL);
    T_EQ_INT(reg("application/json", "{\"client_name\":\"x\"}"), 400);   // no redirect URIs
    T_CHECK(strstr(g_a.body, "\"error\":\"invalid_redirect_uri\"") != NULL);
    T_EQ_INT(reg("application/json", "{\"redirect_uris\":[\"https://claude.ai/api/mcp/auth_callback\"],\"token_endpoint_auth_method\":\"private_key_jwt\"}"), 400);
    T_CHECK(strstr(g_a.body, "\"error\":\"invalid_client_metadata\"") != NULL);
    // A redirect URI the allow list refuses, alone or among good ones.
    const char *bad[] = {
        "https://evil.example/cb", "http://evil.example/cb", "https://claude.ai.evil.example/api/mcp/auth_callback",
        "https://claude.ai/other", "http://localhost.evil.test/cb", "http://127.0.0.1@evil.test/cb",
        "https://claude.ai/api/mcp/auth_callback#frag", "javascript:alert(1)", "claude://callback", "http://claude.ai/api/mcp/auth_callback",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        char body[512];
        snprintf(body, sizeof body, "{\"redirect_uris\":[\"https://claude.ai/api/mcp/auth_callback\",\"%s\"]}", bad[i]);
        int st = reg("application/json", body);
        if (st != 400) fprintf(stderr, "allowed: %s\n", bad[i]);
        T_EQ_INT(st, 400);
        T_CHECK(strstr(g_a.body, "\"error\":\"invalid_redirect_uri\"") != NULL);
    }
    T_EQ_INT(auth_fakestore_clients(g_ctx.store), clients);   // none of those made a client
    // A body over the route's cap (4096) is 413 before the handler runs; the reader's own cap is the same.
    char big[4200];
    memset(big, ' ', sizeof big - 1);
    big[sizeof big - 1] = 0;
    memcpy(big, REG_OK, strlen(REG_OK));
    T_EQ_INT(reg("application/json", big), 413);
    // At the cap exactly, it is read (4096 bytes of a document and blanks).
    big[4096] = 0;
    T_EQ_INT(reg("application/json", big), 201);
    // A GET is no registration.
    T_EQ_INT(get("/register"), 405);
    T_CHECK(strstr(g_a.headers, "Allow: POST") != NULL);
    teardown();
}

static void register_is_limited_per_address(void) {
    setup();
    g_cfg.oauth_register_burst = 3;
    cb_limits_reset();
    cb_limits_configure(&g_cfg);
    g_peer = "198.51.100.7";
    for (int i = 0; i < 3; i++) T_EQ_INT(reg("application/json", REG_OK), 201);
    T_EQ_INT(reg("application/json", REG_OK), 429);
    T_CHECK(strstr(g_a.body, "\"error\":\"temporarily_unavailable\"") != NULL);
    char ra[16];
    header_value("Retry-After", ra, sizeof ra);
    T_CHECK(atoi(ra) >= 1 && atoi(ra) <= 3600);
    T_CHECK(has_header("Content-Type", "application/json"));
    T_CHECK(has_header("Cache-Control", "no-store"));
    int clients = auth_fakestore_clients(g_ctx.store);
    T_EQ_INT(clients, 3);
    // The limit comes first: a refused request is counted even with a bad body, and makes nothing.
    T_EQ_INT(reg("text/plain", "x"), 429);
    T_EQ_INT(auth_fakestore_clients(g_ctx.store), 3);
    // Another address has its own bucket.
    g_peer = "198.51.100.8";
    T_EQ_INT(reg("application/json", REG_OK), 201);
    // The burst is per hour, refilled evenly: 3 an hour is a token every 20 minutes, so 10 minutes on there
    // is none, and an hour on all three are back.
    g_peer = "198.51.100.7";
    T_EQ_INT(reg("application/json", REG_OK), 429);
    g_now += 600 * 1000LL;
    T_EQ_INT(reg("application/json", REG_OK), 429);
    g_now += 3000 * 1000LL;
    T_EQ_INT(reg("application/json", REG_OK), 201);
    // A bad request costs its address one, like any other.
    g_peer = "198.51.100.9";
    for (int i = 0; i < 3; i++) T_EQ_INT(reg("text/plain", "x"), 400);
    T_EQ_INT(reg("application/json", REG_OK), 429);
    // The default burst is CBASE_OAUTH_REGISTER_BURST's (20) when the configuration has one.
    g_peer = NULL;
    teardown();
    setup();
    g_peer = "198.51.100.10";
    for (int i = 0; i < 20; i++) T_EQ_INT(reg("application/json", REG_OK), 201);
    T_EQ_INT(reg("application/json", REG_OK), 429);
    g_peer = NULL;
    teardown();
}

// The rule's own numbers, read before any configuration touches them (main runs this first).
static void register_limit_defaults(void) {
    T_EQ_INT(cb_limit_rules[CB_LIMIT_REGISTER_IP].burst, 20);                 // CBASE_OAUTH_REGISTER_BURST's default
    T_EQ_INT(cb_limit_rules[CB_LIMIT_REGISTER_IP].window_ms, 3600 * 1000LL);  // an hour
    T_CHECK(CB_LIMIT_REGISTER_IP < CB_LIMIT_KINDS);
    // The two the endpoints take (appended after it, so the settable kinds stay the first ones): numbers and names.
    T_EQ_INT(cb_limit_rules[CB_LIMIT_AUTHORIZE_IP].burst, 20);
    T_EQ_INT(cb_limit_rules[CB_LIMIT_AUTHORIZE_IP].window_ms, 5 * 60 * 1000LL);
    T_EQ_INT(cb_limit_rules[CB_LIMIT_TOKEN_IP].burst, 120);
    T_EQ_INT(cb_limit_rules[CB_LIMIT_TOKEN_IP].window_ms, 5 * 60 * 1000LL);
    T_CHECK(CB_LIMIT_AUTHORIZE_IP == CB_LIMIT_REGISTER_IP + 1 && CB_LIMIT_TOKEN_IP == CB_LIMIT_REGISTER_IP + 2);
    // Account recovery's (auth_http.h /v1/auth/recover, the login page's recovery form), after them: 5 an hour.
    T_CHECK(CB_LIMIT_RECOVER_IP == CB_LIMIT_KINDS - 1);
    T_EQ_INT(cb_limit_rules[CB_LIMIT_RECOVER_IP].burst, 5);
    T_EQ_INT(cb_limit_rules[CB_LIMIT_RECOVER_IP].window_ms, 3600 * 1000LL);
    T_CHECK(cb_limit_rules[CB_LIMIT_RECOVER_IP].name != NULL);
    T_CHECK(cb_limit_rules[CB_LIMIT_AUTHORIZE_IP].name && cb_limit_rules[CB_LIMIT_TOKEN_IP].name);
    // One address spends its own bucket only: 20 logins, the 21st refused; the token bucket is another key space.
    cb_limits_reset();
    for (int i = 0; i < 20; i++) T_CHECK(cb_limit_take(CB_LIMIT_AUTHORIZE_IP, "198.51.100.7", 1000, NULL));
    int retry = 0;
    T_CHECK(!cb_limit_take(CB_LIMIT_AUTHORIZE_IP, "198.51.100.7", 1000, &retry));
    T_CHECK(retry >= 1);
    T_CHECK(cb_limit_take(CB_LIMIT_TOKEN_IP, "198.51.100.7", 1000, NULL));
    T_CHECK(cb_limit_take(CB_LIMIT_AUTHORIZE_IP, "198.51.100.8", 1000, NULL));
    for (int i = 0; i < 119; i++) T_CHECK(cb_limit_take(CB_LIMIT_TOKEN_IP, "198.51.100.7", 1000, NULL));
    T_CHECK(!cb_limit_take(CB_LIMIT_TOKEN_IP, "198.51.100.7", 1000, NULL));
    cb_limits_reset();
}

static int g_fail_rc;
static int failing_client_put(cb_store *s, const cb_oauth_client_row *r) { return g_fail_rc; }

static void register_store_failures_are_not_client_errors(void) {
    setup();
    cb_store_ops ops = *g_ctx.store->ops;
    const cb_store_ops *real = g_ctx.store->ops;
    ops.oauth_client_put = failing_client_put;
    g_ctx.store->ops = &ops;
    g_fail_rc = CB_E_DB;
    T_EQ_INT(reg("application/json", REG_OK), 500);
    T_CHECK(strstr(g_a.body, "secret") == NULL);
    g_fail_rc = CB_E_BUSY;
    T_EQ_INT(reg("application/json", REG_OK), 503);
    g_ctx.store->ops = real;
    // No store at all: the server's failure, not the client's.
    cb_store *st = g_ctx.store;
    g_ctx.store = NULL;
    T_EQ_INT(reg("application/json", REG_OK), 503);
    g_ctx.store = st;
    T_EQ_INT(reg("application/json", REG_OK), 201);
    teardown();
}

// ---- cb_oauth_require --------------------------------------------------------------------------

#define MD "https://api.example/.well-known/oauth-protected-resource/mcp"
#define RESOURCE "https://api.example/mcp"

static void mcp_route(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    const char *scope = strcmp(req->path, "/mcp") == 0 ? "mcp" : strcmp(req->path, "/mcp-read") == 0 ? "read"
                        : strcmp(req->path, "/mcp-two") == 0 ? "mcp read" : NULL;
    cb_user who;
    if (strcmp(req->path, "/mcp-nowho") == 0) {   // the scope of /mcp, and no user wanted
        if (cb_oauth_require(ctx, req, res, "mcp", NULL)) cb_res_text(res, 200, "ok");
        return;
    }
    if (!cb_oauth_require(ctx, req, res, scope, &who)) return;
    char b[CB_USERNAME_MAX + 2 * 256 + 32];
    snprintf(b, sizeof b, "hello %s [%s] [%s]", who.username, who.aud, who.scope);
    cb_res_text(res, 200, b);
}

static cb_user_row g_row;
static cb_session g_fp;

static void make_user(void) {
    T_EQ_INT(cb_auth_signup(g_ctx.auth, "req@accounts.example", "secret-11", "REQ", &g_fp), CB_OK);
    T_EQ_INT(cb_auth_user_row(g_ctx.auth, g_fp.user.id, &g_row), CB_OK);
}
static cb_session token_for(const char *resource, const char *scope) {
    cb_session s;
    T_EQ_INT(cb_auth_oauth_begin(g_ctx.auth, &g_row, "c_AAAAAAAAAAAAAAAAAAAAAA", resource, scope, &s), CB_OK);
    return s;
}
static int mcp(const char *path, const char *bearer) {
    return send_rq((rq){ .method = "GET", .path = path, .bearer = bearer });
}
static bool challenge_is(const char *want) { return has_header("WWW-Authenticate", want); }

static void require_without_a_token(void) {
    setup();
    T_EQ_INT(mcp("/mcp", NULL), 401);
    T_CHECK(challenge_is("Bearer resource_metadata=\"" MD "\", scope=\"mcp\""));   // no error attribute: no token was sent
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_CHECK(strstr(g_a.headers, "error=") == NULL);
    T_EQ_INT(mcp("/mcp-two", NULL), 401);
    T_CHECK(challenge_is("Bearer resource_metadata=\"" MD "\", scope=\"mcp read\""));
    T_EQ_INT(mcp("/mcp-open", NULL), 401);   // no scope needed: the attribute is left out
    T_CHECK(challenge_is("Bearer resource_metadata=\"" MD "\""));
    // An empty bearer is no token either.
    T_EQ_INT(mcp("/mcp", ""), 401);
    T_CHECK(challenge_is("Bearer resource_metadata=\"" MD "\", scope=\"mcp\""));
    teardown();
}

// Behind a prefix the challenge names the metadata where RFC 9728 section 3.1 puts it, and the app answers there.
static void require_challenge_behind_a_path_prefix(void) {
    setup_full(true, "https://api.example/openloops", "/mcp", "mcp", "*");
    const char *url = "https://api.example/.well-known/oauth-protected-resource/openloops/mcp";
    T_EQ_INT(mcp("/mcp", NULL), 401);
    T_CHECK(challenge_is("Bearer resource_metadata=\"https://api.example/.well-known/oauth-protected-resource/openloops/mcp\", scope=\"mcp\""));
    T_EQ_INT(mcp("/mcp", "not-a-token"), 401);
    T_CHECK(challenge_is("Bearer error=\"invalid_token\", resource_metadata=\"https://api.example/.well-known/oauth-protected-resource/openloops/mcp\", scope=\"mcp\""));
    // The path of the URL it names is a route of this server, and its document names the resource under the prefix.
    T_EQ_INT(get(url + strlen("https://api.example")), 200);
    T_CHECK(strstr(g_a.body, "\"resource\":\"https://api.example/openloops/mcp\"") != NULL);
    // A valid token for the resource under the prefix is let through, and one for the unprefixed URL is not.
    make_user();
    cb_session s = token_for("https://api.example/openloops/mcp", "mcp");
    T_EQ_INT(mcp("/mcp", s.access_token), 200);
    T_EQ_STR(g_a.body, "hello REQ [https://api.example/openloops/mcp] [mcp]");
    cb_session other = token_for("https://api.example/mcp", "mcp");
    T_EQ_INT(mcp("/mcp", other.access_token), 401);
    teardown();
}

static void require_accepts_a_good_token(void) {
    setup();
    make_user();
    cb_session s = token_for(RESOURCE, "mcp read");
    T_EQ_INT(mcp("/mcp", s.access_token), 200);
    T_EQ_STR(g_a.body, "hello REQ [" RESOURCE "] [mcp read]");
    T_EQ_INT(mcp("/mcp-two", s.access_token), 200);   // both scopes held
    T_EQ_INT(mcp("/mcp-read", s.access_token), 200);
    T_EQ_INT(mcp("/mcp-open", s.access_token), 200);
    T_CHECK(strstr(g_a.headers, "WWW-Authenticate") == NULL);
    // A token with only an exact scope; whole tokens, not substrings.
    cb_session t = token_for(RESOURCE, "mcpx");
    T_EQ_INT(mcp("/mcp", t.access_token), 403);
    // After a refresh the new token is as good.
    cb_session r;
    T_EQ_INT(cb_auth_oauth_refresh(g_ctx.auth, s.refresh_token, "c_AAAAAAAAAAAAAAAAAAAAAA", NULL, "mcp", &r), CB_OK);
    T_EQ_INT(mcp("/mcp", r.access_token), 200);
    T_EQ_STR(g_a.body, "hello REQ [" RESOURCE "] [mcp]");
    T_EQ_INT(mcp("/mcp-two", r.access_token), 403);   // narrowed: "read" is gone
    // The resource's upper-case scheme and host spelling is the same resource.
    cb_session u = token_for("HTTPS://API.EXAMPLE/mcp", "mcp");
    T_EQ_INT(mcp("/mcp", u.access_token), 200);
    // who may be NULL, and a scheme that is not Bearer is no token at all (no error attribute).
    T_EQ_INT(mcp("/mcp-nowho", s.access_token), 200);
    T_EQ_STR(g_a.body, "ok");
    T_EQ_INT(mcp("/mcp-nowho", NULL), 401);
    T_CHECK(challenge_is("Bearer resource_metadata=\"" MD "\", scope=\"mcp\""));
    teardown();
}

static void require_refuses_what_is_not_a_token_for_this_resource(void) {
    setup();
    make_user();
    cb_session good = token_for(RESOURCE, "mcp");
    cb_session other = token_for("https://api.example/other", "mcp");
    cb_session slash = token_for(RESOURCE "/", "mcp");
    cb_session port = token_for("https://api.example:443/mcp", "mcp");
    const char *invalid = "Bearer error=\"invalid_token\", resource_metadata=\"" MD "\", scope=\"mcp\"";
    // Another resource's token, a trailing-slash spelling, a default port written out: 401 invalid_token.
    T_EQ_INT(mcp("/mcp", other.access_token), 401);
    T_CHECK(challenge_is(invalid));
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_EQ_INT(mcp("/mcp", slash.access_token), 401);
    T_CHECK(challenge_is(invalid));
    T_EQ_INT(mcp("/mcp", port.access_token), 401);
    T_CHECK(challenge_is(invalid));
    // A first-party token is not an OAuth token.
    T_EQ_INT(mcp("/mcp", g_fp.access_token), 401);
    T_CHECK(challenge_is(invalid));
    // Garbage, and a token cut short, and one with a letter changed.
    T_EQ_INT(mcp("/mcp", "not-a-token"), 401);
    T_CHECK(challenge_is(invalid));
    char cut[CB_JWT_MAX], flip[CB_JWT_MAX];
    cb_strlcpy(cut, good.access_token, sizeof cut);
    cut[strlen(cut) - 4] = 0;
    T_EQ_INT(mcp("/mcp", cut), 401);
    cb_strlcpy(flip, good.access_token, sizeof flip);
    flip[strlen(flip) - 1] = flip[strlen(flip) - 1] == 'A' ? 'B' : 'A';
    T_EQ_INT(mcp("/mcp", flip), 401);
    T_CHECK(challenge_is(invalid));
    // A refresh token is not an access token.
    T_EQ_INT(mcp("/mcp", good.refresh_token), 401);
    // A socket's user (a first-party one).
    T_EQ_INT(send_rq((rq){ .method = "GET", .path = "/mcp", .auth_user = &g_fp.user }), 401);
    T_CHECK(challenge_is(invalid));
    // Revoked: the session ended.
    T_EQ_INT(mcp("/mcp", good.access_token), 200);
    T_EQ_INT(cb_auth_oauth_revoke_token(g_ctx.auth, good.refresh_token, NULL), CB_OK);
    T_EQ_INT(mcp("/mcp", good.access_token), 401);
    T_CHECK(challenge_is(invalid));
    // Expired: past the token's life and the skew.
    cb_session old = token_for(RESOURCE, "mcp");
    T_EQ_INT(mcp("/mcp", old.access_token), 200);
    g_now += (3600 + 31) * 1000LL;
    T_EQ_INT(mcp("/mcp", old.access_token), 401);
    T_CHECK(challenge_is(invalid));
    // The account deleted: its tokens stop.
    cb_session fresh = token_for(RESOURCE, "mcp");
    T_EQ_INT(mcp("/mcp", fresh.access_token), 200);
    T_EQ_INT(cb_auth_delete_user(g_ctx.auth, g_fp.user.id), CB_OK);
    T_EQ_INT(mcp("/mcp", fresh.access_token), 401);
    // With no scope needed the challenge has no scope attribute, with a token or without.
    T_EQ_INT(mcp("/mcp-open", other.access_token), 401);
    T_CHECK(challenge_is("Bearer error=\"invalid_token\", resource_metadata=\"" MD "\""));
    teardown();
}

static void require_insufficient_scope(void) {
    setup();
    make_user();
    cb_session s = token_for(RESOURCE, "read");
    T_EQ_INT(mcp("/mcp", s.access_token), 403);
    T_CHECK(challenge_is("Bearer error=\"insufficient_scope\", scope=\"mcp\", resource_metadata=\"" MD "\""));
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_EQ_INT(mcp("/mcp-two", s.access_token), 403);   // several scopes needed: all of them
    T_CHECK(challenge_is("Bearer error=\"insufficient_scope\", scope=\"mcp read\", resource_metadata=\"" MD "\""));
    T_EQ_INT(mcp("/mcp-read", s.access_token), 200);
    cb_session none = token_for(RESOURCE, "");
    T_EQ_INT(mcp("/mcp", none.access_token), 403);
    T_EQ_INT(mcp("/mcp-open", none.access_token), 200);
    teardown();
}

static int g_session_rc;
static int failing_session_get(cb_store *s, const char *id, int64_t now, cb_session_row *out) { return g_session_rc; }

static void require_a_failed_check_is_never_a_401(void) {
    setup();
    make_user();
    cb_session s = token_for(RESOURCE, "mcp");
    cb_store_ops ops = *g_ctx.store->ops;
    const cb_store_ops *real = g_ctx.store->ops;
    ops.session_get = failing_session_get;
    g_ctx.store->ops = &ops;
    g_session_rc = CB_E_DB;
    T_EQ_INT(mcp("/mcp", s.access_token), 500);
    T_CHECK(strstr(g_a.headers, "WWW-Authenticate") == NULL);
    g_session_rc = CB_E_BUSY;
    T_EQ_INT(mcp("/mcp", s.access_token), 503);
    T_CHECK(strstr(g_a.headers, "WWW-Authenticate") == NULL);
    g_session_rc = CB_E_NOMEM;
    T_EQ_INT(mcp("/mcp", s.access_token), 500);
    g_ctx.store->ops = real;
    T_EQ_INT(mcp("/mcp", s.access_token), 200);   // and nothing was signed out by it
    // No auth module or store: the server's failure.
    cb_auth *au = g_ctx.auth;
    g_ctx.auth = NULL;
    T_EQ_INT(mcp("/mcp", s.access_token), 503);
    g_ctx.auth = au;
    teardown();
}

static void require_when_oauth_is_off(void) {
    setup_full(false, "https://api.example", "/mcp", "mcp", "*");
    uint64_t seq = cb_log_last_seq();
    T_EQ_INT(mcp("/mcp", NULL), 503);
    T_CHECK(has_header("Cache-Control", "no-store"));
    T_CHECK(strstr(g_a.headers, "WWW-Authenticate") == NULL);
    T_EQ_INT(mcp("/mcp", "anything"), 503);
    cb_log_entry e[16];
    size_t n = cb_log_read(seq, CB_LOG_ERROR, e, 16);
    bool logged = false;
    for (size_t i = 0; i < n; i++) logged |= strstr(e[i].msg, "oauth_server") != NULL;
    T_CHECK(logged);
    teardown();
}

static void require_quotes_are_escaped(void) {
    setup();
    // A scope with a quote or a backslash from the app's own code never breaks the header's syntax.
    cb_http_req req;
    memset(&req, 0, sizeof req);
    req.minor = 1;
    cb_strlcpy(req.method, "GET", sizeof req.method);
    req.path = "/x";
    req.query = "";
    cb_http_res res;
    cb_res_init(&res);
    T_CHECK(!cb_oauth_require(&g_ctx, &req, &res, "a\"b\\c\r\nd", NULL));
    char all[1024];
    cb_strlcpy(all, cb_buf_cstr(&res.headers), sizeof all);
    T_CHECK(strstr(all, "scope=\"a\\\"b\\\\cd\"") != NULL);
    T_CHECK(strstr(all, "\r\n\r\n") == NULL);
    cb_res_free(&res);
    teardown();
}

int main(void) {
    cb_log_init(CB_LOG_INFO, 512);
    T_RUN(register_limit_defaults);
    T_RUN(oauth_off_changes_nothing);
    T_RUN(oauth_routes_exist_only_when_on);
    T_RUN(metadata_documents);
    T_RUN(metadata_behind_a_path_prefix);
    T_RUN(metadata_without_an_issuer_path_registers_each_form_once);
    T_RUN(metadata_headers_methods_and_cors);
    T_RUN(metadata_without_an_issuer_is_the_servers_failure);
    T_RUN(register_a_public_client);
    T_RUN(register_a_client_with_a_secret);
    T_RUN(register_refusals);
    T_RUN(register_is_limited_per_address);
    T_RUN(register_store_failures_are_not_client_errors);
    T_RUN(require_without_a_token);
    T_RUN(require_challenge_behind_a_path_prefix);
    T_RUN(require_accepts_a_good_token);
    T_RUN(require_refuses_what_is_not_a_token_for_this_resource);
    T_RUN(require_insufficient_scope);
    T_RUN(require_a_failed_check_is_never_a_401);
    T_RUN(require_when_oauth_is_off);
    T_RUN(require_quotes_are_escaped);
    return T_DONE();
}
