// unit_app_headers.c - the headers an app adds to every answer (cbase/app.h headers, hsts_max_age):
//   * every answer carries them: a route's, a 404, a 405, a preflight, a refused host.
//   * a header the handler wrote is left as it is, and is not written twice.
//   * Strict-Transport-Security is sent when the public origin is https, and not when it is http.
//   * CORS answers keep their own headers.
#include "t.h"

#include "boot.h"
#include "cbase/app.h"
#include "cbase/provider.h"
#include "handler.h"
#include "net/http.h"
#include "net/router.h"
#include "util/err.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void h_plain(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    (void)ctx;
    (void)req;
    cb_res_text(res, 200, "ok\n");
}

// A page with a policy of its own: the app's default must not be added beside it.
static void h_own(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    (void)ctx;
    (void)req;
    cb_res_header(res, "Content-Security-Policy", "default-src 'none'; script-src 'sha256-x'");
    cb_res_text(res, 200, "own\n");
}

static const cb_route ROUTES[] = {
    { .method = "GET", .pattern = "/t/plain", .flags = CB_ROUTE_LOOP, .fn = h_plain },
    { .method = "GET", .pattern = "/t/own", .flags = CB_ROUTE_LOOP, .fn = h_own },
};
static const cb_route_list ROUTE_LIST = { ROUTES, 2 };
static const cb_route_list *const ROUTE_LISTS[] = { &ROUTE_LIST };

static const cb_app_header HEADERS[] = {
    { "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'" },
    { "X-Content-Type-Options", "nosniff" },
};

static cb_config g_cfg;
static cb_ctx g_ctx;
static cb_app g_app;

static void up(const char *public_origin) {
    memset(&g_cfg, 0, sizeof g_cfg);
    memset(&g_ctx, 0, sizeof g_ctx);
    memset(&g_app, 0, sizeof g_app);
    g_app.name = "unit-app-headers";
    g_app.storeless = true;
    g_app.routes = ROUTE_LISTS;
    g_app.n_route_lists = 1;
    g_app.headers = HEADERS;
    g_app.n_headers = 2;
    g_app.hsts_max_age = 31536000;
    snprintf(g_cfg.public_origin, sizeof g_cfg.public_origin, "%s", public_origin);
    g_cfg.clock_speedup = 1;
    g_ctx.cfg = &g_cfg;
    g_ctx.prov = &cb_provider_local;
    g_ctx.app = &g_app;
    char err[256] = "";
    T_EQ_INT(cb_boot(&g_ctx, err, sizeof err), CB_OK);
}

// One request into res (the caller frees it).
static int ask(const char *method, const char *path, const char *origin, cb_http_res *res) {
    cb_http_req q;
    memset(&q, 0, sizeof q);
    snprintf(q.method, sizeof q.method, "%s", method);
    q.path = path;
    q.query = "";
    q.minor = 1;
    if (origin) q.headers[q.n_headers++] = (cb_http_header){ "Origin", origin };
    cb_res_init(res);
    cb_handle(&g_ctx, &q, res);
    return res->status;
}

static int count(const cb_http_res *res, const char *name) {
    int n = 0;
    size_t nl = strlen(name);
    for (const char *h = cb_buf_cstr(&res->headers); h && *h;) {
        if (strncasecmp(h, name, nl) == 0 && h[nl] == ':') n++;
        const char *nx = strstr(h, "\r\n");
        h = nx ? nx + 2 : NULL;
    }
    return n;
}

static void every_answer_carries_them(void) {
    up("https://app.example");
    const struct { const char *m, *p; int status; } C[] = {
        { "GET", "/t/plain", 200 }, { "GET", "/nothing", 404 }, { "POST", "/t/plain", 405 },
    };
    for (size_t i = 0; i < sizeof C / sizeof C[0]; i++) {
        cb_http_res r;
        T_EQ_INT(ask(C[i].m, C[i].p, NULL, &r), C[i].status);
        T_EQ_INT(count(&r, "Content-Security-Policy"), 1);
        T_EQ_INT(count(&r, "X-Content-Type-Options"), 1);
        T_EQ_INT(count(&r, "Strict-Transport-Security"), 1);
        T_CHECK(strstr(cb_buf_cstr(&r.headers), "Strict-Transport-Security: max-age=31536000\r\n") != NULL);
        cb_res_free(&r);
    }
    cb_unboot(&g_ctx);
}

static void a_header_of_the_handler_stays_alone(void) {
    up("https://app.example");
    cb_http_res r;
    T_EQ_INT(ask("GET", "/t/own", NULL, &r), 200);
    T_EQ_INT(count(&r, "Content-Security-Policy"), 1);
    T_CHECK(strstr(cb_buf_cstr(&r.headers), "script-src 'sha256-x'") != NULL);
    T_CHECK(strstr(cb_buf_cstr(&r.headers), "frame-ancestors") == NULL);
    T_EQ_INT(count(&r, "X-Content-Type-Options"), 1);
    cb_res_free(&r);
    cb_unboot(&g_ctx);
}

static void hsts_follows_the_public_origin(void) {
    up("http://127.0.0.1:8080");
    cb_http_res r;
    T_EQ_INT(ask("GET", "/t/plain", NULL, &r), 200);
    T_EQ_INT(count(&r, "Strict-Transport-Security"), 0);
    T_EQ_INT(count(&r, "X-Content-Type-Options"), 1);
    cb_res_free(&r);
    cb_unboot(&g_ctx);
    up("");
    T_EQ_INT(ask("GET", "/t/plain", NULL, &r), 200);
    T_EQ_INT(count(&r, "Strict-Transport-Security"), 0);
    cb_res_free(&r);
    cb_unboot(&g_ctx);
}

static void cors_answers_keep_their_headers(void) {
    up("https://app.example");
    cb_http_res r;
    T_EQ_INT(ask("OPTIONS", "/t/plain", "https://app.example", &r), 200);
    T_CHECK(strstr(cb_buf_cstr(&r.headers), "Access-Control-Allow-Origin: https://app.example\r\n") != NULL);
    T_EQ_INT(count(&r, "Content-Security-Policy"), 1);
    cb_res_free(&r);
    T_EQ_INT(ask("GET", "/t/plain", "https://other.example", &r), 200);
    T_EQ_INT(count(&r, "Access-Control-Allow-Origin"), 0);
    T_EQ_INT(count(&r, "Content-Security-Policy"), 1);
    cb_res_free(&r);
    cb_unboot(&g_ctx);
}

int main(void) {
    T_RUN(every_answer_carries_them);
    T_RUN(a_header_of_the_handler_stays_alone);
    T_RUN(hsts_follows_the_public_origin);
    T_RUN(cors_answers_keep_their_headers);
    return T_DONE();
}
