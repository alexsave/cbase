// unit_admin_signup.c - the console's sign-up calls over the real SQL store (admin/admin.c): POST /admin/api/invites
// makes invites, shown once, and POST /admin/api/users/reset gives an account a one-time password, shown once, with
// every session ended and every passkey and recovery code deleted. What those do to sign-up and sign-in is
// unit_auth_signup.c's; here, the calls' bodies, answers and refusals, and that the codes reach no log.
#include "t.h"
#include "lib_proc.h"
#include "lib_platform_store.h"
#include "cbase/app.h"
#include "cbase/provider.h"

#include "admin/admin.h"
#include "auth/auth.h"
#include "handler.h"
#include "net/router.h"
#include "util/err.h"
#include "util/json.h"
#include "util/log.h"

#include <stdio.h>
#include <string.h>

#define ADMIN  "admin-signup-token"
#define DOMAIN "accounts.example"

static cb_ctx    g_ctx;
static cb_config g_cfg;
static cb_buf    g_body;
static char      g_headers[1024];

static void setup(bool invites) {
    memset(&g_ctx, 0, sizeof g_ctx);
    memset(&g_cfg, 0, sizeof g_cfg);
    snprintf(g_cfg.admin_token, sizeof g_cfg.admin_token, ADMIN);
    snprintf(g_cfg.allowed_origins, sizeof g_cfg.allowed_origins, "*");
    snprintf(g_cfg.jwt_secret, sizeof g_cfg.jwt_secret, "admin-signup-secret-with-enough-bytes");
    g_cfg.jwt_ttl_s = 3600;
    g_cfg.signup_invites = invites;
    char dir[400];
    T_EQ_INT(tp_tempdir(dir, sizeof dir), 0);
    snprintf(g_cfg.db_path, sizeof g_cfg.db_path, "%s/admin-signup.sqlite", dir);
    g_ctx.cfg = &g_cfg;
    g_ctx.prov = &cb_provider_local;
    g_ctx.version = "test";
    T_EQ_INT(t_open_sqlite(g_cfg.db_path, &g_ctx.store), CB_OK);
    T_EQ_INT(cb_auth_new(&g_ctx, &g_ctx.auth), CB_OK);
    g_ctx.router = cb_router_new();
    T_EQ_INT(cb_admin_routes(&g_ctx), CB_OK);
}

static void teardown(void) {
    cb_router_free(g_ctx.router);
    cb_auth_free(g_ctx.auth);
    cb_store_close(g_ctx.store);
    memset(&g_ctx, 0, sizeof g_ctx);
}

static int call(const char *method, const char *path, const char *body) {
    cb_http_req q;
    memset(&q, 0, sizeof q);
    snprintf(q.method, sizeof q.method, "%s", method);
    q.path = path;
    q.query = "";
    q.minor = 1;
    q.headers[q.n_headers++] = (cb_http_header){ "Authorization", "Bearer " ADMIN };
    if (body) { q.body = (const uint8_t *)body; q.body_len = strlen(body); }
    cb_http_res r;
    cb_res_init(&r);
    cb_handle(&g_ctx, &q, &r);
    cb_buf_reset(&g_body);
    cb_buf_append(&g_body, r.body.p, r.body.len);
    snprintf(g_headers, sizeof g_headers, "%s", cb_buf_cstr(&r.headers));
    int st = r.status;
    cb_res_free(&r);
    return st;
}

static const char *body(void) { return cb_buf_cstr(&g_body); }

static void invites_are_made_and_shown_once(void) {
    setup(true);
    uint64_t seq = cb_log_last_seq();
    // No body: one.
    T_EQ_INT(call("POST", "/admin/api/invites", NULL), 200);
    T_CHECK(strstr(g_headers, "Cache-Control: no-store") != NULL);
    T_EQ_INT(cb_json_array_len(body(), g_body.len, "invites"), 1);
    char first[CB_CODE_TEXT];
    T_CHECK(cb_json_get_str(body(), g_body.len, "invites.0", first, sizeof first));
    T_EQ_INT(strlen(first), 23);
    int64_t exp = 0;
    T_CHECK(cb_json_get_i64(body(), g_body.len, "expires_at", &exp));
    T_CHECK(exp > cb_auth_now() + CB_INVITE_TTL_MS - 60000 && exp <= cb_auth_now() + CB_INVITE_TTL_MS);
    // n of them.
    T_EQ_INT(call("POST", "/admin/api/invites", "{\"n\": 3}"), 200);
    T_EQ_INT(cb_json_array_len(body(), g_body.len, "invites"), 3);
    T_EQ_INT(call("POST", "/admin/api/invites", "{}"), 200);
    T_EQ_INT(cb_json_array_len(body(), g_body.len, "invites"), 1);
    int64_t n = 0;
    T_EQ_INT(CB_STORE_CALL(g_ctx.store, invites_count, cb_auth_now(), &n), CB_OK);
    T_EQ_INT(n, 5);
    // Out of range, not a number, not JSON: 400, none made.
    const char *bad[] = { "{\"n\": 0}", "{\"n\": 101}", "{\"n\": -1}", "{\"n\": \"3\"}", "{\"n\": 2.5}", "{\"n\": null}", "not json" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) T_EQ_INT(call("POST", "/admin/api/invites", bad[i]), 400);
    T_EQ_INT(CB_STORE_CALL(g_ctx.store, invites_count, cb_auth_now(), &n), CB_OK);
    T_EQ_INT(n, 5);
    T_EQ_INT(call("GET", "/admin/api/invites", NULL), 405);
    // The first works for a sign-up, once.
    cb_signup_opts o = { .invite = first };
    T_EQ_INT(cb_auth_signup_with(g_ctx.auth, "anna@" DOMAIN, "a-long-password", "anna", &o, NULL), CB_OK);
    T_EQ_INT(cb_auth_signup_with(g_ctx.auth, "bert@" DOMAIN, "a-long-password", "bert", &o, NULL), CB_AUTH_E_INVITE);
    // The log says how many, never which.
    static cb_log_entry e[256];
    size_t got = cb_log_read(seq, CB_LOG_DEBUG, e, 256);
    bool counted = false;
    for (size_t i = 0; i < got; i++) {
        T_CHECK(strstr(e[i].msg, first) == NULL);
        if (strstr(e[i].msg, "3 sign-up invites made")) counted = true;
    }
    T_CHECK(counted);
    teardown();
    // Made while invites are off: made, and the log says they are not asked for yet.
    setup(false);
    seq = cb_log_last_seq();
    T_EQ_INT(call("POST", "/admin/api/invites", NULL), 200);
    got = cb_log_read(seq, CB_LOG_DEBUG, e, 256);
    bool warned = false;
    for (size_t i = 0; i < got; i++)
        if (strstr(e[i].msg, "CBASE_SIGNUP_INVITES is off")) warned = true;
    T_CHECK(warned);
    teardown();
}

static void a_reset_gives_a_one_time_password(void) {
    setup(false);
    cb_session s;
    T_EQ_INT(cb_auth_signup(g_ctx.auth, "anna@" DOMAIN, "a-long-password", "anna", &s), CB_OK);
    T_EQ_INT(call("POST", "/admin/api/users/reset", NULL), 400);
    T_EQ_INT(call("POST", "/admin/api/users/reset", "{}"), 400);
    T_EQ_INT(call("POST", "/admin/api/users/reset", "{\"id\":\"00000000-0000-4000-8000-000000000000\"}"), 404);
    char req[128];
    snprintf(req, sizeof req, "{\"id\":\"%s\"}", s.user.id);
    uint64_t seq = cb_log_last_seq();
    T_EQ_INT(call("POST", "/admin/api/users/reset", req), 200);
    T_CHECK(strstr(g_headers, "Cache-Control: no-store") != NULL);
    char id[64], one[64];
    T_CHECK(cb_json_get_str(body(), g_body.len, "id", id, sizeof id));
    T_EQ_STR(id, s.user.id);
    T_CHECK(cb_json_get_str(body(), g_body.len, "one_time_password", one, sizeof one));
    T_EQ_INT(strlen(one), 23);
    // The session is over, the old password too; the one-time one asks for a new one.
    cb_user u;
    T_EQ_INT(cb_auth_verify_token(g_ctx.auth, s.access_token, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_signin(g_ctx.auth, "anna@" DOMAIN, "a-long-password", &s), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_signin(g_ctx.auth, "anna@" DOMAIN, one, &s), CB_AUTH_E_MUST_RESET);
    static cb_log_entry e[256];
    size_t got = cb_log_read(seq, CB_LOG_DEBUG, e, 256);
    T_CHECK(got > 0);
    for (size_t i = 0; i < got; i++) T_CHECK(strstr(e[i].msg, one) == NULL);
    teardown();
}

int main(void) {
    cb_log_init(CB_LOG_DEBUG, 2048);
    T_RUN(invites_are_made_and_shown_once);
    T_RUN(a_reset_gives_a_one_time_password);
    cb_buf_free(&g_body);
    return T_DONE();
}
