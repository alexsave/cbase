// unit_app_limits.c - the rate limits an app declares (cbase/app.h cb_app_limit, rate_limits.h):
//   * the buckets: a burst, then refused with the right retry, refilled after the window on the test
//     clock; keys independent; an app kind independent of a platform kind with the same key; an empty
//     key not limited; an index out of range refused; peek takes nothing.
//   * boot refuses each invalid table, one case per rule, naming the entry.
//   * an in-process app route that takes an app limit answers 429 with Retry-After once exhausted.
#include "t.h"

#include "boot.h"
#include "cbase/app.h"
#include "cbase/provider.h"
#include "auth/auth.h"
#include "handler.h"
#include "net/http.h"
#include "net/router.h"
#include "rate_limits.h"
#include "util/clock.h"
#include "util/err.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { L_WRITES, L_READS, L_N };
static const cb_app_limit LIMITS[L_N] = {
    { "writes", 3, 60000 },
    { "reads", 2, 10000 },
};

static int64_t g_now;
static int64_t fake_now(void) { return g_now; }

static void install(const cb_app_limit *defs, int n) {
    char err[256] = "";
    T_EQ_INT(cb_app_limits_set(defs, n, err, sizeof err), CB_OK);
    cb_limits_reset();
    g_now = 1000000;
    cb_auth_now = fake_now;
}

static void done(void) {
    char err[64];
    cb_app_limits_set(NULL, 0, err, sizeof err);
    cb_limits_reset();
    cb_auth_now = cb_now_ms;
}

static void burst_then_refused_then_refilled(void) {
    install(LIMITS, L_N);
    int retry = -1;
    for (int i = 0; i < 3; i++) T_CHECK(cb_app_limit_take(NULL, L_WRITES, "alice", &retry));
    T_EQ_INT(retry, 0);
    T_CHECK(!cb_app_limit_take(NULL, L_WRITES, "alice", &retry));
    T_EQ_INT(retry, 21);   // 3 per 60 s is one per 20 s: whole seconds until one is back, rounded up
    // Half the interval later: still refused, and the retry shrinks.
    g_now += 10000;
    T_CHECK(!cb_app_limit_take(NULL, L_WRITES, "alice", &retry));
    T_EQ_INT(retry, 11);
    // After the interval one is back, and only one.
    g_now += 10000;
    T_CHECK(cb_app_limit_take(NULL, L_WRITES, "alice", &retry));
    T_CHECK(!cb_app_limit_take(NULL, L_WRITES, "alice", &retry));
    // After a whole window the burst is full again, and no more than the burst.
    g_now += 600000;
    for (int i = 0; i < 3; i++) T_CHECK(cb_app_limit_take(NULL, L_WRITES, "alice", &retry));
    T_CHECK(!cb_app_limit_take(NULL, L_WRITES, "alice", &retry));
    done();
}

static void keys_and_limits_are_independent(void) {
    install(LIMITS, L_N);
    int retry;
    for (int i = 0; i < 3; i++) T_CHECK(cb_app_limit_take(NULL, L_WRITES, "alice", &retry));
    T_CHECK(!cb_app_limit_take(NULL, L_WRITES, "alice", &retry));
    T_CHECK(cb_app_limit_take(NULL, L_WRITES, "bob", &retry));      // another key
    T_CHECK(cb_app_limit_take(NULL, L_READS, "alice", &retry));     // another limit, the same key
    T_CHECK(cb_app_limit_take(NULL, L_READS, "alice", &retry));
    T_CHECK(!cb_app_limit_take(NULL, L_READS, "alice", &retry));
    done();
}

static void app_kinds_are_independent_of_platform_kinds(void) {
    install(LIMITS, L_N);
    int retry;
    // The same key under a platform kind: its own bucket, not the app limit's.
    const cb_limit_kind kind = CB_LIMIT_CHAT_USER;
    for (int i = 0; i < cb_limit_rules[kind].burst; i++) T_CHECK(cb_limit_take(kind, "alice", g_now, &retry));
    T_CHECK(!cb_limit_take(kind, "alice", g_now, &retry));
    for (int i = 0; i < 3; i++) T_CHECK(cb_app_limit_take(NULL, L_WRITES, "alice", &retry));   // untouched by the platform's debt
    T_CHECK(!cb_app_limit_take(NULL, L_WRITES, "alice", &retry));
    cb_limits_reset();
    for (int i = 0; i < 3; i++) T_CHECK(cb_app_limit_take(NULL, L_WRITES, "alice", &retry));
    T_CHECK(cb_limit_take(kind, "alice", g_now, &retry));   // and the platform's untouched by the app's
    // A platform call with a kind number past the platform's does not reach the app's table.
    T_CHECK(cb_limit_take((cb_limit_kind)(CB_LIMIT_KINDS + L_WRITES), "alice", g_now, &retry));
    T_EQ_INT(retry, 0);
    done();
}

static void empty_key_is_not_limited(void) {
    install(LIMITS, L_N);
    int retry = -1;
    for (int i = 0; i < 20; i++) T_CHECK(cb_app_limit_take(NULL, L_WRITES, "", &retry));
    T_EQ_INT(retry, 0);
    for (int i = 0; i < 20; i++) T_CHECK(cb_app_limit_take(NULL, L_WRITES, NULL, &retry));
    T_CHECK(cb_app_limit_peek(NULL, L_WRITES, "", &retry));
    done();
}

static void index_out_of_range_is_refused(void) {
    install(LIMITS, L_N);
    int retry = 0;
    T_CHECK(!cb_app_limit_take(NULL, L_N, "alice", &retry));
    T_EQ_INT(retry, 1);
    T_CHECK(!cb_app_limit_take(NULL, -1, "alice", NULL));
    T_CHECK(!cb_app_limit_peek(NULL, 99, "alice", &retry));
    // Refused even with an empty key: a wrong index is never an allowance.
    T_CHECK(!cb_app_limit_take(NULL, L_N, "", &retry));
    // An app with no table: every index is out of range.
    done();
    T_CHECK(!cb_app_limit_take(NULL, 0, "alice", &retry));
}

static void peek_takes_nothing(void) {
    install(LIMITS, L_N);
    int retry;
    for (int i = 0; i < 10; i++) T_CHECK(cb_app_limit_peek(NULL, L_READS, "alice", &retry));
    T_CHECK(cb_app_limit_take(NULL, L_READS, "alice", &retry));
    T_CHECK(cb_app_limit_peek(NULL, L_READS, "alice", &retry));
    T_CHECK(cb_app_limit_take(NULL, L_READS, "alice", &retry));
    T_CHECK(!cb_app_limit_peek(NULL, L_READS, "alice", &retry));
    T_EQ_INT(retry, 6);   // 2 per 10 s: one per 5 s
    done();
}

// ---- boot's table check ---------------------------------------------------------------------------

static int boot_with(const cb_app_limit *defs, int n, char *err, size_t cap) {
    static cb_config cfg;
    static cb_ctx ctx;
    static cb_app app;
    memset(&cfg, 0, sizeof cfg);
    memset(&ctx, 0, sizeof ctx);
    memset(&app, 0, sizeof app);
    app.name = "unit-app-limits";
    app.storeless = true;
    app.limits = defs;
    app.n_limits = n;
    strcpy(cfg.allowed_origins, "*");
    cfg.clock_speedup = 1;
    ctx.cfg = &cfg;
    ctx.prov = &cb_provider_local;
    ctx.app = &app;
    err[0] = 0;
    int rc = cb_boot(&ctx, err, cap);
    if (rc == CB_OK) cb_unboot(&ctx);
    return rc;
}

static void boot_refuses_each_invalid_table(void) {
    char err[300];
    char longname[40];
    memset(longname, 'a', 33);
    longname[33] = 0;
    char okname[40];
    memset(okname, 'a', 32);
    okname[32] = 0;
    struct { cb_app_limit d[2]; int n; const char *says; } bad[] = {
        { { { "ok", 1, 1000 }, { "", 1, 1000 } }, 2, "entry 1" },
        { { { NULL, 1, 1000 } }, 1, "empty" },
        { { { longname, 1, 1000 } }, 1, "longer than 32" },
        { { { "Upper", 1, 1000 } }, 1, "\"Upper\""},
        { { { "has-dash", 1, 1000 } }, 1, "outside a-z" },
        { { { "dot.dot", 1, 1000 } }, 1, "outside a-z" },
        { { { "dup", 1, 1000 }, { "dup", 1, 1000 } }, 2, "used by an earlier" },
        { { { "zero", 0, 1000 } }, 1, "burst" },
        { { { "neg", -5, 1000 } }, 1, "burst" },
        { { { "fast", 1, 999 } }, 1, "window" },
        { { { "slow", 1, 86400001 } }, 1, "window" },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        T_EQ_INT(boot_with(bad[i].d, bad[i].n, err, sizeof err), CB_E_INVALID);
        if (!strstr(err, bad[i].says)) fprintf(stderr, "     case %zu: err \"%s\" lacks \"%s\"\n", i, err, bad[i].says);
        T_CHECK(strstr(err, bad[i].says) != NULL);
        T_CHECK(strstr(err, "limits table") != NULL);
    }
    // More than CB_APP_LIMITS_MAX entries.
    static cb_app_limit many[CB_APP_LIMITS_MAX + 1];
    static char names[CB_APP_LIMITS_MAX + 1][8];
    for (int i = 0; i <= CB_APP_LIMITS_MAX; i++) {
        names[i][0] = 'l';   // "l" and one letter per index: i is at most 16
        names[i][1] = (char)('a' + i);
        names[i][2] = 0;
        many[i] = (cb_app_limit){ names[i], 1, 1000 };
    }
    T_EQ_INT(boot_with(many, CB_APP_LIMITS_MAX + 1, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "at most 16") != NULL);
    T_EQ_INT(boot_with(many, CB_APP_LIMITS_MAX, err, sizeof err), CB_OK);   // exactly the most
    // The edges that are valid: a 32-character name, burst 1, windows 1000 and 86400000.
    cb_app_limit edge[] = { { okname, 1, 1000 }, { "day", 1000000, 86400000 } };
    T_EQ_INT(boot_with(edge, 2, err, sizeof err), CB_OK);
    T_EQ_INT(boot_with(NULL, 1, err, sizeof err), CB_E_INVALID);
    T_EQ_INT(boot_with(NULL, 0, err, sizeof err), CB_OK);
    done();
}

// ---- an app route in-process ----------------------------------------------------------------------

static void h_write(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    const char *who = cb_http_header_get(req, "X-Who");
    if (!cb_app_limit_within(ctx, L_WRITES, who, res)) return;
    cb_res_text(res, 200, "ok\n");
}

static const cb_route ROUTES[] = { { .method = "POST", .pattern = "/v1/write", .flags = CB_ROUTE_LOOP, .fn = h_write } };
static const cb_route_list ROUTE_LIST = { ROUTES, 1 };
static const cb_route_list *const ROUTE_LISTS[] = { &ROUTE_LIST };

static int post(cb_ctx *ctx, const char *who, char *retry_after, size_t cap) {
    cb_http_req q;
    memset(&q, 0, sizeof q);
    snprintf(q.method, sizeof q.method, "POST");
    q.path = "/v1/write";
    q.query = "";
    q.minor = 1;
    if (who) q.headers[q.n_headers++] = (cb_http_header){ "X-Who", who };
    cb_http_res r;
    cb_res_init(&r);
    cb_handle(ctx, &q, &r);
    int status = r.status;
    const char *h = strstr(cb_buf_cstr(&r.headers), "Retry-After: ");
    if (retry_after) {
        retry_after[0] = 0;
        if (h) snprintf(retry_after, cap, "%d", atoi(h + 13));
    }
    cb_res_free(&r);
    return status;
}

static void a_route_answers_429_once_exhausted(void) {
    static cb_config cfg;
    static cb_ctx ctx;
    static cb_app app;
    memset(&cfg, 0, sizeof cfg);
    memset(&ctx, 0, sizeof ctx);
    memset(&app, 0, sizeof app);
    app.name = "unit-app-limits";
    app.storeless = true;
    app.routes = ROUTE_LISTS;
    app.n_route_lists = 1;
    app.limits = LIMITS;
    app.n_limits = L_N;
    strcpy(cfg.allowed_origins, "*");
    cfg.clock_speedup = 1;
    ctx.cfg = &cfg;
    ctx.prov = &cb_provider_local;
    ctx.app = &app;
    char err[256] = "";
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_OK);
    cb_limits_reset();
    g_now = 5000000;
    cb_auth_now = fake_now;
    char ra[16];
    for (int i = 0; i < 3; i++) T_EQ_INT(post(&ctx, "alice", ra, sizeof ra), 200);
    T_EQ_INT(post(&ctx, "alice", ra, sizeof ra), 429);
    T_EQ_STR(ra, "21");
    T_EQ_INT(post(&ctx, "bob", ra, sizeof ra), 200);   // another account
    T_EQ_INT(post(&ctx, NULL, ra, sizeof ra), 200);    // no key: not limited
    g_now += 20000;
    T_EQ_INT(post(&ctx, "alice", ra, sizeof ra), 200);   // one refilled
    T_EQ_INT(post(&ctx, "alice", ra, sizeof ra), 429);
    cb_unboot(&ctx);
    done();
}

int main(void) {
    T_RUN(burst_then_refused_then_refilled);
    T_RUN(keys_and_limits_are_independent);
    T_RUN(app_kinds_are_independent_of_platform_kinds);
    T_RUN(empty_key_is_not_limited);
    T_RUN(index_out_of_range_is_refused);
    T_RUN(peek_takes_nothing);
    T_RUN(boot_refuses_each_invalid_table);
    T_RUN(a_route_answers_429_once_exhausted);
    return T_DONE();
}
