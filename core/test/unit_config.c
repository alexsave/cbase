// unit_config.c - the settings cbase reads at start (config.h): the secrets'
// rule (cb_config_check_secrets: findings L7, L8, M5), the origin proof, and
// that the console's view of the settings never shows a secret.
#include "t.h"
#include "lib_proc.h"
#include <sys/wait.h>
#include <unistd.h>
#include "cbase/provider.h"

#include "boot.h"
#include "cbase/app.h"
#include "net/trusted_proxy.h"
#include "metrics.h"
#include "config.h"
#include "ctx.h"
#include "util/err.h"
#include "util/log.h"
#include "util/affinity.h"
#include "util/str.h"

#include <stdlib.h>

#define S32 "0123456789abcdef0123456789abcdef"

static void clear_env(void) {
    static const char *const names[] = { "CBASE_JWT_SECRET", "CBASE_ADMIN_TOKEN", "CBASE_ORIGIN_SECRET",
                                         "CBASE_SECRETS_SSM", "CBASE_LISTEN" };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) unsetenv(names[i]);
}

// A storeless app (cbase/app.h) signs no tokens: serve wants neither its JWT secret nor its public
// URL outside dev mode, and holds every other rule (a secret's length, a wildcard public URL).
static void storeless_needs_no_token_secrets(void) {
    cb_config c;
    char err[256];
    clear_env();
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_CHECK(!c.dev && c.jwt_secret_generated && !c.public_url_given);
    T_EQ_INT(cb_config_check_serve(&c, true, err, sizeof err), CB_OK);
    T_EQ_INT(cb_config_check_serve(&c, false, err, sizeof err), CB_E_INVALID);   // an app with accounts: refused
    T_CHECK(strstr(err, "CBASE_JWT_SECRET") != NULL);
    setenv("CBASE_JWT_SECRET", S32, 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(cb_config_check_serve(&c, true, err, sizeof err), CB_OK);
    T_EQ_INT(cb_config_check_serve(&c, false, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "CBASE_PUBLIC_URL") != NULL);
    cb_strlcpy(c.jwt_secret, "short", sizeof c.jwt_secret);   // set (as SSM would): still held to its length
    T_EQ_INT(cb_config_check_serve(&c, true, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "CBASE_JWT_SECRET") != NULL);
    unsetenv("CBASE_JWT_SECRET");
    setenv("CBASE_PUBLIC_URL", "http://0.0.0.0:8080", 1);   // given: still not the wildcard address
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(cb_config_check_serve(&c, true, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "wildcard") != NULL);
    setenv("CBASE_LISTEN", "0.0.0.0:8080", 1);   // not given, the default names the listener's: no matter
    unsetenv("CBASE_PUBLIC_URL");
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(cb_config_check_serve(&c, true, err, sizeof err), CB_OK);
    unsetenv("CBASE_LISTEN");
}

static void secrets_rule(void) {
    cb_config c;
    char err[256];
    clear_env();
    // No JWT secret: only CBASE_DEV=1 lets serve make a random one; serve otherwise and Lambda always refuse to start.
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_CHECK(c.jwt_secret_generated && !c.dev);
    T_EQ_INT(cb_config_check_secrets(&c, false, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "CBASE_JWT_SECRET") != NULL && strstr(err, "CBASE_DEV=1") != NULL);
    T_EQ_INT(cb_config_check_secrets(&c, true, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "CBASE_JWT_SECRET") != NULL);
    setenv("CBASE_DEV", "1", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_CHECK(c.dev && c.jwt_secret_generated);
    T_EQ_INT(cb_config_check_secrets(&c, false, err, sizeof err), CB_OK);
    T_EQ_INT(cb_config_check_serve(&c, false, err, sizeof err), CB_OK);
    T_EQ_INT(cb_config_check_secrets(&c, true, err, sizeof err), CB_E_INVALID);   // dev mode is not a Lambda thing
    unsetenv("CBASE_DEV");
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    // Given (as SSM would fill it): Lambda starts.
    cb_strlcpy(c.jwt_secret, S32, sizeof c.jwt_secret);
    c.jwt_secret_generated = false;
    T_EQ_INT(cb_config_check_secrets(&c, true, err, sizeof err), CB_OK);
    // Serve outside dev mode also wants CBASE_PUBLIC_URL, and not the wildcard address.
    T_EQ_INT(cb_config_check_serve(&c, false, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "CBASE_PUBLIC_URL") != NULL);
    setenv("CBASE_JWT_SECRET", S32, 1);
    setenv("CBASE_PUBLIC_URL", "http://0.0.0.0:8080", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(cb_config_check_serve(&c, false, err, sizeof err), CB_E_INVALID);
    setenv("CBASE_PUBLIC_URL", "https://api.example.org", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(cb_config_check_serve(&c, false, err, sizeof err), CB_OK);
    unsetenv("CBASE_PUBLIC_URL");
    // The limits and the connection cap are settings with today's values as defaults, and bounds.
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(c.max_conns, 16384);
    T_EQ_INT(c.listen_backlog, 512);
    T_EQ_INT(c.limit_burst[2], 0);
    setenv("CBASE_LIMIT_SIGNUP_ALL", "600", 1);
    setenv("CBASE_MAX_CONNS", "100", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(c.limit_burst[3], 600);
    T_EQ_INT(c.max_conns, 100);
    setenv("CBASE_LIMIT_SIGNUP_ALL", "0", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_E_INVALID);
    unsetenv("CBASE_LIMIT_SIGNUP_ALL");
    unsetenv("CBASE_MAX_CONNS");
    unsetenv("CBASE_JWT_SECRET");
    // Every secret set is at least 32 characters, wherever it came from.
    static const char *const names[] = { "CBASE_JWT_SECRET", "CBASE_ADMIN_TOKEN", "CBASE_ORIGIN_SECRET" };
    for (size_t i = 0; i < 3; i++) {
        clear_env();
        setenv("CBASE_JWT_SECRET", S32, 1);
        setenv(names[i], "0123456789abcdef0123456789abcde", 1);   // 31
        T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_E_INVALID);
        T_CHECK(strstr(err, names[i]) != NULL);
        setenv(names[i], S32, 1);
        T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    }
    cb_strlcpy(c.admin_token, "short", sizeof c.admin_token);   // as SSM might hand one over
    T_EQ_INT(cb_config_check_secrets(&c, true, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "CBASE_ADMIN_TOKEN") != NULL && strstr(err, "short") == NULL);
    clear_env();
}

static int g_secret_shown;
static void each(const char *name, const char *value, bool secret, void *ud) {
    if (strstr(value, S32)) g_secret_shown++;
}

static void secrets_never_shown(void) {
    clear_env();
    setenv("CBASE_JWT_SECRET", S32, 1);
    setenv("CBASE_ADMIN_TOKEN", S32 "x", 1);
    setenv("CBASE_ORIGIN_SECRET", S32 "y", 1);
    setenv("CBASE_SECRETS_SSM", "/cbase/", 1);
    cb_config c;
    char err[256];
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_STR(c.secrets_ssm, "/cbase/");
    g_secret_shown = 0;
    cb_config_each(&c, each, NULL);
    T_EQ_INT(g_secret_shown, 0);
    clear_env();
}

// CBASE_CLOCK_SPEEDUP is a test knob: a provider without a test clock (CB_PROV_TEST_CLOCK; Lambda's
// is one) refuses to boot with anything but production's pace, before it touches a store, whatever
// else is set.
static const cb_provider NO_TEST_CLOCK = { .name = "fixture", .mode = "fixture" };
static void lambda_refuses_a_clock_speedup(void) {
    clear_env();
    cb_config c;
    char err[256] = "";
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(c.clock_speedup, 1);
    const int bad[] = { 2, 20, 100 };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        c.clock_speedup = bad[i];
        static cb_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.cfg = &c;
        ctx.prov = &NO_TEST_CLOCK;
        err[0] = 0;
        T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_E_INVALID);
        T_CHECK(strstr(err, "CBASE_CLOCK_SPEEDUP") != NULL);
        T_CHECK(ctx.store == NULL && ctx.router == NULL);
    }
    clear_env();
}

// One `cbase serve` per database: a second boot on the same file refuses (boot.c ONE INSTANCE), and the
// lock goes with the first one's unboot.
static int boot_in_child(const char *db) {
    pid_t pid = fork();
    if (pid == 0) {
        cb_config c;
        char err[256] = "";
        if (cb_config_from_env(&c, err, sizeof err) != CB_OK) _exit(3);
        strcpy(c.jwt_secret, "a-unit-test-secret-with-enough-bytes");
        strcpy(c.store, "sqlite");
        snprintf(c.db_path, sizeof c.db_path, "%s", db);
        static cb_ctx ctx;
        ctx.cfg = &c;
        ctx.prov = &cb_provider_local;
        int rc = cb_boot(&ctx, err, sizeof err);
        _exit(rc == CB_OK ? 0 : rc == CB_E_STATE && strstr(err, "another cbase serve") ? 1 : 2);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void one_instance_per_database(void) {
    char dir[160], db[200];
    T_EQ_INT(tp_tempdir(dir, sizeof dir), 0);
    snprintf(db, sizeof db, "%s/c.db", dir);
    cb_config c;
    char err[256] = "";
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    strcpy(c.jwt_secret, "a-unit-test-secret-with-enough-bytes");
    strcpy(c.store, "sqlite");
    snprintf(c.db_path, sizeof c.db_path, "%s", db);
    static cb_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = &c;
    ctx.prov = &cb_provider_local;
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_OK);
    T_EQ_INT(boot_in_child(db), 1);   // refused while this one runs
    cb_unboot(&ctx);
    T_EQ_INT(boot_in_child(db), 0);   // free again
}

// THE APP CLOSES FIRST: serve_close runs while everything the app was opened with is still there.
// An app's own threads (birdseye's players and league, which count into ctx->metrics and publish
// through ctx->rt) run until serve_close joins them; freeing the registry before it was a crash
// whenever a SIGTERM landed while such a thread was mid-request (birdseye's league, 2026-10-22).
static bool g_closed, g_close_saw_metrics, g_close_saw_rt;
static const cb_metric_def CLOSE_DEFS[1] = { { "x", CB_METRIC_COUNTER } };
static int close_app_open(cb_ctx *ctx, char *err, size_t cap) {
    (void)ctx;
    (void)err;
    (void)cap;
    return CB_OK;
}
static void close_app_close(cb_ctx *ctx) {
    g_closed = true;
    g_close_saw_metrics = ctx->metrics != NULL;
    g_close_saw_rt = ctx->rt != NULL;
    cb_metrics_add(ctx->metrics, 0, 1);   // what a joined thread's last count does
}
static const cb_app CLOSE_APP = { .name = "close-order", .metrics = CLOSE_DEFS, .n_metrics = 1, .serve_open = close_app_open,
                                  .serve_close = close_app_close };

static void serve_close_runs_first(void) {
    char dir[160], db[200];
    T_EQ_INT(tp_tempdir(dir, sizeof dir), 0);
    snprintf(db, sizeof db, "%s/c.db", dir);
    cb_config c;
    char err[256] = "";
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    strcpy(c.jwt_secret, "a-unit-test-secret-with-enough-bytes");
    strcpy(c.store, "sqlite");
    snprintf(c.db_path, sizeof c.db_path, "%s", db);
    static cb_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = &c;
    ctx.prov = &cb_provider_local;
    ctx.app = &CLOSE_APP;
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_OK);
    bool had_rt = ctx.rt != NULL;
    cb_unboot(&ctx);
    T_CHECK(g_closed);
    T_CHECK(g_close_saw_metrics);
    T_EQ_INT(g_close_saw_rt, had_rt);
    T_CHECK(ctx.metrics == NULL && ctx.rt == NULL);
}

// cb_config_each's line for `name`.
typedef struct { const char *name; char value[64]; } shown_one;
static void show_one(const char *name, const char *value, bool secret, void *ud) {
    (void)secret;
    shown_one *s = ud;
    if (strcmp(name, s->name) == 0) snprintf(s->value, sizeof s->value, "%s", value);
}
static const char *shown(const cb_config *c, const char *name) {
    static shown_one s;
    s.name = name;
    s.value[0] = 0;
    cb_config_each(c, show_one, &s);
    return s.value;
}

// THE SATURATION KNOB, three spellings: unset is auto (serve picks at start, and it is never
// refused, Linux or not), `off` is not pinned, a CPU number pins by hand and is refused out of range
// and by serve where threads cannot be pinned. Either given takes the knob by hand, so the other,
// unset, is off.
static void the_cpu_knob(void) {
    cb_config c;
    char err[256];
    clear_env();
    unsetenv("CBASE_LOOP_CPU");
    unsetenv("CBASE_BG_CPU");
    setenv("CBASE_DEV", "1", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(c.loop_cpu, CB_CPU_AUTO);
    T_EQ_INT(c.bg_cpu, CB_CPU_AUTO);
    T_EQ_INT(cb_config_check_serve(&c, false, err, sizeof err), CB_OK);
    T_EQ_STR(shown(&c, "CBASE_LOOP_CPU"), "(unset: auto, picked at start)");
    T_EQ_STR(shown(&c, "CBASE_BG_CPU"), "(unset: auto, picked at start)");
    setenv("CBASE_LOOP_CPU", "", 1);   // empty is unset, as for every variable
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(c.loop_cpu, CB_CPU_AUTO);
    setenv("CBASE_LOOP_CPU", "off", 1);
    setenv("CBASE_BG_CPU", "off", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(c.loop_cpu, CB_CPU_OFF);
    T_EQ_INT(c.bg_cpu, CB_CPU_OFF);
    T_EQ_INT(cb_config_check_serve(&c, false, err, sizeof err), CB_OK);
    T_EQ_STR(shown(&c, "CBASE_LOOP_CPU"), "off (not pinned)");
    T_EQ_STR(shown(&c, "CBASE_BG_CPU"), "off (not pinned)");
    unsetenv("CBASE_BG_CPU");          // one given: the other, unset, is off, not auto
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(c.loop_cpu, CB_CPU_OFF);
    T_EQ_INT(c.bg_cpu, CB_CPU_OFF);
    unsetenv("CBASE_LOOP_CPU");
    setenv("CBASE_BG_CPU", "3", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(c.loop_cpu, CB_CPU_OFF);
    T_EQ_INT(c.bg_cpu, 3);
    T_EQ_STR(shown(&c, "CBASE_BG_CPU"), "3");
    setenv("CBASE_LOOP_CPU", "OFF", 1);   // the one word, exactly
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "CBASE_LOOP_CPU=OFF is not off or a CPU number") != NULL);
    setenv("CBASE_LOOP_CPU", "0", 1);
    setenv("CBASE_BG_CPU", "1", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(c.loop_cpu, 0);
    T_EQ_INT(c.bg_cpu, 1);
    if (cb_affinity_supported()) T_EQ_INT(cb_config_check_serve(&c, false, err, sizeof err), CB_OK);
    else {
        T_EQ_INT(cb_config_check_serve(&c, false, err, sizeof err), CB_E_INVALID);
        T_CHECK(strstr(err, "needs Linux") != NULL);
    }
    setenv("CBASE_BG_CPU", "1024", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "CBASE_BG_CPU") != NULL);
    setenv("CBASE_BG_CPU", "-1", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_E_INVALID);
    unsetenv("CBASE_LOOP_CPU");
    unsetenv("CBASE_BG_CPU");
    unsetenv("CBASE_DEV");
}

// THE APP'S OWN SETTINGS (cbase/app.h config, config.h cb_config_load): read once the platform's
// are, over them; a refusal is the load's, with the app's sentence; no app, or none, is the
// platform's alone.
static int app_config(cb_config *c, char *err, size_t cap) {
    const char *v = getenv("CBASE_TEST_APP_POOL");
    if (!v) return CB_OK;
    if (strcmp(v, "bad") == 0) { snprintf(err, cap, "CBASE_TEST_APP_POOL=bad is no size"); return CB_E_INVALID; }
    c->job_workers = 3;
    return CB_OK;
}
static void the_apps_settings_follow_the_platforms(void) {
    clear_env();
    static const cb_app WITH = { .name = "with", .config = app_config }, WITHOUT = { .name = "without" };
    cb_config c;
    char err[256] = "";
    setenv("CBASE_JOB_WORKERS", "2", 1);
    T_EQ_INT(cb_config_load(&c, &WITH, err, sizeof err), CB_OK);
    T_EQ_INT(c.job_workers, 2);   // the app says nothing: the platform's
    setenv("CBASE_TEST_APP_POOL", "yes", 1);
    T_EQ_INT(cb_config_load(&c, &WITH, err, sizeof err), CB_OK);
    T_EQ_INT(c.job_workers, 3);   // the app's, over the platform's
    T_EQ_INT(cb_config_load(&c, &WITHOUT, err, sizeof err), CB_OK);
    T_EQ_INT(c.job_workers, 2);
    T_EQ_INT(cb_config_load(&c, NULL, err, sizeof err), CB_OK);
    T_EQ_INT(c.job_workers, 2);
    setenv("CBASE_TEST_APP_POOL", "bad", 1);
    T_EQ_INT(cb_config_load(&c, &WITH, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "CBASE_TEST_APP_POOL=bad") != NULL);
    unsetenv("CBASE_TEST_APP_POOL");
    clear_env();
}

// THE APP'S DEFAULTS (cbase/app.h "serve's defaults"): the app's request pool over cbase's 1,
// the environment's over the app's, and a value out of range refused even under the variable.
static void the_apps_pool_under_the_environment(void) {
    clear_env();
    unsetenv("CBASE_REQ_WORKERS");
    static const cb_app TWELVE = { .name = "twelve", .req_workers = 12 }, NONE = { .name = "none" },
                        BAD = { .name = "bad", .req_workers = 257 }, NEG = { .name = "neg", .req_workers = -1 };
    cb_config c;
    char err[256] = "";
    T_EQ_INT(cb_config_load(&c, &NONE, err, sizeof err), CB_OK);
    T_EQ_INT(c.req_workers, 1);   // an app that says nothing: cbase's
    T_EQ_INT(cb_config_load(&c, NULL, err, sizeof err), CB_OK);
    T_EQ_INT(c.req_workers, 1);
    T_EQ_INT(cb_config_load(&c, &TWELVE, err, sizeof err), CB_OK);
    T_EQ_INT(c.req_workers, 12);  // the app's
    setenv("CBASE_REQ_WORKERS", "", 1);   // empty is unset, as for every variable
    T_EQ_INT(cb_config_load(&c, &TWELVE, err, sizeof err), CB_OK);
    T_EQ_INT(c.req_workers, 12);
    setenv("CBASE_REQ_WORKERS", "3", 1);
    T_EQ_INT(cb_config_load(&c, &TWELVE, err, sizeof err), CB_OK);
    T_EQ_INT(c.req_workers, 3);   // the environment's, over the app's
    T_EQ_INT(cb_config_load(&c, &BAD, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "req_workers 257") != NULL);
    T_EQ_INT(cb_config_load(&c, &NEG, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "req_workers -1") != NULL);
    unsetenv("CBASE_REQ_WORKERS");
}

// The app's slow pool (cbase/app.h slow_workers, slow_queue) over cbase's 4 and 0, under
// CBASE_SLOW_WORKERS and CBASE_SLOW_QUEUE, and a value out of range refused even under them.
static void the_apps_slow_pool_under_the_environment(void) {
    clear_env();
    unsetenv("CBASE_SLOW_WORKERS");
    unsetenv("CBASE_SLOW_QUEUE");
    static const cb_app MINE = { .name = "mine", .slow_workers = 12, .slow_queue = 3 }, NONE = { .name = "none" },
                        BADW = { .name = "badw", .slow_workers = 257 }, BADQ = { .name = "badq", .slow_queue = -1 },
                        BIGQ = { .name = "bigq", .slow_queue = 4097 };
    cb_config c;
    char err[256] = "";
    T_EQ_INT(cb_config_load(&c, &NONE, err, sizeof err), CB_OK);
    T_EQ_INT(c.slow_workers, 4);   // cbase's
    T_EQ_INT(c.slow_queue, 0);
    T_EQ_INT(cb_config_load(&c, &MINE, err, sizeof err), CB_OK);
    T_EQ_INT(c.slow_workers, 12);  // the app's
    T_EQ_INT(c.slow_queue, 3);
    setenv("CBASE_SLOW_WORKERS", "2", 1);
    setenv("CBASE_SLOW_QUEUE", "0", 1);
    T_EQ_INT(cb_config_load(&c, &MINE, err, sizeof err), CB_OK);
    T_EQ_INT(c.slow_workers, 2);   // the environment's, over the app's, 0 among them
    T_EQ_INT(c.slow_queue, 0);
    T_EQ_INT(cb_config_load(&c, &BADW, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "slow_workers 257") != NULL);
    T_EQ_INT(cb_config_load(&c, &BADQ, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "slow_queue -1") != NULL);
    T_EQ_INT(cb_config_load(&c, &BIGQ, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "slow_queue 4097") != NULL);
    unsetenv("CBASE_SLOW_WORKERS");
    unsetenv("CBASE_SLOW_QUEUE");
}

// The app's log level (cbase/app.h log_level) over cbase's info, under CBASE_LOG_LEVEL, and a
// name that is no level refused even under the variable.
static void the_apps_log_level_under_the_environment(void) {
    clear_env();
    unsetenv("CBASE_LOG_LEVEL");
    static const cb_app WARN = { .name = "warn", .log_level = "warn" }, NONE = { .name = "none" },
                        LOUD = { .name = "loud", .log_level = "loud" };
    cb_config c;
    char err[256] = "";
    T_EQ_INT(cb_config_load(&c, &NONE, err, sizeof err), CB_OK);
    T_EQ_INT(c.log_level, CB_LOG_INFO);
    T_EQ_INT(cb_config_load(&c, &WARN, err, sizeof err), CB_OK);
    T_EQ_INT(c.log_level, CB_LOG_WARN);
    setenv("CBASE_LOG_LEVEL", "debug", 1);
    T_EQ_INT(cb_config_load(&c, &WARN, err, sizeof err), CB_OK);
    T_EQ_INT(c.log_level, CB_LOG_DEBUG);
    T_EQ_INT(cb_config_load(&c, &LOUD, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "log_level loud") != NULL);
    unsetenv("CBASE_LOG_LEVEL");
}

// CBASE_TRUSTED_PROXIES and CBASE_OAUTH_* (config.h): defaults, what each takes and refuses, and what
// cb_config_each shows. A refusal names the variable and, for the list, the entry.
static const char *const PROXY_OAUTH_VARS[] = {
    "CBASE_TRUSTED_PROXIES", "CBASE_OAUTH_RESOURCE_PATH", "CBASE_OAUTH_REDIRECT_ALLOW", "CBASE_OAUTH_SCOPES",
    "CBASE_OAUTH_ALLOW_SIGNUP", "CBASE_OAUTH_CODE_TTL_S", "CBASE_OAUTH_REGISTER_BURST", "CBASE_OAUTH_PASSKEYS",
};
static void clear_proxy_oauth(void) {
    for (size_t i = 0; i < sizeof PROXY_OAUTH_VARS / sizeof PROXY_OAUTH_VARS[0]; i++) unsetenv(PROXY_OAUTH_VARS[i]);
}

// One variable set to `v`: the load is refused with a sentence holding `words`; or, when words is
// NULL, taken.
static void refuses_with(const char *name, const char *v, const char *words) {
    cb_config c;
    char err[300] = "";
    clear_proxy_oauth();
    setenv(name, v, 1);
    int rc = cb_config_from_env(&c, err, sizeof err);
    if (words) {
        T_EQ_INT(rc, CB_E_INVALID);
        if (!strstr(err, words)) fprintf(stderr, "     %s=%s: sentence [%s] lacks [%s]\n", name, v, err, words);
        T_CHECK(strstr(err, words) != NULL);
        T_CHECK(strstr(err, name) != NULL || strstr(err, "CBASE_TRUSTED_PROXIES") != NULL);
    } else {
        if (rc != CB_OK) fprintf(stderr, "     %s=%s refused: %s\n", name, v, err);
        T_EQ_INT(rc, CB_OK);
    }
    clear_proxy_oauth();
}

// CBASE_OAUTH_PASSKEYS: off, and nothing but 0 or 1; 1 sets the field (the browser client, docs/OAUTH.md section 4.2,
// is what the pages carry then).
static void oauth_passkeys_setting(void) {
    cb_config c;
    char err[300];
    clear_env();
    clear_proxy_oauth();
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_CHECK(!c.oauth_passkeys);
    T_EQ_STR(shown(&c, "CBASE_OAUTH_PASSKEYS"), "0");
    setenv("CBASE_OAUTH_PASSKEYS", "1", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_CHECK(c.oauth_passkeys);
    T_EQ_STR(shown(&c, "CBASE_OAUTH_PASSKEYS"), "1");
    setenv("CBASE_OAUTH_PASSKEYS", "0", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_CHECK(!c.oauth_passkeys);
    refuses_with("CBASE_OAUTH_PASSKEYS", "2", "0..1");
    refuses_with("CBASE_OAUTH_PASSKEYS", "on", "0..1");
    clear_proxy_oauth();
}

// CBASE_SIGNUP_INVITES, CBASE_MAX_ACCOUNTS and CBASE_RECOVERY_CODES (config.h): off and no cap by default; each takes
// its range and refuses the rest; the app's defaults (cbase/app.h signup_invites, max_accounts, recovery_codes) stand
// unless the variable is given, and a variable given as 0 turns an app's default off.
static const char *const SIGNUP_VARS[] = { "CBASE_SIGNUP_INVITES", "CBASE_MAX_ACCOUNTS", "CBASE_RECOVERY_CODES" };
static void clear_signup(void) {
    for (size_t i = 0; i < 3; i++) unsetenv(SIGNUP_VARS[i]);
}
static void signup_settings(void) {
    cb_config c;
    char err[300] = "";
    clear_env();
    clear_signup();
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_CHECK(!c.signup_invites && !c.recovery_codes);
    T_EQ_INT(c.max_accounts, 0);
    T_EQ_STR(shown(&c, "CBASE_SIGNUP_INVITES"), "0");
    T_EQ_STR(shown(&c, "CBASE_MAX_ACCOUNTS"), "0 (no cap)");
    T_EQ_STR(shown(&c, "CBASE_RECOVERY_CODES"), "0");
    setenv("CBASE_SIGNUP_INVITES", "1", 1);
    setenv("CBASE_MAX_ACCOUNTS", "250", 1);
    setenv("CBASE_RECOVERY_CODES", "1", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_CHECK(c.signup_invites && c.recovery_codes);
    T_EQ_INT(c.max_accounts, 250);
    T_EQ_STR(shown(&c, "CBASE_MAX_ACCOUNTS"), "250");
    T_EQ_STR(shown(&c, "CBASE_SIGNUP_INVITES"), "1");
    clear_signup();
    const struct { const char *name, *v; } bad[] = {
        { "CBASE_SIGNUP_INVITES", "2" }, { "CBASE_SIGNUP_INVITES", "yes" }, { "CBASE_RECOVERY_CODES", "-1" },
        { "CBASE_MAX_ACCOUNTS", "-1" }, { "CBASE_MAX_ACCOUNTS", "1000000001" }, { "CBASE_MAX_ACCOUNTS", "ten" },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        setenv(bad[i].name, bad[i].v, 1);
        T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_E_INVALID);
        T_CHECK(strstr(err, bad[i].name) != NULL);
        unsetenv(bad[i].name);
    }
    // The app's defaults, under the environment.
    static const cb_app ON = { .name = "on", .signup_invites = true, .recovery_codes = true, .max_accounts = 40 },
                        CAP = { .name = "cap", .max_accounts = -1 };
    T_EQ_INT(cb_config_load(&c, &ON, err, sizeof err), CB_OK);
    T_CHECK(c.signup_invites && c.recovery_codes);
    T_EQ_INT(c.max_accounts, 40);
    setenv("CBASE_SIGNUP_INVITES", "0", 1);
    setenv("CBASE_MAX_ACCOUNTS", "0", 1);
    T_EQ_INT(cb_config_load(&c, &ON, err, sizeof err), CB_OK);
    T_CHECK(!c.signup_invites && c.recovery_codes);
    T_EQ_INT(c.max_accounts, 0);
    setenv("CBASE_RECOVERY_CODES", "0", 1);
    T_EQ_INT(cb_config_load(&c, &ON, err, sizeof err), CB_OK);
    T_CHECK(!c.recovery_codes);
    clear_signup();
    T_EQ_INT(cb_config_load(&c, &CAP, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "max_accounts -1") != NULL);
}

static void proxy_and_oauth_settings(void) {
    cb_config c;
    char err[300];
    clear_env();
    clear_proxy_oauth();
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(c.trusted_proxies.n, 0);
    T_EQ_STR(c.oauth_resource_path, "/mcp");
    T_EQ_STR(c.oauth_redirect_allow,
             "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback,http://localhost,http://127.0.0.1");
    T_EQ_STR(c.oauth_scopes, "mcp");
    T_CHECK(!c.oauth_allow_signup);
    T_EQ_INT(c.oauth_code_ttl_s, 60);
    T_EQ_INT(c.oauth_register_burst, 20);
    T_EQ_STR(shown(&c, "CBASE_TRUSTED_PROXIES"), "(unset: no forwarded header is believed)");
    T_EQ_STR(shown(&c, "CBASE_OAUTH_RESOURCE_PATH"), "/mcp");
    T_EQ_STR(shown(&c, "CBASE_OAUTH_ALLOW_SIGNUP"), "0");
    T_EQ_STR(shown(&c, "CBASE_OAUTH_CODE_TTL_S"), "60");
    T_EQ_STR(shown(&c, "CBASE_OAUTH_REGISTER_BURST"), "20");
    T_EQ_STR(shown(&c, "CBASE_OAUTH_SCOPES"), "mcp");

    setenv("CBASE_TRUSTED_PROXIES", "10.0.0.0/8, 2001:db8::/32", 1);
    setenv("CBASE_OAUTH_RESOURCE_PATH", "/api/mcp", 1);
    setenv("CBASE_OAUTH_REDIRECT_ALLOW", "https://app.example/cb", 1);
    setenv("CBASE_OAUTH_SCOPES", "mcp read write", 1);
    setenv("CBASE_OAUTH_ALLOW_SIGNUP", "1", 1);
    setenv("CBASE_OAUTH_CODE_TTL_S", "600", 1);
    setenv("CBASE_OAUTH_REGISTER_BURST", "10000", 1);
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    T_EQ_INT(c.trusted_proxies.n, 2);
    T_CHECK(cb_proxy_list_has(&c.trusted_proxies, "10.9.9.9") && !cb_proxy_list_has(&c.trusted_proxies, "11.0.0.1"));
    T_EQ_STR(c.oauth_resource_path, "/api/mcp");
    T_EQ_STR(c.oauth_redirect_allow, "https://app.example/cb");
    T_EQ_STR(c.oauth_scopes, "mcp read write");
    T_CHECK(c.oauth_allow_signup);
    T_EQ_INT(c.oauth_code_ttl_s, 600);
    T_EQ_INT(c.oauth_register_burst, 10000);
    T_EQ_STR(shown(&c, "CBASE_TRUSTED_PROXIES"), "10.0.0.0/8, 2001:db8::/32");
    T_EQ_STR(shown(&c, "CBASE_OAUTH_ALLOW_SIGNUP"), "1");
    T_EQ_STR(shown(&c, "CBASE_OAUTH_CODE_TTL_S"), "600");
    clear_proxy_oauth();

    // The list: the refusal names the entry.
    refuses_with("CBASE_TRUSTED_PROXIES", "10.0.0.1,nonsense", "nonsense");
    refuses_with("CBASE_TRUSTED_PROXIES", "10.0.0.0/33", "10.0.0.0/33");
    refuses_with("CBASE_TRUSTED_PROXIES", "10.0.0.1,,10.0.0.2", "empty entry");
    refuses_with("CBASE_TRUSTED_PROXIES", "1.1.1.1,1.1.1.2,1.1.1.3,1.1.1.4,1.1.1.5,1.1.1.6,1.1.1.7,1.1.1.8,"
                 "1.1.1.9,1.1.1.10,1.1.1.11,1.1.1.12,1.1.1.13,1.1.1.14,1.1.1.15,1.1.1.16,1.1.1.17", "more than 16");
    refuses_with("CBASE_TRUSTED_PROXIES", "::1/128", NULL);
    // The resource path.
    refuses_with("CBASE_OAUTH_RESOURCE_PATH", "mcp", "starts with /");
    refuses_with("CBASE_OAUTH_RESOURCE_PATH", "/mcp?x=1", "starts with /");
    refuses_with("CBASE_OAUTH_RESOURCE_PATH", "/mcp#frag", "starts with /");
    refuses_with("CBASE_OAUTH_RESOURCE_PATH", "/m cp", "starts with /");
    refuses_with("CBASE_OAUTH_RESOURCE_PATH", "https://x.example/mcp", "starts with /");
    char path129[140];
    memset(path129, 'a', sizeof path129);
    path129[0] = '/';
    path129[129] = 0;
    refuses_with("CBASE_OAUTH_RESOURCE_PATH", path129, "128");
    path129[128] = 0;                                   // 128 bytes exactly
    refuses_with("CBASE_OAUTH_RESOURCE_PATH", path129, NULL);
    // The redirect allowlist.
    refuses_with("CBASE_OAUTH_REDIRECT_ALLOW", "https://a.example/cb, https://b.example/cb", "blank or a quote");
    refuses_with("CBASE_OAUTH_REDIRECT_ALLOW", "https://a.example/\"cb", "blank or a quote");
    char allow[1100];
    memset(allow, 'a', sizeof allow);
    allow[1025] = 0;
    refuses_with("CBASE_OAUTH_REDIRECT_ALLOW", allow, "1024");
    allow[1024] = 0;
    refuses_with("CBASE_OAUTH_REDIRECT_ALLOW", allow, NULL);
    // The scopes.
    refuses_with("CBASE_OAUTH_SCOPES", "mcp \"read\"", "scope");
    // The numbers, with the one integer parser's range sentence.
    refuses_with("CBASE_OAUTH_ALLOW_SIGNUP", "2", "0..1");
    refuses_with("CBASE_OAUTH_ALLOW_SIGNUP", "yes", "0..1");
    refuses_with("CBASE_OAUTH_CODE_TTL_S", "9", "10..600");
    refuses_with("CBASE_OAUTH_CODE_TTL_S", "601", "10..600");
    refuses_with("CBASE_OAUTH_CODE_TTL_S", "10", NULL);
    refuses_with("CBASE_OAUTH_CODE_TTL_S", "1e2", "10..600");
    refuses_with("CBASE_OAUTH_REGISTER_BURST", "0", "1..10000");
    refuses_with("CBASE_OAUTH_REGISTER_BURST", "10001", "1..10000");
    refuses_with("CBASE_OAUTH_REGISTER_BURST", "1", NULL);
    clear_proxy_oauth();
}

// cb_app.oauth_server: refused at boot on a storeless app, and outside dev mode without a given
// CBASE_PUBLIC_URL, each with a sentence, before anything is opened.
static void oauth_server_boot_rules(void) {
    static const cb_app OAUTH = { .name = "oauthy", .oauth_server = true };
    static const cb_app OAUTH_STORELESS = { .name = "oauthless", .oauth_server = true, .storeless = true };
    cb_config c;
    char err[300] = "";
    clear_env();
    clear_proxy_oauth();
    unsetenv("CBASE_PUBLIC_URL");
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    strcpy(c.jwt_secret, "a-unit-test-secret-with-enough-bytes");
    static cb_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = &c;
    ctx.prov = &cb_provider_local;
    ctx.app = &OAUTH;
    c.dev = false;
    T_CHECK(!c.public_url_given);
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "oauth_server") != NULL && strstr(err, "CBASE_PUBLIC_URL") != NULL);
    c.dev = true;                                       // dev mode allows the default URL, so the next rule is the one reached
    ctx.app = &OAUTH_STORELESS;
    err[0] = 0;
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "oauth_server") != NULL && strstr(err, "platform's store") != NULL);
    c.dev = false;
    c.public_url_given = true;                          // given and storeless: still the store rule
    strcpy(c.public_url, "https://oauthless.example");
    err[0] = 0;
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "oauth_server") != NULL && strstr(err, "platform's store") != NULL);
}

// The issuer rule, one table: https, lowercase, host[:port], nothing after.
static void issuer_url_rule(void) {
    static const char *const OK[] = { "https://a.example", "https://a.example:8443", "https://mcp.a.example", "https://127.0.0.1:8443",
                                      "https://[::1]", "https://[::1]:8443", "https://a.example/openloops", "https://a.example:8443/a/b-c_d.e~f",
                                      "https://[::1]:8443/x", "https://a.example/.well-known-x", "https://a.example/..a" };
    static const char *const BAD[] = { "https://a.example/", "http://a.example", "HTTPS://a.example",
                                       "https://u@a.example", "https://", "https://a.example?x", "https://a.example#f", "https://:8443",
                                       "https://a.example:", "https://a.example:80x", "https://a b.example", "https://[::1", "https://[]",
                                       "a.example", "", "ftp://a.example", "https://a.example//", "https://a.example/x/", "https://a.example/a//b",
                                       "https://a.example/a/./b", "https://a.example/a/..", "https://a.example/a b", "https://a.example/a%2Fb",
                                       "https://a.example/a?x", "https://a.example/a#f", "https://a.example/a:b", "https://a.example/a@b",
                                       "https://a.example:8443/", "https://a.example:/x", "https://a.example:80x/y", "https://a.example/\\a" };
    for (size_t i = 0; i < sizeof OK / sizeof OK[0]; i++) T_CHECK(cb_config_issuer_url_ok(OK[i]));
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) {
        if (cb_config_issuer_url_ok(BAD[i])) fprintf(stderr, "accepted: %s\n", BAD[i]);
        T_CHECK(!cb_config_issuer_url_ok(BAD[i]));
    }
    T_CHECK(!cb_config_issuer_url_ok(NULL));
}

// At boot: an oauth_server app outside dev mode refuses a public URL that is not https origin-only, with a sentence;
// dev mode keeps http.
static void oauth_server_boot_needs_https(void) {
    static const cb_app OAUTH = { .name = "oauthy", .oauth_server = true };
    // The accepted cases run the storeless app, which boot refuses on the store rule after the issuer rule: nothing is opened.
    static const cb_app OAUTH_STORELESS = { .name = "oauthless", .oauth_server = true, .storeless = true };
    static const cb_app PLAIN_STORELESS = { .name = "plain", .storeless = true, .account_domain = "x.example" };   // refused on the store, past the issuer rule
    cb_config c;
    char err[400] = "";
    clear_env();
    clear_proxy_oauth();
    unsetenv("CBASE_PUBLIC_URL");
    T_EQ_INT(cb_config_from_env(&c, err, sizeof err), CB_OK);
    strcpy(c.jwt_secret, "a-unit-test-secret-with-enough-bytes");
    static cb_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = &c;
    ctx.prov = &cb_provider_local;
    ctx.app = &OAUTH;
    c.dev = false;
    c.public_url_given = true;
    static const char *const REFUSED[] = { "http://mcp.example.com", "https://mcp.example.com/", "https://mcp.example.com/x/", "https://mcp.example.com/a b", "HTTPS://mcp.example.com" };
    for (size_t i = 0; i < sizeof REFUSED / sizeof REFUSED[0]; i++) {
        strcpy(c.public_url, REFUSED[i]);
        err[0] = 0;
        T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_E_INVALID);
        T_CHECK(strstr(err, "oauth_server") != NULL && strstr(err, "HTTPS") != NULL);
    }
    ctx.app = &OAUTH_STORELESS;
    strcpy(c.public_url, "https://mcp.example.com");
    err[0] = 0;
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_E_INVALID);   // refused on the store rule, so the issuer rule let it by
    T_CHECK(strstr(err, "platform's store") != NULL && strstr(err, "HTTPS") == NULL);
    strcpy(c.public_url, "https://mcp.example.com/openloops");   // a path prefix is let by the same way
    err[0] = 0;
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "platform's store") != NULL && strstr(err, "HTTPS") == NULL);
    c.dev = true;                                       // dev mode keeps http
    strcpy(c.public_url, "http://127.0.0.1:8080");
    err[0] = 0;
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "platform's store") != NULL && strstr(err, "HTTPS") == NULL);
    c.dev = false;
    ctx.app = &PLAIN_STORELESS;                         // an app without oauth_server is not held to it
    strcpy(c.public_url, "http://mcp.example.com");
    err[0] = 0;
    T_EQ_INT(cb_boot(&ctx, err, sizeof err), CB_E_INVALID);
    T_CHECK(strstr(err, "account domain") != NULL && strstr(err, "HTTPS") == NULL);
}

// The public URL's origin is worked out once, when the configuration is loaded, after the app's own
// settings, and kept with it (config.h public_origin): the host's under a path prefix, the default
// port dropped, nothing for a URL that is not http(s).
static int app_public_url(cb_config *c, char *err, size_t cap) {
    (void)err;
    (void)cap;
    if (getenv("CBASE_TEST_APP_URL")) cb_strlcpy(c->public_url, getenv("CBASE_TEST_APP_URL"), sizeof c->public_url);
    return CB_OK;
}
static void public_origin_at_load(void) {
    clear_env();
    static const cb_app APP = { .name = "own-url", .config = app_public_url };
    cb_config c;
    char err[256] = "";
    setenv("CBASE_PUBLIC_URL", "https://us-east-3.example.com/prefix", 1);
    T_EQ_INT(cb_config_load(&c, NULL, err, sizeof err), CB_OK);
    T_EQ_STR(c.public_origin, "https://us-east-3.example.com");
    T_CHECK(cb_config_origin_allowed(&c, "https://us-east-3.example.com"));
    T_CHECK(!cb_config_origin_allowed(&c, "https://evil.example"));
    setenv("CBASE_PUBLIC_URL", "https://us-east-3.example.com:443/prefix", 1);
    T_EQ_INT(cb_config_load(&c, NULL, err, sizeof err), CB_OK);
    T_EQ_STR(c.public_origin, "https://us-east-3.example.com");
    setenv("CBASE_PUBLIC_URL", "http://h.example:8642", 1);
    T_EQ_INT(cb_config_load(&c, NULL, err, sizeof err), CB_OK);
    T_EQ_STR(c.public_origin, "http://h.example:8642");
    // The app's own setting of the public URL comes last, and the origin follows it.
    setenv("CBASE_TEST_APP_URL", "https://app.example/x", 1);
    T_EQ_INT(cb_config_load(&c, &APP, err, sizeof err), CB_OK);
    T_EQ_STR(c.public_origin, "https://app.example");
    unsetenv("CBASE_TEST_APP_URL");
    setenv("CBASE_PUBLIC_URL", "ftp://h.example", 1);
    T_EQ_INT(cb_config_load(&c, NULL, err, sizeof err), CB_OK);
    T_EQ_STR(c.public_origin, "");
    unsetenv("CBASE_PUBLIC_URL");
    clear_env();
}

int main(void) {
    T_RUN(secrets_rule);
    T_RUN(storeless_needs_no_token_secrets);
    T_RUN(lambda_refuses_a_clock_speedup);
    T_RUN(the_apps_settings_follow_the_platforms);
    T_RUN(the_apps_pool_under_the_environment);
    T_RUN(the_apps_slow_pool_under_the_environment);
    T_RUN(the_apps_log_level_under_the_environment);
    T_RUN(proxy_and_oauth_settings);
    T_RUN(oauth_passkeys_setting);
    T_RUN(signup_settings);
    T_RUN(oauth_server_boot_rules);
    T_RUN(issuer_url_rule);
    T_RUN(oauth_server_boot_needs_https);
    T_RUN(secrets_never_shown);
    T_RUN(the_cpu_knob);
    T_RUN(one_instance_per_database);
    T_RUN(serve_close_runs_first);
    T_RUN(public_origin_at_load);
    return T_DONE();
}
