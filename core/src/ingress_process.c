// ingress_process.c - the process ingress (ingress_process.h): cbase as a
// long-lived HTTP + WebSocket server, `cbase serve`.
//
// For development, the tests and the browser acceptance run: the same handler
// as the Lambda (handler.h), on the lifted network layer (src/net), with the
// provider's store and push transport (local: SQLite and the in-process hub;
// a Cloud Run provider would run this same ingress with its own). Listens on CBASE_LISTEN
// (config.h CB_LISTEN_DEFAULT). SIGTERM or SIGINT drains: in-flight requests finish,
// WebSockets get 1001, then the process exits 0. The children the app started (spawn.h) are ended
// on the way down (their groups SIGTERMed, then SIGKILLed): none outlives the server.
//
// THE SCHEDULES. Under Lambda, EventBridge Scheduler invokes each of the
// app's schedules (cbase/app.h); serve has
// no scheduler, so a loop timer per schedule submits it to the request pool
// every every_ms (divided by CBASE_CLOCK_SPEEDUP), the store never touched on
// the loop thread. An app's schedule is how it catches a job a start lost.
//
// THE STARTUP LINE (ingress_process.h), on stdout, once, when the socket is bound and listening:
//   cbase: listening 127.0.0.1:<port> http://127.0.0.1:<port>/
// and the log's own, on stderr:
//   ... INFO  serve: listening on 127.0.0.1:<port>
//
// A drain names who asked for it: "serve: SIGTERM from pid 4242 (pkill):
// draining". On a machine where many agents and tests run at once, a server
// that drains in the middle of a test was signalled by somebody, and the pid
// (and the name, while that process is still alive to be named) says who: a
// `pkill -f "build/cbase serve"` meant for one hand-started server reaches
// every server whose command line matches, a smoke's among them.
#include "cbase/app.h"
#include "boot.h"
#include "cbase/provider.h"
#include "config.h"
#include "ctx.h"
#include "ingress_process.h"
#include "net/loop.h"
#include "net/server.h"
#include "signup_cli.h"
#include "spawn.h"
#include "util/clock.h"
#include "util/err.h"
#include "util/log.h"
#include "util/pool.h"
#include "util/affinity.h"

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#include <unistd.h>
#ifdef __APPLE__
#include <libproc.h>
#endif

static int g_sigpipe[2] = { -1, -1 };

// What the handler hands the loop: the signal and who sent it.
typedef struct {
    int   sig;
    pid_t from;   // si_pid: 0 for a signal the kernel or a terminal raised
} sig_note;

static void on_signal(int sig, siginfo_t *info, void *uctx) {
    sig_note n = { sig, info ? info->si_pid : 0 };
    // async-signal-safe, and one write below PIPE_BUF is never split; the loop does the rest
    ssize_t r = write(g_sigpipe[1], &n, sizeof n);
    (void)r;
}

// The sender's name, or "" once it has exited (pkill and kill(1) usually have).
static void sender_name(pid_t pid, char *out, size_t cap) {
    out[0] = 0;
    if (pid <= 0) return;
#ifdef __APPLE__
    if (proc_name(pid, out, (uint32_t)cap) <= 0) out[0] = 0;
#else
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/comm", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) return;
    if (!fgets(out, (int)cap, f)) out[0] = 0;
    fclose(f);
    out[strcspn(out, "\n")] = 0;
#endif
}

static void on_sigpipe_readable(cb_loop *l, int fd, int ev, void *ud) {
    cb_ctx *ctx = ud;
    sig_note n;
    while (read(fd, &n, sizeof n) == (ssize_t)sizeof n) {
        char name[64];
        sender_name(n.from, name, sizeof name);
        const char *sig = n.sig == SIGTERM ? "SIGTERM" : n.sig == SIGINT ? "SIGINT" : "signal";
        if (n.from > 0) CB_INFO("serve", "%s from pid %d (%s): draining", sig, (int)n.from, name[0] ? name : "exited");
        else CB_INFO("serve", "%s: draining", sig);
    }
    cb_server_drain(ctx->server, 10000);
}

// One timer per schedule: the context and which schedule.
typedef struct {
    cb_ctx            *ctx;
    const cb_schedule *s;
} sched_timer;

static void sched_task(void *ud) {
    sched_timer *t = ud;
    t->s->run(t->ctx, cb_now_ms());   // it logs what it did
}

static void on_sched_timer(cb_loop *l, void *ud) {
    sched_timer *t = ud;
    if (t->ctx->store || (t->ctx->app && t->ctx->app->storeless)) cb_pool_submit(t->ctx->req_pool, sched_task, t);
    if (t->s->serve_once) return;
    cb_loop_timer(l, cb_config_scaled_ms(t->ctx->cfg, t->s->every_ms), on_sched_timer, t);
}

// THE START'S CONFIG LOG. Every setting, one line each with secrets redacted (cb_config_each), at
// debug: CBASE_LOG_LEVEL=debug lists them. At info a start says one line of what it runs as, so an
// error or a warning is not buried under forty settings; errors and warnings are as loud as ever.
// smoke_boot's the_default_start_is_quiet holds both.
static void log_config(const char *name, const char *value, bool secret, void *ud) {
    CB_DEBUG("config", "%s=%s", name, value);
}

static void log_config_summary(const cb_config *cfg, const cb_provider *prov, const cb_app *app) {
    const bool storeless = app && app->storeless;
    const char *store = storeless ? "none (storeless app)" : cfg->store[0] ? cfg->store : prov->store ? prov->store : "(none)";
    CB_INFO("config", "app %s, provider %s, store %s, listen %s:%d%s, log %s (CBASE_LOG_LEVEL=debug lists every setting)",
            app && app->name ? app->name : "(unnamed)", prov->name, store, cfg->listen_host, cfg->listen_port,
            cfg->dev ? ", dev mode" : "", cb_log_level_name(cfg->log_level));
}

static int usage(void) {
    fprintf(stderr, "usage: cbase serve      (configuration from CBASE_* environment variables; see README.md)\n"
                    "       cbase invite [n], cbase reset-user <name|id>   (sign-up invites, an account's reset: docs/OAUTH.md)\n");
    return 2;
}

int cb_startup_line(char *out, size_t cap, const char *host, int port) {
    const bool v6 = strchr(host, ':') != NULL;
    const char *url_host = strcmp(host, "0.0.0.0") == 0 ? "127.0.0.1" : strcmp(host, "::") == 0 ? "::1" : host;
    const char *l = v6 ? "[" : "", *r = v6 ? "]" : "";
    int n = snprintf(out, cap, "cbase: listening %s%s%s:%d http://%s%s%s:%d/\n", l, host, r, port, l, url_host, r, port);
    return n < 0 || (size_t)n >= cap ? -1 : n;
}

// The startup line, flushed at once, since a parent reading a pipe would otherwise see it only
// when the buffer fills or the process exits.
static void say_listening(const char *host, int port) {
    char line[CB_STARTUP_LINE_MAX];
    if (cb_startup_line(line, sizeof line, host, port) > 0) fputs(line, stdout);
    fflush(stdout);
}

int cb_process_main(const cb_provider *prov, const cb_app *app, int argc, char **argv) {
    if (cb_signup_cli_is(argc, argv)) return cb_signup_cli(prov, app, argc, argv);   // cbase invite, cbase reset-user
    if (argc != 2 || strcmp(argv[1], "serve") != 0) return usage();
    cb_config cfg;
    char err[512];
    if (cb_config_load(&cfg, app, err, sizeof err) != CB_OK) { fprintf(stderr, "cbase: %s\n", err); return 2; }
    const bool storeless = app && app->storeless;
    if (cb_config_check_serve(&cfg, storeless, err, sizeof err) != CB_OK) { fprintf(stderr, "cbase: %s\n", err); return 2; }
    cb_log_init(cfg.log_level, 0);
    cb_config_each(&cfg, log_config, NULL);
    log_config_summary(&cfg, prov, app);
    if (cfg.jwt_secret_generated && !storeless) CB_WARN("config", "CBASE_JWT_SECRET is unset (CBASE_DEV=1): sessions die when this process does");

    static cb_ctx ctx;
    ctx.cfg = &cfg;
    ctx.prov = prov;
    ctx.app = app;
    signal(SIGPIPE, SIG_IGN);
    // THE SATURATION KNOB (util/affinity.h): this thread takes the background CPU before it starts
    // any other, so every pool worker, the journal's flush thread and the store's checkpointer
    // start there; it takes the loop's CPU (or its own mask back) just before it becomes the loop.
    // Auto (both unset) picks the two CPUs first, and never costs a start: where it cannot pick or
    // pin, it says so once and nothing is pinned. A CPU given by number that cannot be had exits 2.
    const bool cpu_auto = cfg.loop_cpu == CB_CPU_AUTO;   // config.c: both auto or neither
    int loop_cpu = cfg.loop_cpu, bg_cpu = cfg.bg_cpu;
    // Where no thread can be pinned at all (macOS) auto has nothing to do, which is no news: that is
    // said at debug only, so a newcomer's first start shows no line that reads like a warning. Where
    // it could pin and cannot (Linux, one CPU), it is said at info.
    if (cpu_auto && cb_affinity_pick(&loop_cpu, &bg_cpu, err, sizeof err) != CB_OK) {
        if (cb_affinity_supported()) CB_INFO("serve", "CPU knob auto: %s, so nothing is pinned", err);
        else CB_DEBUG("serve", "CPU knob auto: %s, so nothing is pinned", err);
    }
    if (bg_cpu >= 0 && cb_affinity_pin(bg_cpu, err, sizeof err) != CB_OK) {
        if (!cpu_auto) {
            fprintf(stderr, "cbase: CBASE_BG_CPU: %s\n", err);
            return 2;
        }
        CB_WARN("serve", "CPU knob auto: %s, so nothing is pinned", err);
        loop_cpu = bg_cpu = CB_CPU_OFF;
    }
    cb_loop_use_uring(cfg.io_uring);
    ctx.loop = cb_loop_new();
    ctx.req_pool = cb_pool_new(cfg.req_workers, "req");
    ctx.job_pool = cb_pool_new(cfg.job_workers, "job");
    ctx.spawner = ctx.loop ? cb_spawner_new(ctx.loop) : NULL;
    if (!ctx.loop || !ctx.req_pool || !ctx.job_pool || !ctx.spawner) { fprintf(stderr, "cbase: out of memory\n"); return 1; }
    if (prov->serve_prepare && !(app && app->storeless) && prov->serve_prepare(&cfg) != CB_OK) return 1;
    if (cb_boot(&ctx, err, sizeof err) != CB_OK) { CB_ERROR("serve", "%s", err); return 1; }
    // The slow pool, once the routes are known (cb_boot registered them): only when one is slow.
    if (cb_router_has_slow(ctx.router)) {
        ctx.slow_pool = cb_pool_new_bounded(cfg.slow_workers, "slow", cfg.slow_queue);
        if (!ctx.slow_pool) { fprintf(stderr, "cbase: out of memory\n"); return 1; }
        CB_INFO("serve", "slow pool: %d workers, %d queued at most", cfg.slow_workers, cfg.slow_queue);
    }

    cb_server_opts o;
    cb_server_opts_default(&o);
    o.max_body = cfg.max_body;
    o.max_conns = cfg.max_conns;
    o.inline_budget_us = cfg.inline_budget_us;
    // A connection is one fd (a WebSocket is the same fd), plus the store, the
    // listener, the wake channel and the accept reserve (net/server.c): lift the soft limit to what
    // the cap needs when the hard limit allows. When the limit the process really has is still
    // short, the cap becomes that limit less 64, so the cap is what turns connections away
    // (and says so) before the process runs out of fds.
    {
        struct rlimit rl;
        rlim_t want = (rlim_t)o.max_conns + 64;
        rlim_t ceiling = RLIM_INFINITY;   // what the platform gives one process, whatever the limits say
#ifdef __APPLE__
        // macOS takes a soft limit up to the hard one (often "unlimited") and still stops a process
        // at kern.maxfilesperproc, so getrlimit names fds the process never gets.
        int per_proc = 0;
        size_t pl = sizeof per_proc;
        if (sysctlbyname("kern.maxfilesperproc", &per_proc, &pl, NULL, 0) == 0 && per_proc > 0) ceiling = (rlim_t)per_proc;
#endif
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < want) {
            rlim_t to = want < rl.rlim_max ? want : rl.rlim_max;
            rl.rlim_cur = to < ceiling ? to : ceiling;
            setrlimit(RLIMIT_NOFILE, &rl);
        }
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
            rlim_t have = rl.rlim_cur < ceiling ? rl.rlim_cur : ceiling;
            if (have < want) {
                unsigned long long lim = (unsigned long long)have;
                if (lim <= 65) {
                    CB_ERROR("serve", "the fd limit %llu leaves no room for a connection (serve needs more than 65)", lim);
                    return 1;
                }
                int requested = o.max_conns;
                o.max_conns = (int)(lim - 64);
                cfg.max_conns = o.max_conns;
                CB_INFO("serve", "connection cap %d (CBASE_MAX_CONNS %d is above the fd limit %llu less 64)", o.max_conns, requested, lim);
            }
        }
    }
    o.backlog = cfg.listen_backlog;
    ctx.server = cb_server_new(&ctx, &o);
    int port = 0;
    if (!ctx.server || cb_server_listen(ctx.server, cfg.listen_host, cfg.listen_port, &port) != CB_OK) return 1;
    ctx.bound_port = port;

    if (pipe(g_sigpipe) != 0) return 1;
    fcntl(g_sigpipe[0], F_SETFL, O_NONBLOCK);
    fcntl(g_sigpipe[1], F_SETFL, O_NONBLOCK);
    cb_loop_add(ctx.loop, g_sigpipe[0], CB_EV_READ, on_sigpipe_readable, &ctx);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_signal;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    static sched_timer timers[16];
    for (int i = 0; ctx.app && i < ctx.app->n_schedules && i < 16; i++) {
        timers[i] = (sched_timer){ &ctx, &ctx.app->schedules[i] };
        cb_loop_timer(ctx.loop, cb_config_scaled_ms(&cfg, timers[i].s->every_ms), on_sched_timer, &timers[i]);
    }

    if (prov->serve_start) prov->serve_start(&ctx);
    if ((loop_cpu >= 0 || bg_cpu >= 0) && cb_affinity_pin(loop_cpu, err, sizeof err) != CB_OK) {
        if (!cpu_auto) {
            CB_ERROR("serve", "CBASE_LOOP_CPU: %s", err);
            return 2;
        }
        // Picked from this thread's own mask a moment ago, so not expected; the loop stays put.
        CB_WARN("serve", "CPU knob auto: the loop: %s, so it shares CPU %d", err, bg_cpu);
        loop_cpu = bg_cpu;
    }
    if (loop_cpu >= 0 || bg_cpu >= 0) {
        char lc[16] = "any CPU", bc[16] = "any CPU";
        if (loop_cpu >= 0) snprintf(lc, sizeof lc, "CPU %d", loop_cpu);
        if (bg_cpu >= 0) snprintf(bc, sizeof bc, "CPU %d", bg_cpu);
        CB_INFO("serve", "pinned: the loop to %s, every other thread to %s%s", lc, bc, cpu_auto ? " (auto)" : "");
    }
    CB_INFO("serve", "listening on %s:%d (%s)", cfg.listen_host, port, cb_loop_backend(ctx.loop));
    say_listening(cfg.listen_host, port);
    int rc = cb_loop_run(ctx.loop);

    // Down in reverse: no handler may run against a freed connection. The children first: each one
    // still running is ended (its group SIGTERMed, then SIGKILLed), so none outlives the server and a
    // pool thread waiting for one (cb_spawn_wait) is let go before its pool is joined.
    cb_spawner_stop(ctx.spawner);
    cb_pool_free(ctx.slow_pool);
    ctx.slow_pool = NULL;
    cb_pool_free(ctx.req_pool);
    cb_pool_free(ctx.job_pool);
    cb_server_free(ctx.server);
    cb_unboot(&ctx);
    cb_spawner_free(ctx.spawner);
    ctx.spawner = NULL;
    cb_loop_free(ctx.loop);
    CB_INFO("serve", "stopped");
    return rc == CB_OK ? 0 : 1;
}
