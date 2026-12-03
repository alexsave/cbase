// backup_hook.c - see backup_hook.h.
#include "store/backup_hook.h"

#include "spawn.h"
#include "util/err.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern char **environ;

// The stderr and stdout a hook may write before it is killed: the tail of stderr goes to the log.
#define HOOK_OUT_CAP (1u << 20)

static bool ends_with(const char *s, size_t n, const char *suffix) {
    const size_t m = strlen(suffix);
    return n >= m && memcmp(s + n - m, suffix, m) == 0;
}

// THE RULE, in one place (RUNBOOK.md's backup section lists it): a name that starts with CBASE_ is the
// server's own setting, and a name that ends with _SECRET, _KEY, _TOKEN or _PASSWORD is a credential,
// whoever set it (AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN, STRIPE_SECRET_KEY). Everything else passes
// (PATH, HOME, AWS_PROFILE, AWS_REGION, LANG). Names are compared as they are, in upper case.
static bool withheld_n(const char *name, size_t n) {
    if (n >= 6 && memcmp(name, "CBASE_", 6) == 0) return true;
    static const char *const SUFFIX[] = { "_SECRET", "_KEY", "_TOKEN", "_PASSWORD" };
    for (size_t i = 0; i < sizeof SUFFIX / sizeof SUFFIX[0]; i++)
        if (ends_with(name, n, SUFFIX[i])) return true;
    return false;
}

bool cb_hook_env_withheld(const char *name) { return withheld_n(name, strlen(name)); }

// This process's environment without the withheld names (the array is malloc'd, the strings are environ's).
static char **hook_env(void) {
    size_t n = 0;
    while (environ && environ[n]) n++;
    char **env = calloc(n + 1, sizeof *env);
    if (!env) return NULL;
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        const char *eq = strchr(environ[i], '=');
        const size_t nl = eq ? (size_t)(eq - environ[i]) : strlen(environ[i]);
        if (!withheld_n(environ[i], nl)) env[k++] = environ[i];
    }
    return env;
}

// The last lines of `err` that fit r->tail, whole lines when it was cut.
static void tail_of(const char *err, size_t n, cb_hook_result *r) {
    while (n > 0 && (err[n - 1] == '\n' || err[n - 1] == '\r')) n--;
    size_t from = n > sizeof r->tail - 1 ? n - (sizeof r->tail - 1) : 0;
    if (from > 0) {
        const char *nl = memchr(err + from, '\n', n - from);
        if (nl) from = (size_t)(nl - err) + 1;
    }
    memcpy(r->tail, err + from, n - from);
    r->tail[n - from] = 0;
}

int cb_hook_run(cb_spawner *sp, const char *exe, const char *arg, int timeout_s, cb_hook_result *r) {
    memset(r, 0, sizeof *r);
    r->status = -1;
    char **env = hook_env();
    if (!env) {
        snprintf(r->tail, sizeof r->tail, "could not start: out of memory");
        return CB_E_IO;
    }
    const char *argv[] = { exe, arg, NULL };
    const cb_spawn_opts o = {
        .argv = argv,
        .env = (const char *const *)env,
        .inherit_env = false,
        .out_cap = HOOK_OUT_CAP,
        .err_cap = HOOK_OUT_CAP,
        .timeout_ms = (int64_t)timeout_s * 1000,
    };
    cb_spawn_result sr;
    const int src = cb_spawn_wait(sp, &o, &sr);
    free(env);
    if (src != CB_OK) {
        snprintf(r->tail, sizeof r->tail, "could not start: %s", cb_strerror(src));
        return CB_E_IO;
    }
    int rc = CB_E_IO;
    if (sr.rc != CB_OK) {
        snprintf(r->tail, sizeof r->tail, "could not start: %s", sr.why);
    } else {
        r->timed_out = sr.killed == CB_SPAWN_TIMEOUT;
        tail_of(sr.err ? sr.err : "", sr.err ? sr.err_n : 0, r);
        if (sr.exit_code >= 0) r->status = sr.exit_code;
        if (!r->timed_out && sr.killed == CB_SPAWN_NOT_KILLED && sr.exit_code == 0) rc = CB_OK;
    }
    cb_spawn_result_free(&sr);
    return rc;
}
