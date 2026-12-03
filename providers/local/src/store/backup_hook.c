// backup_hook.c - see backup_hook.h.
#include "store/backup_hook.h"
#include "store/libc_spawn.h"

#include "util/clock.h"
#include "util/err.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static bool ends_with(const char *s, const char *suffix) {
    const size_t n = strlen(s), m = strlen(suffix);
    return n >= m && strcmp(s + n - m, suffix) == 0;
}

bool cb_hook_env_withheld(const char *name) {
    if (strncmp(name, "CBASE_", 6) != 0) return false;
    static const char *const SUFFIX[] = { "_SECRET", "_KEY", "_TOKEN", "_PASSWORD" };
    for (size_t i = 0; i < sizeof SUFFIX / sizeof SUFFIX[0]; i++)
        if (ends_with(name, SUFFIX[i])) return true;
    return false;
}

// This process's environment without the withheld names (the array is malloc'd, the strings are environ's).
static char **hook_env(void) {
    size_t n = 0;
    while (environ && environ[n]) n++;
    char **env = calloc(n + 1, sizeof *env);
    if (!env) return NULL;
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        const char *eq = strchr(environ[i], '=');
        char name[256];
        const size_t nl = eq ? (size_t)(eq - environ[i]) : strlen(environ[i]);
        if (nl >= sizeof name) continue;
        memcpy(name, environ[i], nl);
        name[nl] = 0;
        if (!cb_hook_env_withheld(name)) env[k++] = environ[i];
    }
    return env;
}

// The last bytes read, at most `cap` of them.
typedef struct {
    char   buf[2048];
    size_t n;
} tail_buf;

static void tail_add(tail_buf *t, const char *p, size_t n) {
    if (n >= sizeof t->buf) {
        p += n - sizeof t->buf;
        n = sizeof t->buf;
    }
    if (t->n + n > sizeof t->buf) {
        const size_t drop = t->n + n - sizeof t->buf;
        memmove(t->buf, t->buf + drop, t->n - drop);
        t->n -= drop;
    }
    memcpy(t->buf + t->n, p, n);
    t->n += n;
}

// The last lines that fit r->tail, whole lines when the buffer was cut.
static void tail_finish(const tail_buf *t, cb_hook_result *r) {
    size_t n = t->n;
    while (n > 0 && (t->buf[n - 1] == '\n' || t->buf[n - 1] == '\r')) n--;
    size_t from = n > sizeof r->tail - 1 ? n - (sizeof r->tail - 1) : 0;
    if (from > 0) {
        const char *nl = memchr(t->buf + from, '\n', n - from);
        if (nl) from = (size_t)(nl - t->buf) + 1;
    }
    memcpy(r->tail, t->buf + from, n - from);
    r->tail[n - from] = 0;
}

static void drain(int fd, tail_buf *t) {
    char buf[1024];
    for (;;) {
        ssize_t r = read(fd, buf, sizeof buf);
        if (r > 0) tail_add(t, buf, (size_t)r);
        else if (r < 0 && errno == EINTR) continue;
        else return;
    }
}

int cb_hook_run(const char *exe, const char *arg, int timeout_s, cb_hook_result *r) {
    memset(r, 0, sizeof *r);
    r->status = -1;
    int p[2];
    // pipe(2) and FD_CLOEXEC, not pipe2 (macOS has none): the ends close on exec except the one dup2 gives fd 2.
    if (pipe(p) != 0) return CB_E_IO;
    for (int i = 0; i < 2; i++) (void)fcntl(p[i], F_SETFD, FD_CLOEXEC);
    char **env = hook_env();
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t at;
    posix_spawn_file_actions_init(&fa);
    posix_spawnattr_init(&at);
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_adddup2(&fa, p[1], 2);
    // Its own process group (so a timeout kills what it started too), the default signal dispositions
    // and an empty mask (the server ignores SIGPIPE and its job threads block signals; the hook should not).
    sigset_t none, dfl;
    sigemptyset(&none);
    sigemptyset(&dfl);
    sigaddset(&dfl, SIGPIPE);
    sigaddset(&dfl, SIGINT);
    sigaddset(&dfl, SIGTERM);
    sigaddset(&dfl, SIGHUP);
    posix_spawnattr_setsigmask(&at, &none);
    posix_spawnattr_setsigdefault(&at, &dfl);
    posix_spawnattr_setpgroup(&at, 0);
    posix_spawnattr_setflags(&at, POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    char *argv[] = { (char *)exe, (char *)arg, NULL };
    pid_t pid = 0;
    const int sp = env ? posix_spawn(&pid, exe, &fa, &at, argv, env) : ENOMEM;
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&at);
    free(env);
    close(p[1]);
    if (sp != 0) {
        close(p[0]);
        snprintf(r->tail, sizeof r->tail, "could not start: %s", strerror(sp));
        return CB_E_IO;
    }
    (void)fcntl(p[0], F_SETFL, O_NONBLOCK);
    tail_buf t = { .n = 0 };
    const int64_t deadline = cb_mono_ms() + (int64_t)timeout_s * 1000;
    bool open_pipe = true, exited = false;
    int st = 0;
    for (;;) {
        const int64_t left = deadline - cb_mono_ms();
        if (left <= 0) break;
        if (open_pipe) {
            struct pollfd pf = { .fd = p[0], .events = POLLIN };
            (void)poll(&pf, 1, left < 100 ? (int)left : 100);
            if (pf.revents & (POLLIN | POLLHUP)) {
                char buf[1024];
                ssize_t n = read(p[0], buf, sizeof buf);
                if (n > 0) tail_add(&t, buf, (size_t)n);
                else if (n == 0) open_pipe = false;
            }
        } else {
            usleep(20000);
        }
        const pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) {
            exited = true;
            break;
        }
    }
    if (!exited) {
        r->timed_out = true;
        (void)kill(-pid, SIGKILL);   // the group: the hook and what it started
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    }
    drain(p[0], &t);
    close(p[0]);
    tail_finish(&t, r);
    if (r->timed_out) return CB_E_IO;
    if (WIFEXITED(st)) r->status = WEXITSTATUS(st);
    return r->status == 0 ? CB_OK : CB_E_IO;
}
