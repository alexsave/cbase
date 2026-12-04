#include "lib_proc.h"

#include "util/clock.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "clock.h"

extern char **environ;

struct tp_pump {
    pthread_t       th;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    char           *log;     // every whole line so far
    size_t          len, cap, seen;   // seen: the offset after the last matched line
    bool            eof;
    int             fd;
    size_t          echo_long;   // bytes of the line being cut, 0 when none is
};

// The longest line echoed whole; a longer one (a child's binary garbage, or
// unit_proc's 4 MB of 'x') is echoed as its first TP_ECHO_MAX bytes and one
// count when it ends, so no child can flood a test's log. Every byte still
// reaches the log tp_wait_line reads.
#define TP_ECHO_MAX 400

static void echo(tp_pump *p, const char *s, size_t n, bool ends) {
    if (p->echo_long == 0 && n <= TP_ECHO_MAX && ends) {
        fprintf(stderr, "  | %.*s", (int)n, s);
        return;
    }
    if (p->echo_long == 0) fprintf(stderr, "  | %.*s ...\n", (int)(n < TP_ECHO_MAX ? n : TP_ECHO_MAX), s);
    p->echo_long += n;
    if (ends) {
        fprintf(stderr, "  | ... (a line of %zu bytes, cut to its first %d)\n", p->echo_long, TP_ECHO_MAX);
        p->echo_long = 0;
    }
}

static void *pump_run(void *arg) {
    tp_pump *p = arg;
    char part[65536];
    size_t n = 0;
    for (;;) {
        struct pollfd pf = { p->fd, POLLIN, 0 };
        if (poll(&pf, 1, 1000) < 0 && errno != EINTR) break;
        ssize_t r = read(p->fd, part + n, sizeof part - n);
        if (r < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        if (r <= 0) break;
        n += (size_t)r;
        char *nl;
        size_t used = 0;
        while ((nl = memchr(part + used, '\n', n - used)) || n == sizeof part) {
            size_t ll = nl ? (size_t)(nl - (part + used)) + 1 : n - used;
            echo(p, part + used, ll, nl != NULL);
            pthread_mutex_lock(&p->mu);
            if (p->len + ll + 1 > p->cap) {
                size_t cap = (p->cap ? p->cap * 2 : 65536) + ll;
                char *q = realloc(p->log, cap);
                if (q) { p->log = q; p->cap = cap; }
            }
            if (p->len + ll + 1 <= p->cap) {
                memcpy(p->log + p->len, part + used, ll);
                p->len += ll;
                p->log[p->len] = 0;
            }
            pthread_cond_broadcast(&p->cv);
            pthread_mutex_unlock(&p->mu);
            used += ll;
            if (!nl) break;
        }
        memmove(part, part + used, n - used);
        n -= used;
    }
    pthread_mutex_lock(&p->mu);
    p->eof = true;
    pthread_cond_broadcast(&p->cv);
    pthread_mutex_unlock(&p->mu);
    return NULL;
}

int tp_gone(int pid, int timeout_ms) {
    int64_t end = cb_mono_ms() + timeout_ms;
    for (;;) {
        if (kill(pid, 0) != 0 && errno == ESRCH) return 1;
#ifdef __linux__
        char path[64], buf[256];
        snprintf(path, sizeof path, "/proc/%d/stat", pid);
        FILE *f = fopen(path, "r");
        if (f) {
            size_t n = fread(buf, 1, sizeof buf - 1, f);
            fclose(f);
            buf[n] = 0;
            const char *rp = strrchr(buf, ')');   // "pid (comm) S ...": the state after the name
            if (rp && rp[1] == ' ' && rp[2] == 'Z') return 1;
        }
#endif
        if (cb_mono_ms() > end) return 0;
        usleep(10000);
    }
}

// ---- temporary directories: one owner -----------------------------------------------------------------------------
// Every test's scratch directory is made here and removed here, at the exit of the process that made it, whatever
// path the test took to that exit: main's return and exit() (a failed check does not stop a test: T_DONE's status is
// main's return). A test never removes one by hand. A process that dies of a signal (a crash, an ASan abort, SIGKILL)
// runs no exit handlers, so its directories stay; that is the one case left, and it leaves the evidence beside the
// crash. Each directory records the pid that made it: a forked child that calls exit() runs the handlers it inherited,
// and must not take its parent's directories (or a server's database) away while the parent still uses them.
typedef struct {
    char  *path;
    pid_t  pid;
} tp_dir;
static pthread_mutex_t g_dirs_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t g_dirs_once = PTHREAD_ONCE_INIT;
static tp_dir *g_dirs;
static size_t g_n_dirs, g_cap_dirs;

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
    (void)st, (void)flag, (void)ftw;
    if (remove(path) != 0 && errno != ENOENT) fprintf(stderr, "could not remove %s: %s\n", path, strerror(errno));
    return 0;
}

void tp_rm_tree(const char *path) {
    // Only a real directory is walked: a root that is a link (or a file) is removed as it is. FTW_PHYS keeps nftw off
    // the links inside the tree, but on macOS it still descends a root that is a link to a directory, and would empty
    // what the link names.
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno != ENOENT) fprintf(stderr, "could not stat %s: %s\n", path, strerror(errno));
        return;
    }
    if (!S_ISDIR(st.st_mode)) {
        if (remove(path) != 0 && errno != ENOENT) fprintf(stderr, "could not remove %s: %s\n", path, strerror(errno));
        return;
    }
    // Depth first and without following links: a link inside the directory is removed, never what it names.
    if (nftw(path, rm_one, 16, FTW_DEPTH | FTW_PHYS) != 0 && errno != ENOENT)
        fprintf(stderr, "could not walk %s: %s\n", path, strerror(errno));
}

static void rm_dirs_at_exit(void) {
    pid_t me = getpid();
    pthread_mutex_lock(&g_dirs_mu);
    for (size_t i = 0; i < g_n_dirs; i++)
        if (g_dirs[i].pid == me) tp_rm_tree(g_dirs[i].path);
    pthread_mutex_unlock(&g_dirs_mu);
}

static void dirs_init(void) { atexit(rm_dirs_at_exit); }

// A fresh directory named <$TMPDIR or /tmp>/<prefix>XXXXXX, registered for removal at this process's exit.
static int temp_dir(const char *prefix, char *out, size_t cap) {
    pthread_once(&g_dirs_once, dirs_init);
    const char *base = getenv("TMPDIR");
    int n = snprintf(out, cap, "%s/%sXXXXXX", base && *base ? base : "/tmp", prefix);
    if (n < 0 || (size_t)n >= cap || !mkdtemp(out)) return -1;
    pthread_mutex_lock(&g_dirs_mu);
    int rc = -1;
    if (g_n_dirs == g_cap_dirs) {
        size_t cap2 = g_cap_dirs ? 2 * g_cap_dirs : 16;
        tp_dir *d = realloc(g_dirs, cap2 * sizeof *d);
        if (d) g_dirs = d, g_cap_dirs = cap2;
    }
    char *copy = g_n_dirs < g_cap_dirs ? strdup(out) : NULL;
    if (copy) {
        g_dirs[g_n_dirs++] = (tp_dir){ copy, getpid() };
        rc = 0;
    }
    pthread_mutex_unlock(&g_dirs_mu);
    if (rc != 0) tp_rm_tree(out);   // not registered, so not kept either
    return rc;
}

int tp_tempdir(char *out, size_t cap) { return temp_dir("cbase-test-", out, cap); }

void tp_scrub_env(void) {
    static char *empty[] = { NULL };
    static char keep[1024];
    const char *base = getenv("TMPDIR");
    bool has = base && *base && strlen(base) < sizeof keep;
    if (has) snprintf(keep, sizeof keep, "%s", base);
    environ = empty;
    if (has) setenv("TMPDIR", keep, 1);
}

// The child runs as <c->dir>/TP_CHILD_NAME, a hard link to argv[0] (a copy
// across file systems), and that path is its argv[0]: see lib_proc.h.
static int private_image(tp_child *c, const char *bin, char *out, size_t cap) {
    snprintf(out, cap, "%s/" TP_CHILD_NAME, c->dir);
    if (link(bin, out) == 0) return 0;
    int in = open(bin, O_RDONLY), rc = -1;
    int to = in >= 0 ? open(out, O_WRONLY | O_CREAT | O_EXCL, 0755) : -1;
    if (to >= 0) {
        char buf[65536];
        ssize_t n;
        rc = 0;
        while (rc == 0 && (n = read(in, buf, sizeof buf)) != 0)
            if (n < 0 || write(to, buf, (size_t)n) != n) rc = -1;
        close(to);
    }
    if (in >= 0) close(in);
    return rc;
}

static int start(tp_child *c, char *const argv[], char *const env[], bool want_out) {
    memset(c, 0, sizeof *c);
    c->out_fd = -1;
    if (temp_dir("tp-", c->dir, sizeof c->dir) != 0) return -1;
    char image[512];
    if (private_image(c, argv[0], image, sizeof image) != 0) {
        fprintf(stderr, "tp_start: cannot place %s at %s: %s\n", argv[0], image, strerror(errno));
        return -1;
    }
    int argc = 0;
    while (argv[argc]) argc++;
    char **cargv = calloc((size_t)argc + 1, sizeof *cargv);
    if (!cargv) return -1;
    cargv[0] = image;
    for (int i = 1; i < argc; i++) cargv[i] = argv[i];
    int p[2], o[2] = { -1, -1 };
    if (pipe(p)) { free(cargv); return -1; }
    if (want_out && pipe(o)) { free(cargv); return -1; }
    pid_t pid = fork();
    if (pid < 0) { free(cargv); return -1; }
    if (pid == 0) {
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        if (want_out) {
            dup2(o[1], 1);
            close(o[0]);
            close(o[1]);
        }
        for (int i = 0; env && env[i]; i++) putenv(env[i]);
        execv(image, cargv);
        fprintf(stderr, "exec %s (as %s): %s\n", argv[0], image, strerror(errno));
        _exit(127);
    }
    free(cargv);
    close(p[1]);
    if (want_out) {
        close(o[1]);
        c->out_fd = o[0];
    }
    fcntl(p[0], F_SETFL, O_NONBLOCK);
    c->pid = pid;
    c->err_fd = p[0];
    c->pump = calloc(1, sizeof *c->pump);
    if (!c->pump) return -1;
    pthread_mutex_init(&c->pump->mu, NULL);
    pthread_cond_init(&c->pump->cv, NULL);
    c->pump->fd = p[0];
    return pthread_create(&c->pump->th, NULL, pump_run, c->pump) == 0 ? 0 : -1;
}

int tp_start(tp_child *c, char *const argv[], char *const env[]) { return start(c, argv, env, false); }

int tp_start_out(tp_child *c, char *const argv[], char *const env[]) { return start(c, argv, env, true); }

int tp_wait_line(tp_child *c, const char *needle, int timeout_ms, char *out, size_t cap) {
    tp_pump *p = c->pump;
    if (!p) return -1;
    int64_t end = cb_mono_ms() + timeout_ms;
    int rc = -1;
    pthread_mutex_lock(&p->mu);
    for (;;) {
        // Whole lines after the last match.
        char *line = p->log ? p->log + p->seen : NULL, *nl;
        while (line && (nl = strchr(line, '\n'))) {
            *nl = 0;
            bool hit = strstr(line, needle) != NULL;
            if (hit && out) snprintf(out, cap, "%s", line);
            *nl = '\n';
            p->seen = (size_t)(nl + 1 - p->log);
            if (hit) { rc = 0; break; }
            line = nl + 1;
        }
        if (rc == 0 || p->eof) break;
        int64_t left = end - cb_mono_ms();
        if (left <= 0) break;
        struct timespec ts;
        host_deadline_after_ms(&ts, left > 100 ? 100 : left);
        pthread_cond_timedwait(&p->cv, &p->mu, &ts);
    }
    pthread_mutex_unlock(&p->mu);
    return rc;
}

int tp_stop(tp_child *c, int sig, int timeout_ms) {
    int status = 0, rc = -1;
    if (c->pid > 0) {
        if (sig) kill(c->pid, sig);
        int64_t end = cb_mono_ms() + timeout_ms;
        for (;;) {
            pid_t w = waitpid(c->pid, &status, WNOHANG);
            if (w == c->pid) { rc = WIFEXITED(status) ? WEXITSTATUS(status) : -1; break; }
            if (cb_mono_ms() > end) { kill(c->pid, SIGKILL); waitpid(c->pid, &status, 0); break; }
            usleep(10000);
        }
        c->pid = 0;
    }
    // The pump reads what is left of its stderr, to the end (a child the
    // caller reaped itself included).
    if (c->pump) {
        pthread_join(c->pump->th, NULL);
        pthread_mutex_destroy(&c->pump->mu);
        pthread_cond_destroy(&c->pump->cv);
        free(c->pump->log);
        free(c->pump);
        c->pump = NULL;
        close(c->err_fd);
    }
    if (c->dir[0]) tp_rm_tree(c->dir);   // now, so a long test does not pile images up; the exit handler also has it
    return rc;
}
