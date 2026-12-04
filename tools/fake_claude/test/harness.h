/* Shared by the fake_claude tests: run a program and keep what it printed, find a free port, start the example
 * server and wait for its port, and a check that prints where it failed. Built with -std=c11 and no -D: the
 * feature macros below are the file's own (on Darwin _POSIX_C_SOURCE alone hides INADDR_LOOPBACK). */
#ifndef FC_HARNESS_H
#define FC_HARNESS_H
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
/* Each test program takes some of the helpers below and not others. */
#pragma GCC diagnostic ignored "-Wunused-function"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../fc_http.h"
#include "../../../lib/num_parse.h"

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

#define OUT_MAX 32768

static void msleep(int ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static int free_port(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t n = sizeof a;
    int port = -1;
    if (s >= 0 && bind(s, (struct sockaddr *)&a, sizeof a) == 0 && getsockname(s, (struct sockaddr *)&a, &n) == 0) port = ntohs(a.sin_port);
    if (s >= 0) close(s);
    return port;
}

static bool port_open(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    bool ok = s >= 0 && connect(s, (struct sockaddr *)&a, sizeof a) == 0;
    if (s >= 0) close(s);
    return ok;
}

static bool wait_port(int port, int ms) {
    for (int t = 0; t < ms; t += 50) {
        if (port_open(port)) return true;
        msleep(50);
    }
    return false;
}

/* ---- a program run, its output kept ---- */

typedef struct { pid_t pid; int fd; } run_t;

/* argv is NULL-terminated. stdout and stderr both go to one pipe. */
static bool run_start(run_t *r, char *const argv[]) {
    int p[2];
    if (pipe(p) != 0) return false;
    r->pid = fork();
    if (r->pid < 0) return false;
    if (r->pid == 0) {
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        execv(argv[0], argv);
        _exit(127);
    }
    close(p[1]);
    r->fd = p[0];
    return true;
}

/* Reads to the end, waits, and returns the exit status (-1 for a signal). out is NUL-terminated. */
static int run_finish(run_t *r, char *out, size_t cap) {
    size_t n = 0;
    for (;;) {
        ssize_t k = n + 1 < cap ? read(r->fd, out + n, cap - 1 - n) : read(r->fd, out + n - 1, 0);
        if (k <= 0) break;
        n += (size_t)k;
    }
    out[n] = 0;
    close(r->fd);
    int st = 0;
    waitpid(r->pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* The fake with its arguments: fake --mcp-url URL --user U --password P extra... */
static int run_fake(const char *fake, const char *url, const char *user, const char *password, const char *const *extra, char *out, size_t cap) {
    char *argv[40];
    int n = 0;
    argv[n++] = (char *)fake;
    argv[n++] = "--mcp-url";
    argv[n++] = (char *)url;
    argv[n++] = "--user";
    argv[n++] = (char *)user;
    argv[n++] = "--password";
    argv[n++] = (char *)password;
    for (int i = 0; extra && extra[i] && n < 38; i++) argv[n++] = (char *)extra[i];
    argv[n] = NULL;
    run_t r;
    if (!run_start(&r, argv)) { out[0] = 0; return -2; }
    return run_finish(&r, out, cap);
}

static int count_of(const char *hay, const char *needle) {
    int c = 0;
    for (const char *p = hay; (p = strstr(p, needle)); p += strlen(needle)) c++;
    return c;
}

/* Is the output of a run exactly one FAIL line, the step's, and not a PASS? */
static bool failed_at(const char *out, const char *step) {
    char key[64];
    snprintf(key, sizeof key, "FAIL %s: ", step);
    return count_of(out, "FAIL ") == 1 && strstr(out, key) != NULL && strstr(out, "PASS") == NULL;
}

static bool passed(int rc, const char *out) {
    size_t n = strlen(out);
    return rc == 0 && count_of(out, "FAIL ") == 0 && n >= 5 && strcmp(out + n - 5, "PASS\n") == 0;
}

static void show(const char *what, const char *out) { printf("---- %s\n%s----\n", what, out); }

#endif
