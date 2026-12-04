/* test_prefix_proxy <build/prefix_proxy>: the rule, the headers, and the program's --port-file and SIGTERM.
 * The upstream is a stub of this process that echoes the request line and the forwarding headers it got. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE   /* Darwin hides INADDR_LOOPBACK and strcasestr behind this */
#endif
#include "../prefix_proxy.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { g_fail++; printf("FAIL: " __VA_ARGS__); printf("\n"); } } while (0)

/* ---- the upstream stub: answers 200 with its request head and body as the body ---- */
static int g_lfd, g_uport;
static atomic_int g_ustop;
static pthread_t g_uth;

static void *stub_run(void *arg) {
    (void)arg;
    while (!atomic_load(&g_ustop)) {
        struct pollfd p = { g_lfd, POLLIN, 0 };
        if (poll(&p, 1, 50) <= 0) continue;
        int c = accept(g_lfd, NULL, NULL);
        if (c < 0) continue;
        char in[4096];
        size_t n = 0;
        for (;;) {
            struct pollfd q = { c, POLLIN, 0 };
            if (poll(&q, 1, 2000) <= 0) break;
            ssize_t r = recv(c, in + n, sizeof in - 1 - n, 0);
            if (r <= 0) break;
            n += (size_t)r;
            in[n] = 0;
            char *he = strstr(in, "\r\n\r\n");
            if (he) {
                char *cl = strcasestr(in, "\r\ncontent-length:");
                size_t want = cl && cl < he ? (size_t)strtoul(cl + 17, NULL, 10) : 0;
                if (n >= (size_t)(he - in) + 4 + want) break;
            }
        }
        char out[5000];
        int m = snprintf(out, sizeof out, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s", n, in);
        send(c, out, (size_t)m, MSG_NOSIGNAL);
        close(c);
    }
    return NULL;
}

static int stub_start(void) {
    g_lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t l = sizeof a;
    if (g_lfd < 0 || bind(g_lfd, (struct sockaddr *)&a, sizeof a) || listen(g_lfd, 8) || getsockname(g_lfd, (struct sockaddr *)&a, &l)) return 0;
    g_uport = ntohs(a.sin_port);
    return pthread_create(&g_uth, NULL, stub_run, NULL) == 0;
}

/* One request to 127.0.0.1:port; the whole response in out. Returns the status, or -1. */
static int req(int port, const char *method, const char *target, const char *body, char *out, size_t cap) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof a)) { if (fd >= 0) close(fd); return -1; }
    char msg[8192];
    int m = snprintf(msg, sizeof msg, "%s %s HTTP/1.1\r\nHost: example.test\r\nX-Forwarded-For: 6.6.6.6\r\nContent-Length: %zu\r\n\r\n%s",
                     method, target, body ? strlen(body) : 0, body ? body : "");
    send(fd, msg, (size_t)m, MSG_NOSIGNAL);
    size_t n = 0;
    for (;;) {
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 5000) <= 0) break;
        ssize_t r = recv(fd, out + n, cap - 1 - n, 0);
        if (r <= 0) break;
        n += (size_t)r;
    }
    out[n] = 0;
    close(fd);
    int st = -1;
    if (n > 12 && sscanf(out, "HTTP/1.1 %d", &st) != 1) st = -1;
    return st;
}

/* The request line the upstream saw, "-" when there was none. */
static void upstream_line(const char *resp, char *line, size_t cap) {
    const char *b = strstr(resp, "\r\n\r\n");
    if (!b) { snprintf(line, cap, "-"); return; }
    b += 4;
    size_t n = strcspn(b, "\r");
    snprintf(line, cap, "%.*s", (int)n, b);
}

static int routed_to(pp *p, const char *method, const char *target, const char *want_line, int want_status, const char *what) {
    char out[8192], line[300];
    int st = req(pp_port(p), method, target, NULL, out, sizeof out);
    upstream_line(out, line, sizeof line);
    CHECK(st == want_status, "%s: status %d, want %d", what, st, want_status);
    if (want_line) CHECK(strcmp(line, want_line) == 0, "%s: upstream got \"%s\", want \"%s\"", what, line, want_line);
    return st;
}

static void test_rule(void) {
    pp *p = pp_start("/openloops", g_uport);
    CHECK(p && pp_port(p) > 0, "start");
    if (!p) return;
    char out[8192];
    routed_to(p, "GET", "/openloops/mcp", "GET /mcp HTTP/1.1", 200, "a path under the prefix is stripped");
    routed_to(p, "GET", "/openloops/a/b?x=1&y=2", "GET /a/b?x=1&y=2 HTTP/1.1", 200, "the query string is kept");
    routed_to(p, "GET", "/openloops", "GET / HTTP/1.1", 200, "the bare prefix is the root");
    routed_to(p, "GET", "/openloops?q=7", "GET /?q=7 HTTP/1.1", 200, "the bare prefix keeps its query");
    routed_to(p, "GET", "/openloops/", "GET / HTTP/1.1", 200, "the prefix and a slash is the root");
    routed_to(p, "GET", "/.well-known/oauth-protected-resource/openloops/mcp",
              "GET /.well-known/oauth-protected-resource/openloops/mcp HTTP/1.1", 200, "RFC 9728 path goes unchanged");
    routed_to(p, "GET", "/.well-known/oauth-authorization-server/openloops",
              "GET /.well-known/oauth-authorization-server/openloops HTTP/1.1", 200, "RFC 8414 path goes unchanged");
    int ok = pp_count(p, PP_STRIPPED), un = pp_count(p, PP_UNCHANGED);
    CHECK(ok == 5 && un == 2 && pp_count(p, PP_REFUSED) == 0, "counts: %d stripped, %d unchanged, %d refused", ok, un, pp_count(p, PP_REFUSED));

    const char *refused[] = {
        "/authorize", "/", "/mcp", "/openloopsX", "/openloopsX/mcp", "/openloop/mcp",
        "/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/openloops",
        "/.well-known/oauth-authorization-server/openloops/x",
        "/.well-known/oauth-authorization-server/openloopsX",
        "/.well-known/oauth-protected-resource/other/mcp",
        "/.well-known/oauth-protected-resource/xpenloops/mcp",
        "/.well-known/oauth-authorization-server/xpenloops",
    };
    for (size_t i = 0; i < sizeof refused / sizeof *refused; i++) {
        int st = req(pp_port(p), "GET", refused[i], NULL, out, sizeof out);
        CHECK(st == 404, "%s is refused with 404 (got %d)", refused[i], st);
        CHECK(!strstr(out, "HTTP/1.1 200"), "%s never reached the upstream", refused[i]);
    }
    CHECK(pp_count(p, PP_REFUSED) == (int)(sizeof refused / sizeof *refused), "refused count %d", pp_count(p, PP_REFUSED));
    pp_kind k;
    char e[300];
    CHECK(pp_entry(p, 7, &k, e, sizeof e) && k == PP_REFUSED && strcmp(e, "/authorize") == 0, "entry 7 is the first refusal");
    CHECK(pp_entry(p, 0, &k, e, sizeof e) && k == PP_STRIPPED && strcmp(e, "/openloops/mcp") == 0, "entry 0 is the first routed path");
    CHECK(!pp_entry(p, 500, &k, e, sizeof e), "no entry past the end");

    /* the headers and the body */
    int st = req(pp_port(p), "POST", "/openloops/x", "hello", out, sizeof out);
    const char *b = strstr(out, "\r\n\r\n");
    CHECK(st == 200 && b && strstr(b, "POST /x HTTP/1.1"), "POST goes upstream stripped");
    CHECK(b && strstr(b, "hello"), "the body is forwarded");
    CHECK(b && strcasestr(b, "X-Forwarded-For: 198.51.100.77") && !strstr(b, "6.6.6.6"), "X-Forwarded-For is replaced, not appended");
    CHECK(b && strcasestr(b, "Connection: close"), "Connection: close is set");
    CHECK(b && strcasestr(b, "Host: example.test"), "the client's Host is kept");
    pp_stop(p);
}

static void test_empty_prefix(void) {
    pp *p = pp_start("", g_uport);
    CHECK(p != NULL, "start empty");
    if (!p) return;
    routed_to(p, "GET", "/anything/at/all?z=1", "GET /anything/at/all?z=1 HTTP/1.1", 200, "an empty prefix forwards every path");
    routed_to(p, "GET", "/", "GET / HTTP/1.1", 200, "an empty prefix forwards the root");
    CHECK(pp_count(p, PP_REFUSED) == 0, "an empty prefix refuses nothing");
    pp_stop(p);
}

static void test_late_upstream(void) {
    pp *p = pp_start("/p", 0);
    CHECK(p != NULL, "start with no upstream");
    if (!p) return;
    pp_set_upstream(p, g_uport);
    routed_to(p, "GET", "/p/x", "GET /x HTTP/1.1", 200, "an upstream set after the start is used");
    pp_stop(p);
}

/* A target too long for the proxy is refused whole with 414; one just under the limit still goes upstream. */
static void test_long_target(void) {
    pp *p = pp_start("/p", g_uport);
    CHECK(p != NULL, "start for long targets");
    if (!p) return;
    char t[2100], out[8192];
    memcpy(t, "/p/", 3);
    memset(t + 3, 'a', 2047 - 3);   /* 2047 bytes: the longest that fits */
    t[2047] = 0;
    int st = req(pp_port(p), "GET", t, NULL, out, sizeof out);
    CHECK(st == 200 && strstr(out, "GET /aaa"), "a 2047-byte target goes upstream (status %d)", st);
    memset(t + 3, 'a', 2048 - 3);   /* 2048 bytes: one too many */
    t[2048] = 0;
    st = req(pp_port(p), "GET", t, NULL, out, sizeof out);
    CHECK(st == 414, "a 2048-byte target is refused with 414 (got %d)", st);
    CHECK(!strstr(out, "HTTP/1.1 200"), "a 2048-byte target never reaches the upstream");
    CHECK(pp_count(p, PP_REFUSED) == 1, "the long target is counted refused (%d)", pp_count(p, PP_REFUSED));
    pp_stop(p);
}

/* An upstream that is not listening: the client hears 502, not a silent close. */
static void test_upstream_down(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t l = sizeof a;
    int dead = 0;
    if (fd >= 0 && !bind(fd, (struct sockaddr *)&a, sizeof a) && !getsockname(fd, (struct sockaddr *)&a, &l)) dead = ntohs(a.sin_port);
    if (fd >= 0) close(fd);   /* bound, never listened, closed: nothing answers on it */
    CHECK(dead > 0, "a free port");
    pp *p = pp_start("/p", dead);
    CHECK(p != NULL, "start with a dead upstream");
    if (!p) return;
    char out[8192];
    int st = req(pp_port(p), "GET", "/p/x", NULL, out, sizeof out);
    CHECK(st == 502, "a dead upstream is answered 502 (got %d)", st);
    CHECK(pp_count(p, PP_STRIPPED) == 1, "the request was still routed (%d)", pp_count(p, PP_STRIPPED));
    pp_stop(p);
}

/* ---- the program ---- */
static void test_program(const char *bin) {
    char pf[] = "/tmp/prefix_proxy_test_XXXXXX";
    int fd = mkstemp(pf);
    if (fd < 0) { CHECK(0, "mkstemp"); return; }
    close(fd);
    unlink(pf);
    int errp[2];
    if (pipe(errp)) { CHECK(0, "pipe"); return; }
    char up[16];
    snprintf(up, sizeof up, "%d", g_uport);
    pid_t pid = fork();
    if (pid == 0) {
        dup2(errp[1], 2);
        close(errp[0]);
        close(errp[1]);
        execl(bin, bin, "--upstream", up, "--prefix", "/openloops", "--port-file", pf, (char *)NULL);
        _exit(127);
    }
    close(errp[1]);
    int port = 0;
    for (int i = 0; i < 200 && !port; i++) {
        FILE *f = fopen(pf, "r");
        if (f) {
            if (fscanf(f, "%d", &port) != 1) port = 0;
            fclose(f);
        }
        if (!port) usleep(25000);
    }
    CHECK(port > 0, "--port-file holds the bound port");
    char out[8192], line[300];
    if (port > 0) {
        int st = req(port, "GET", "/openloops/hi?a=b", NULL, out, sizeof out);
        upstream_line(out, line, sizeof line);
        CHECK(st == 200 && strcmp(line, "GET /hi?a=b HTTP/1.1") == 0, "the program routes (status %d, \"%s\")", st, line);
        st = req(port, "GET", "/elsewhere", NULL, out, sizeof out);
        CHECK(st == 404, "the program refuses (status %d)", st);
    }
    kill(pid, SIGTERM);
    int status = 0, done = 0;
    for (int i = 0; i < 200 && !done; i++) {
        if (waitpid(pid, &status, WNOHANG) == pid) done = 1;
        else usleep(25000);
    }
    if (!done) { kill(pid, SIGKILL); waitpid(pid, &status, 0); }
    CHECK(done && WIFEXITED(status) && WEXITSTATUS(status) == 0, "SIGTERM ends the program with exit 0 (done %d, status %d)", done, status);
    char log[2048];
    ssize_t n = read(errp[0], log, sizeof log - 1);
    log[n > 0 ? n : 0] = 0;
    close(errp[0]);
    CHECK(strstr(log, "routed /openloops/hi?a=b\n"), "stderr has a routed line");
    CHECK(strstr(log, "refused /elsewhere\n"), "stderr has a refused line");
    unlink(pf);
    /* a bad command line is a usage error */
    pid = fork();
    if (pid == 0) {
        int nul = open("/dev/null", O_WRONLY);
        dup2(nul, 2);
        execl(bin, bin, "--prefix", "/x", (char *)NULL);
        _exit(127);
    }
    done = 0;
    for (int i = 0; i < 200 && !done; i++) {
        if (waitpid(pid, &status, WNOHANG) == pid) done = 1;
        else usleep(25000);
    }
    if (!done) { kill(pid, SIGKILL); waitpid(pid, &status, 0); }
    CHECK(done && WIFEXITED(status) && WEXITSTATUS(status) == 2, "no --upstream is a usage error (status %d)", status);
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: test_prefix_proxy <build/prefix_proxy>\n"); return 2; }
    if (!stub_start()) { printf("FAIL: stub\n"); return 1; }
    test_rule();
    test_empty_prefix();
    test_late_upstream();
    test_long_target();
    test_upstream_down();
    test_program(argv[1]);
    atomic_store(&g_ustop, 1);
    pthread_join(g_uth, NULL);
    close(g_lfd);
    printf(g_fail ? "FAIL: %d\n" : "ok: prefix_proxy\n", g_fail);
    return g_fail ? 1 : 0;
}
