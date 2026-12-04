/* test_trip: fake_claude against the real example MCP server (example/mcp_todo's cbase serve), over loopback.
 *
 *   test_trip <build/fake_claude> <example/mcp_todo/build/cbase>
 *
 * Two servers, each reached through a proxy of this process: one at the root of its origin (the proxy forwards every
 * path), and one behind a path prefix (/openloops) whose proxy strips it, forwards the two RFC well-known paths
 * unchanged and answers 404 to everything else (docs/OAUTH.md 4.1), so a URL of the flow that leaves the prefix is a
 * failure of the fake and not a pass. Every port is bound to port 0 by its owner (the proxy here, the server in its
 * own process) and read back, so none is chosen before it is bound. The whole trip runs on both at
 * once (it holds a 10 s wait for the refresh rotation), then the negative cases and the option handling.
 *
 *   (1) the whole trip on the root server: PASS, each tool call printed, the spent refresh token refused, the revoke held
 *   (2) the whole trip behind the prefix: PASS, with the inserted well-known URLs and a form action under the prefix;
 *       the proxy saw only paths it routes
 *   (3) a wrong password: FAIL login, naming the page's error
 *   (4) consent deny: the redirect carries error=access_denied (reported), then FAIL consent
 *   (5) the seed: the same seed draws the same state, another seed another
 *   (6) --steps: discovery alone passes and does nothing after it; a step that needs an earlier one says so
 *   (7) a host that is not loopback is refused before any socket; an unknown step is a usage error */
#define _POSIX_C_SOURCE 200809L
#include "harness.h"

#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>

#define OWNER "owner"
#define PASSWORD "correct-horse-battery-staple"
#define SECRET "fake-claude-test-secret-fake-claude-test"
#define PREFIX "/openloops"

static char g_dir[128];

/* ---- the prefix proxy ---- */

/* Each server is reached through one of these. Its listening socket is bound to port 0 here, in this process, and the
 * port read back, so the public URL of the server is known with nothing between the choice of a port and its use (a
 * port found free and bound later by someone else is a race). The server behind it listens on port 0 too and reports
 * its own port. An empty prefix forwards every path unchanged. */
typedef struct {
    int lfd, port;
    atomic_int upstream;
    const char *prefix;
    atomic_int stop;
    pthread_t th;
    atomic_int stripped, unchanged, refused;
} proxy;

static proxy PA, PB;

static bool px_read(int fd, fc_buf *in, size_t *head_len, size_t *body_len) {
    for (;;) {
        char *he = in->p ? strstr(in->p, "\r\n\r\n") : NULL;
        if (he) {
            *head_len = (size_t)(he - in->p) + 4;
            *body_len = 0;
            for (char *l = strstr(in->p, "\r\n"); l && l < he; l = strstr(l + 2, "\r\n"))
                if (strncasecmp(l + 2, "content-length:", 15) == 0) {
                    const char *v = l + 2 + 15;
                    while (*v == ' ') v++;
                    int64_t cl = 0;
                    if (num_parse_i64(v, strspn(v, "0123456789"), 0, 1 << 20, &cl)) *body_len = (size_t)cl;
                }
            if (in->len >= *head_len + *body_len) return true;
        }
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 10000) <= 0) return false;
        char tmp[4096];
        ssize_t n = recv(fd, tmp, sizeof tmp, 0);
        if (n <= 0) return false;
        fc_buf_add(in, tmp, (size_t)n);
    }
}

static void px_send(int fd, const char *p, size_t n) {
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w <= 0) return;
        p += w;
        n -= (size_t)w;
    }
}

/* The path the upstream gets for a client's target, or NULL for a 404 here. */
static const char *px_route(proxy *px, const char *target, char *up, size_t cap) {
    const char *q = strchr(target, '?');
    size_t pl = q ? (size_t)(q - target) : strlen(target);
    if (!px->prefix[0]) {
        atomic_fetch_add(&px->unchanged, 1);
        return target;
    }
    size_t plen = strlen(px->prefix);
    static const char WK_PRM[] = "/.well-known/oauth-protected-resource" PREFIX "/";
    static const char WK_AS[] = "/.well-known/oauth-authorization-server" PREFIX;
    if (pl >= plen && strncmp(target, px->prefix, plen) == 0 && (pl == plen || target[plen] == '/')) {
        snprintf(up, cap, "%s%s", pl == plen ? "/" : target + plen, pl == plen && q ? q : "");
        atomic_fetch_add(&px->stripped, 1);
        return up;
    }
    if ((pl > sizeof WK_PRM - 1 && strncmp(target, WK_PRM, sizeof WK_PRM - 1) == 0) || (pl == sizeof WK_AS - 1 && strncmp(target, WK_AS, pl) == 0)) {
        atomic_fetch_add(&px->unchanged, 1);
        return target;
    }
    return NULL;
}

static void px_serve(proxy *px, int cfd) {
    fc_buf in = { 0 };
    size_t hl = 0, bl = 0;
    char method[16], target[2048], up[2100];
    if (px_read(cfd, &in, &hl, &bl)) {
        const char *sp1 = strchr(in.p, ' ');
        const char *sp2 = sp1 ? strchr(sp1 + 1, ' ') : NULL;
        if (sp1 && sp2 && (size_t)(sp1 - in.p) < sizeof method && (size_t)(sp2 - sp1 - 1) < sizeof target) {
            memcpy(method, in.p, (size_t)(sp1 - in.p));
            method[sp1 - in.p] = 0;
            memcpy(target, sp1 + 1, (size_t)(sp2 - sp1 - 1));
            target[sp2 - sp1 - 1] = 0;
            const char *fwd = px_route(px, target, up, sizeof up);
            if (!fwd) {
                atomic_fetch_add(&px->refused, 1);
                static const char NF[] = "HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\nConnection: close\r\n\r\nnot found\n";
                px_send(cfd, NF, sizeof NF - 1);
            } else {
                char url[2300];
                snprintf(url, sizeof url, "http://127.0.0.1:%d%s", atomic_load(&px->upstream), fwd);
                char *hdrs[32];
                int nh = 0;
                char *line = strstr(in.p, "\r\n") + 2;
                char *end = in.p + hl - 2;
                while (line < end && nh < 28) {
                    char *e = strstr(line, "\r\n");
                    *e = 0;
                    if (strncasecmp(line, "host:", 5) && strncasecmp(line, "content-length:", 15) && strncasecmp(line, "connection:", 11) &&
                        strncasecmp(line, "x-forwarded-for:", 16))
                        hdrs[nh++] = line;
                    line = e + 2;
                }
                hdrs[nh++] = "X-Forwarded-For: 198.51.100.77";
                hdrs[nh] = NULL;
                fc_resp r;
                char err[200];
                if (fc_http(method, url, (const char *const *)hdrs, bl ? in.p + hl : NULL, bl, 15000, &r, err, sizeof err)) {
                    fc_buf out = { 0 };
                    fc_buf_addf(&out, "HTTP/1.1 %d X\r\n", r.status);
                    for (const char *l = r.head.p; l && *l;) {
                        const char *e = strstr(l, "\r\n");
                        size_t n = e ? (size_t)(e - l) : strlen(l);
                        if (strncasecmp(l, "content-length:", 15) && strncasecmp(l, "transfer-encoding:", 18) && strncasecmp(l, "connection:", 11))
                            fc_buf_addf(&out, "%.*s\r\n", (int)n, l);
                        if (!e) break;
                        l = e + 2;
                    }
                    fc_buf_addf(&out, "Content-Length: %zu\r\nConnection: close\r\n\r\n", r.body.len);
                    fc_buf_add(&out, r.body.p, r.body.len);
                    px_send(cfd, out.p, out.len);
                    fc_buf_free(&out);
                    fc_resp_free(&r);
                }
            }
        }
    }
    fc_buf_free(&in);
    close(cfd);
}

static void *px_run(void *arg) {
    proxy *px = arg;
    while (!atomic_load(&px->stop)) {
        struct pollfd p = { px->lfd, POLLIN, 0 };
        if (poll(&p, 1, 100) <= 0) continue;
        int c = accept(px->lfd, NULL, NULL);
        if (c >= 0) px_serve(px, c);
    }
    return NULL;
}

static bool px_start(proxy *px, const char *prefix) {
    px->prefix = prefix;
    px->lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t n = sizeof a;
    if (px->lfd < 0 || bind(px->lfd, (struct sockaddr *)&a, sizeof a) != 0 || listen(px->lfd, 16) != 0 || getsockname(px->lfd, (struct sockaddr *)&a, &n) != 0)
        return false;
    px->port = ntohs(a.sin_port);
    return pthread_create(&px->th, NULL, px_run, px) == 0;
}

/* ---- the servers ---- */

typedef struct { pid_t pid; int port; char url[96]; } server;

/* The port a server reports in its startup line ("cbase: listening 127.0.0.1:PORT http://..."), in its log; 0 until it has. */
static int logged_port(const char *log) {
    FILE *f = fopen(log, "r");
    if (!f) return 0;
    char text[4096];
    size_t n = fread(text, 1, sizeof text - 1, f);
    fclose(f);
    text[n] = 0;
    static const char KEY[] = "cbase: listening 127.0.0.1:";
    const char *p = strstr(text, KEY);
    int64_t port = 0;
    if (!p || !memchr(p, ' ', strlen(p))) return 0;
    p += sizeof KEY - 1;
    size_t dn = strspn(p, "0123456789");
    return dn && p[dn] == ' ' && num_parse_i64(p, dn, 1, 65535, &port) ? (int)port : 0;
}

/* `cbase serve` of the example, listening on a port of its own choosing (it binds port 0 and says which in its log),
 * answering as public_url; a database of its own in g_dir. */
static bool server_start(server *s, const char *bin, const char *name, const char *public_url, const char *trusted) {
    char pub_e[160], db_e[300], trust_e[64];
    snprintf(pub_e, sizeof pub_e, "CBASE_PUBLIC_URL=%s", public_url);
    snprintf(db_e, sizeof db_e, "CBASE_DB=%s/%s.sqlite", g_dir, name);
    snprintf(trust_e, sizeof trust_e, "CBASE_TRUSTED_PROXIES=%s", trusted);
    char log[300];
    snprintf(log, sizeof log, "%s/%s.log", g_dir, name);
    char *env[] = { "CBASE_DEV=1", "CBASE_LISTEN=127.0.0.1:0", pub_e, db_e, "CBASE_JWT_SECRET=" SECRET, "CBASE_OAUTH_REGISTER_BURST=100", "CBASE_LOG_LEVEL=info", trust_e, NULL };
    if (!trusted[0]) env[7] = NULL;
    s->port = 0;
    s->pid = fork();
    if (s->pid == 0) {
        int fd = open(log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); }
        char *argv[] = { (char *)bin, "serve", NULL };
        execve(bin, argv, env);
        _exit(127);
    }
    for (int t = 0; s->pid > 0 && t < 20000 && !s->port; t += 50) {
        s->port = logged_port(log);
        if (!s->port) msleep(50);
    }
    return s->port > 0 && wait_port(s->port, 20000);
}

static void server_stop(server *s) {
    if (s->pid > 0) {
        kill(s->pid, SIGTERM);
        waitpid(s->pid, NULL, 0);
    }
}

/* The account the connector signs in as: the platform's own wire (client/include/cbase/auth_wire.h), a signup. */
static bool make_owner(int port) {
    unsigned char b[128];
    size_t n = 0;
    b[n++] = 1;
    b[n++] = 1;
    b[n++] = (unsigned char)strlen(OWNER);
    memcpy(b + n, OWNER, strlen(OWNER)); n += strlen(OWNER);
    b[n++] = (unsigned char)strlen(PASSWORD);
    memcpy(b + n, PASSWORD, strlen(PASSWORD)); n += strlen(PASSWORD);
    char url[96], err[200];
    snprintf(url, sizeof url, "http://127.0.0.1:%d/v1/auth/signup", port);
    const char *hdr[] = { "Content-Type: application/octet-stream", NULL };
    fc_resp r;
    bool ok = fc_http("POST", url, hdr, b, n, 10000, &r, err, sizeof err) && r.status == 200;
    if (ok) fc_resp_free(&r);
    return ok;
}

/* "state XXXX," of the authorize line. */
static bool state_of(const char *out, char *st, size_t cap) {
    const char *p = strstr(out, "ok authorize: state ");
    if (!p) return false;
    p += strlen("ok authorize: state ");
    size_t n = strcspn(p, ",");
    if (n + 1 > cap) return false;
    memcpy(st, p, n);
    st[n] = 0;
    return true;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: test_trip <fake_claude> <example server>\n");
        return 2;
    }
    const char *fake = argv[1], *bin = argv[2];
    snprintf(g_dir, sizeof g_dir, "/tmp/fake_claude_trip_XXXXXX");
    if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 2; }

    server a, b;
    char url_a[96], pub_b[96], mcp_a[128], mcp_b[128];
    if (!px_start(&PA, "") || !px_start(&PB, PREFIX)) { printf("FAIL: a proxy did not start\n"); return 1; }
    int pb = PB.port;
    snprintf(url_a, sizeof url_a, "http://127.0.0.1:%d", PA.port);
    snprintf(pub_b, sizeof pub_b, "http://127.0.0.1:%d" PREFIX, PB.port);
    snprintf(mcp_a, sizeof mcp_a, "%s/mcp", url_a);
    snprintf(mcp_b, sizeof mcp_b, "%s/mcp", pub_b);
    if (!server_start(&a, bin, "root", url_a, "") || !make_owner(a.port)) { printf("FAIL: the root server did not start (%s/root.log)\n", g_dir); return 1; }
    atomic_store(&PA.upstream, a.port);
    if (!server_start(&b, bin, "prefix", pub_b, "127.0.0.1") || !make_owner(b.port)) {
        printf("FAIL: the prefixed server did not start (%s/prefix.log)\n", g_dir);
        server_stop(&a);
        return 1;
    }
    atomic_store(&PB.upstream, b.port);

    /* (1) and (2) together: each holds the 10 s rotation wait. */
    char *full_a[] = { "build/none", "--mcp-url", mcp_a, "--user", OWNER, "--password", PASSWORD, "--call", "add_todo", "{\"text\":\"from the fake\"}",
                       "--call", "list_todos", "{}", NULL };
    char *full_b[] = { "build/none", "--mcp-url", mcp_b, "--user", OWNER, "--password", PASSWORD, "--call", "add_todo", "{\"text\":\"from the fake\"}",
                       "--call", "list_todos", "{}", NULL };
    full_a[0] = full_b[0] = (char *)fake;
    run_t ra, rb;
    static char out_a[OUT_MAX], out_b[OUT_MAX], out[OUT_MAX];
    bool started = run_start(&ra, full_a) && run_start(&rb, full_b);
    CHECK(started, "the two full runs started");
    int rca = run_finish(&ra, out_a, sizeof out_a);
    int rcb = run_finish(&rb, out_b, sizeof out_b);

    if (!passed(rca, out_a)) show("(1) root", out_a);
    CHECK(passed(rca, out_a), "(1) the whole trip on the root server passes (exit %d)", rca);
    char want[300];
    snprintf(want, sizeof want, "ok challenge: 401, resource_metadata %s/.well-known/oauth-protected-resource/mcp, scope mcp", url_a);
    CHECK(strstr(out_a, want), "(1) the challenge names the resource metadata");
    snprintf(want, sizeof want, "ok asmeta: %s/.well-known/oauth-authorization-server,", url_a);
    CHECK(strstr(out_a, want), "(1) the server metadata is read at the RFC 8414 location");
    CHECK(strstr(out_a, "ok mcp: call add_todo: added"), "(1) add_todo is called and its result printed");
    CHECK(strstr(out_a, "ok mcp: call list_todos: 1. from the fake"), "(1) list_todos shows the item");
    CHECK(strstr(out_a, "ok mcp: tools/list: add_todo, list_todos"), "(1) tools/list is printed");
    CHECK(strstr(out_a, "ok refresh: the spent refresh token is refused (invalid_grant)"), "(1) the spent refresh token is refused");
    CHECK(strstr(out_a, "ok revoke: 200, and a refresh with the revoked token is refused (invalid_grant)"), "(1) a revoked refresh token is refused");
    CHECK(strstr(out_a, "ok revoke: the access token is refused (401) at the MCP endpoint"), "(1) a revoked access token is refused");

    if (!passed(rcb, out_b)) show("(2) prefix", out_b);
    CHECK(passed(rcb, out_b), "(2) the whole trip behind the prefix passes (exit %d)", rcb);
    snprintf(want, sizeof want, "resource_metadata http://127.0.0.1:%d/.well-known/oauth-protected-resource" PREFIX "/mcp,", pb);
    CHECK(strstr(out_b, want), "(2) the challenge's URL has the well-known segment inserted before the prefix");
    snprintf(want, sizeof want, "ok asmeta: http://127.0.0.1:%d/.well-known/oauth-authorization-server" PREFIX ",", pb);
    CHECK(strstr(out_b, want), "(2) the server metadata is read at the inserted location, not by the fallback");
    snprintf(want, sizeof want, "form action %s/authorize", pub_b);
    CHECK(strstr(out_b, want), "(2) the form action stays under the prefix");
    CHECK(atomic_load(&PB.refused) == 0, "(2) the proxy refused %d paths (a URL left the prefix)", atomic_load(&PB.refused));
    CHECK(atomic_load(&PB.stripped) > 6 && atomic_load(&PB.unchanged) >= 2, "(2) the proxy routed the flow (%d stripped, %d unchanged)",
          atomic_load(&PB.stripped), atomic_load(&PB.unchanged));

    /* (3) a wrong password */
    const char *cx3[] = { "--steps", "1-6", NULL };
    int rc = run_fake(fake, mcp_a, OWNER, "not-the-password", cx3, out, sizeof out);
    CHECK(rc == 1 && failed_at(out, "login"), "(3) a wrong password fails at login (exit %d)", rc);
    CHECK(strstr(out, "Wrong username or password"), "(3) the page's error text is reported");
    CHECK(!strstr(out, "ok login"), "(3) the run did not go on as signed in");
    if (!(rc == 1 && failed_at(out, "login"))) show("(3)", out);

    /* (4) consent deny */
    const char *cx4[] = { "--consent", "deny", NULL };
    rc = run_fake(fake, mcp_a, OWNER, PASSWORD, cx4, out, sizeof out);
    CHECK(rc == 1 && failed_at(out, "consent"), "(4) a denial fails at consent (exit %d)", rc);
    CHECK(strstr(out, "ok consent: Deny came back as error=access_denied with the same state"), "(4) the denial's redirect is reported");
    if (!(rc == 1 && failed_at(out, "consent"))) show("(4)", out);

    /* (5) the seed */
    const char *cx5a[] = { "--steps", "1-5", "--seed", "alpha", NULL }, *cx5b[] = { "--steps", "1-5", "--seed", "beta", NULL };
    char s1[64] = "", s2[64] = "", s3[64] = "";
    rc = run_fake(fake, mcp_a, OWNER, PASSWORD, cx5a, out, sizeof out);
    CHECK(rc == 0 && state_of(out, s1, sizeof s1), "(5) a run to the authorize step prints its state (exit %d)", rc);
    rc = run_fake(fake, mcp_a, OWNER, PASSWORD, cx5a, out, sizeof out);
    CHECK(rc == 0 && state_of(out, s2, sizeof s2) && strcmp(s1, s2) == 0, "(5) the same seed draws the same state (%s, %s)", s1, s2);
    rc = run_fake(fake, mcp_a, OWNER, PASSWORD, cx5b, out, sizeof out);
    CHECK(rc == 0 && state_of(out, s3, sizeof s3) && strcmp(s1, s3) != 0, "(5) another seed draws another state (%s, %s)", s1, s3);
    CHECK(strlen(s1) == 22, "(5) the state is 22 characters");

    /* (6) --steps */
    const char *cx6a[] = { "--steps", "challenge,resource,asmeta", NULL };
    rc = run_fake(fake, mcp_a, OWNER, PASSWORD, cx6a, out, sizeof out);
    CHECK(passed(rc, out) && !strstr(out, "ok register") && strstr(out, "ok asmeta"), "(6) discovery alone passes and stops there (exit %d)", rc);
    const char *cx6b[] = { "--steps", "login", NULL };
    rc = run_fake(fake, mcp_a, OWNER, PASSWORD, cx6b, out, sizeof out);
    CHECK(rc == 1 && failed_at(out, "login"), "(6) login with no authorize before it says so (exit %d)", rc);
    const char *cx6c[] = { "--steps", "3", NULL };
    rc = run_fake(fake, mcp_a, OWNER, PASSWORD, cx6c, out, sizeof out);
    CHECK(rc == 1 && failed_at(out, "asmeta"), "(6) a step that needs another's result fails by name (exit %d)", rc);

    /* (7) usage */
    rc = run_fake(fake, "http://example.com/mcp", OWNER, PASSWORD, NULL, out, sizeof out);
    CHECK(rc == 2 && strstr(out, "not loopback"), "(7) a host that is not loopback is refused (exit %d)", rc);
    rc = run_fake(fake, "https://127.0.0.1:1/mcp", OWNER, PASSWORD, NULL, out, sizeof out);
    CHECK(rc == 2 && strstr(out, "only http://"), "(7) https is out of scope (exit %d)", rc);
    const char *cx7[] = { "--steps", "nonsense", NULL };
    rc = run_fake(fake, mcp_a, OWNER, PASSWORD, cx7, out, sizeof out);
    CHECK(rc == 2, "(7) an unknown step is a usage error (exit %d)", rc);
    const char *cx7b[] = { "--call", "add_todo", "[1]", NULL };
    rc = run_fake(fake, mcp_a, OWNER, PASSWORD, cx7b, out, sizeof out);
    CHECK(rc == 2, "(7) call arguments that are not a JSON object are a usage error (exit %d)", rc);

    atomic_store(&PA.stop, 1);
    atomic_store(&PB.stop, 1);
    pthread_join(PA.th, NULL);
    pthread_join(PB.th, NULL);
    server_stop(&a);
    server_stop(&b);
    char cmd[300];
    if (fails == 0) {
        snprintf(cmd, sizeof cmd, "rm -rf '%s'", g_dir);
        if (system(cmd) != 0) fprintf(stderr, "could not remove %s\n", g_dir);
    } else {
        printf("server logs kept in %s\n", g_dir);
    }
    printf(fails ? "test_trip: %d FAILED\n" : "test_trip: ok (%d failed)\n", fails);
    return fails ? 1 : 0;
}
