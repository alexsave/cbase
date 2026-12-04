/* prefix_proxy.c - see prefix_proxy.h and README.md. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include "prefix_proxy.h"

#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0   /* Darwin: SO_NOSIGPIPE is not needed, main() ignores SIGPIPE */
#endif
#define PP_LOG_MAX 64
#define PP_TARGET_MAX 2048
#define PP_MSG_MAX (1u << 21)
#define PP_WK_PRM "/.well-known/oauth-protected-resource"
#define PP_WK_AS "/.well-known/oauth-authorization-server"

struct pp {
    int lfd, port;
    atomic_int upstream, stop, trace;
    char prefix[128];
    pthread_t th;
    pthread_mutex_t mu;
    int count[3];
    int nlog;
    struct { pp_kind kind; char target[PP_TARGET_MAX]; } log[PP_LOG_MAX];
};

pp_kind pp_route(const char *prefix, const char *target, char *up, size_t cap) {
    const char *q = strchr(target, '?');
    size_t pl = q ? (size_t)(q - target) : strlen(target);
    size_t plen = strlen(prefix);
    if (plen == 0) {
        if (strlen(target) + 1 > cap) return PP_REFUSED;
        memcpy(up, target, strlen(target) + 1);
        return PP_STRIPPED;
    }
    if (pl >= plen && strncmp(target, prefix, plen) == 0 && (pl == plen || target[plen] == '/')) {
        int n = pl == plen ? snprintf(up, cap, "/%s", q ? q : "") : snprintf(up, cap, "%s", target + plen);
        return n >= 0 && (size_t)n < cap ? PP_STRIPPED : PP_REFUSED;
    }
    size_t a = strlen(PP_WK_PRM), b = strlen(PP_WK_AS);
    if ((pl > a + plen && strncmp(target, PP_WK_PRM, a) == 0 && strncmp(target + a, prefix, plen) == 0 && target[a + plen] == '/') ||
        (pl == b + plen && strncmp(target, PP_WK_AS, b) == 0 && strncmp(target + b, prefix, plen) == 0)) {
        if (strlen(target) + 1 > cap) return PP_REFUSED;
        memcpy(up, target, strlen(target) + 1);
        return PP_UNCHANGED;
    }
    return PP_REFUSED;
}

/* A growing byte buffer. */
typedef struct { char *p; size_t len, cap; } pbuf;

static int pbuf_add(pbuf *b, const void *d, size_t n) {
    if (b->len + n + 1 > b->cap) {
        size_t c = b->cap ? b->cap : 4096;
        while (c < b->len + n + 1) c *= 2;
        char *np = realloc(b->p, c);
        if (!np) return 0;
        b->p = np;
        b->cap = c;
    }
    if (n) memcpy(b->p + b->len, d, n);
    b->len += n;
    b->p[b->len] = 0;
    return 1;
}

/* Reads one HTTP message (the head and its Content-Length body) into in. */
static int read_message(int fd, pbuf *in, size_t *head_len, size_t *body_len) {
    for (;;) {
        char *he = in->p ? strstr(in->p, "\r\n\r\n") : NULL;
        if (he) {
            *head_len = (size_t)(he - in->p) + 4;
            *body_len = 0;
            char *cl = strcasestr(in->p, "\r\ncontent-length:");
            if (cl && cl < he) *body_len = (size_t)strtoul(cl + strlen("\r\ncontent-length:"), NULL, 10);
            if (*body_len > PP_MSG_MAX) return 0;
            if (in->len >= *head_len + *body_len) return 1;
        }
        if (in->len > PP_MSG_MAX) return 0;
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, 10000) <= 0) return 0;
        char tmp[8192];
        ssize_t n = recv(fd, tmp, sizeof tmp, 0);
        if (n <= 0) return 0;
        if (!pbuf_add(in, tmp, (size_t)n)) return 0;
    }
}

static void send_all(int fd, const char *b, size_t n) {
    while (n) {
        ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
        if (w <= 0) return;
        b += w;
        n -= (size_t)w;
    }
}

static int connect_loopback(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void record(pp *p, pp_kind kind, const char *target) {
    pthread_mutex_lock(&p->mu);
    p->count[kind]++;
    if (p->nlog < PP_LOG_MAX) {
        p->log[p->nlog].kind = kind;
        snprintf(p->log[p->nlog].target, sizeof p->log[p->nlog].target, "%s", target);
        p->nlog++;
    }
    pthread_mutex_unlock(&p->mu);
    if (atomic_load(&p->trace)) fprintf(stderr, "%s %s\n", kind == PP_REFUSED ? "refused" : "routed", target);
}

static void serve(pp *p, int cfd) {
    pbuf in = { 0 };
    size_t hl = 0, bl = 0;
    char method[16], target[PP_TARGET_MAX], up[PP_TARGET_MAX + 8];
    /* The request line: METHOD SP TARGET SP; a target that does not fit is refused whole (414), never cut short. */
    size_t ml = 0, tl = 0;
    int line_ok = read_message(cfd, &in, &hl, &bl);
    if (line_ok) {
        ml = strcspn(in.p, " \r\n");
        tl = in.p[ml] == ' ' ? strcspn(in.p + ml + 1, " \r\n") : 0;
        line_ok = ml > 0 && ml < sizeof method && tl > 0;
    }
    if (line_ok && tl >= sizeof target) {
        snprintf(target, sizeof target, "%s", in.p + ml + 1);   /* the log keeps the start */
        target[strcspn(target, " \r\n")] = 0;
        record(p, PP_REFUSED, target);
        static const char TL[] = "HTTP/1.1 414 URI Too Long\r\nContent-Length: 17\r\nConnection: close\r\n\r\ntarget too long.\n";
        send_all(cfd, TL, sizeof TL - 1);
    } else if (line_ok) {
        memcpy(method, in.p, ml);
        method[ml] = 0;
        memcpy(target, in.p + ml + 1, tl);
        target[tl] = 0;
        pp_kind k = pp_route(p->prefix, target, up, sizeof up);
        record(p, k, target);
        if (k == PP_REFUSED) {
            static const char NF[] = "HTTP/1.1 404 Not Found\r\nContent-Length: 10\r\nConnection: close\r\n\r\nnot found\n";
            send_all(cfd, NF, sizeof NF - 1);
        } else {
            /* The request with the new target; Connection and X-Forwarded-For replaced, all else (Host too) as sent. */
            pbuf out = { 0 };
            char first[PP_TARGET_MAX + 40];
            int n = snprintf(first, sizeof first, "%s %s HTTP/1.1\r\n", method, up);
            int ok = pbuf_add(&out, first, (size_t)n);
            const char *line = strstr(in.p, "\r\n") + 2;
            const char *end = in.p + hl - 2;
            while (ok && line < end) {
                const char *e = strstr(line, "\r\n");
                size_t m = (size_t)(e - line) + 2;
                if (strncasecmp(line, "x-forwarded-for:", 16) != 0 && strncasecmp(line, "connection:", 11) != 0) ok = pbuf_add(&out, line, m);
                line += m;
            }
            static const char TAIL[] = "X-Forwarded-For: 198.51.100.77\r\nConnection: close\r\n\r\n";
            ok = ok && pbuf_add(&out, TAIL, sizeof TAIL - 1) && pbuf_add(&out, in.p + hl, bl);
            int ufd = ok ? connect_loopback(atomic_load(&p->upstream)) : -1;
            size_t answered = 0;   /* bytes of the upstream's answer passed back */
            if (ufd >= 0) {
                send_all(ufd, out.p, out.len);
                /* The upstream answers one request and closes; the answer goes back as it came. */
                for (;;) {
                    struct pollfd pf = { ufd, POLLIN, 0 };
                    if (poll(&pf, 1, 15000) <= 0) break;
                    char tmp[8192];
                    ssize_t r = recv(ufd, tmp, sizeof tmp, 0);
                    if (r <= 0) break;
                    send_all(cfd, tmp, (size_t)r);
                    answered += (size_t)r;
                }
                close(ufd);
            }
            if (!answered) {   /* the upstream is down, or closed without a word: say so, as Caddy does */
                static const char BG[] = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 21\r\nConnection: close\r\n\r\nupstream not reached\n";
                send_all(cfd, BG, sizeof BG - 1);
            }
            free(out.p);
        }
    }
    free(in.p);
    close(cfd);
}

static void *run(void *arg) {
    pp *p = arg;
    while (!atomic_load(&p->stop)) {
        struct pollfd pf = { p->lfd, POLLIN, 0 };
        if (poll(&pf, 1, 50) <= 0) continue;
        int c = accept(p->lfd, NULL, NULL);
        if (c >= 0) serve(p, c);
    }
    return NULL;
}

pp *pp_start(const char *prefix, int upstream_port) {
    if (!prefix || strlen(prefix) >= sizeof(((pp *)0)->prefix)) return NULL;
    pp *p = calloc(1, sizeof *p);
    if (!p) return NULL;
    snprintf(p->prefix, sizeof p->prefix, "%s", prefix);
    atomic_store(&p->upstream, upstream_port);
    pthread_mutex_init(&p->mu, NULL);
    p->lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t n = sizeof a;
    if (p->lfd < 0 || bind(p->lfd, (struct sockaddr *)&a, sizeof a) != 0 || listen(p->lfd, 16) != 0 ||
        getsockname(p->lfd, (struct sockaddr *)&a, &n) != 0) {
        if (p->lfd >= 0) close(p->lfd);
        free(p);
        return NULL;
    }
    p->port = ntohs(a.sin_port);
    if (pthread_create(&p->th, NULL, run, p) != 0) {
        close(p->lfd);
        free(p);
        return NULL;
    }
    return p;
}

int pp_port(const pp *p) { return p->port; }
void pp_set_upstream(pp *p, int upstream_port) { atomic_store(&p->upstream, upstream_port); }

int pp_count(pp *p, pp_kind kind) {
    pthread_mutex_lock(&p->mu);
    int n = p->count[kind];
    pthread_mutex_unlock(&p->mu);
    return n;
}

int pp_entry(pp *p, size_t i, pp_kind *kind, char *out, size_t cap) {
    int ok = 0;
    pthread_mutex_lock(&p->mu);
    if (i < (size_t)p->nlog) {
        *kind = p->log[i].kind;
        snprintf(out, cap, "%s", p->log[i].target);
        ok = 1;
    }
    pthread_mutex_unlock(&p->mu);
    return ok;
}

void pp_trace(pp *p, int on) { atomic_store(&p->trace, on); }

void pp_stop(pp *p) {
    atomic_store(&p->stop, 1);
    pthread_join(p->th, NULL);
    close(p->lfd);
    pthread_mutex_destroy(&p->mu);
    free(p);
}
