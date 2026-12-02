// https.c - the HTTPS/1.1 client (https.h).
//
// Blocking sockets with per-call deadlines: the connect is non-blocking plus
// poll(2), and every TLS read and write runs under SO_RCVTIMEO/SO_SNDTIMEO,
// which hold the time left to within TIMEO_SLACK_MS (see bound()). Idle
// connections wait in a small pool keyed by host and port; a caller takes one
// out (so two threads never share an SSL), and puts it back only after a
// response that allows keep-alive.
#include "net/https.h"
#include "net/tls.h"

#include "util/clock.h"
#include "util/err.h"
#include "util/log.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "clock.h"

// Idle connections kept, every host together: a remote store's one or two, and a push broker's
// one per lane of a commit's fan-out (up to 9).
#define POOL_MAX     24
#define IDLE_MAX_MS  50000   // cloud front ends drop idle connections after about a minute

typedef struct {
    SSL    *ssl;      // NULL on a plain-HTTP connection
    bool    tls;
    int     fd;
    char    host[256];
    int     port;
    int64_t idle_since;
    int64_t timeo_ms;   // what SO_RCVTIMEO and SO_SNDTIMEO hold now, 0 for not set
} conn;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static SSL_CTX *g_ctx;
static char g_ca_file[1024];   // cb_https_set_ca_file's, "" for the default search
static conn g_pool[POOL_MAX];
static int g_npool;

// ---- the tally (https.h) ----------------------------------------------------------

enum { K_STORE = CB_HTTPS_STORE, K_PUSH = CB_HTTPS_PUSH, K_OTHER = CB_HTTPS_OTHER, K_N };
static _Atomic int     g_calls[K_N], g_dials[K_N];
static _Atomic int64_t g_us[K_N];

// cb_https_tally_roles: set once, before any request, by the provider that reads the tally.
static char g_store_prefix[64], g_push_part[64];

void cb_https_tally_roles(const char *store_prefix, const char *push_part) {
    snprintf(g_store_prefix, sizeof g_store_prefix, "%s", store_prefix ? store_prefix : "");
    snprintf(g_push_part, sizeof g_push_part, "%s", push_part ? push_part : "");
}

// A TLS host's role, by the names cb_https_tally_roles set.
static int host_kind(const char *host) {
    if (g_store_prefix[0] && strncmp(host, g_store_prefix, strlen(g_store_prefix)) == 0) return K_STORE;
    if (g_push_part[0] && strstr(host, g_push_part)) return K_PUSH;
    return K_OTHER;
}

static int64_t mono_us(void) {
    return host_mono_us();
}

void cb_https_tally_take(cb_https_tally *out) {
    cb_https_count *rows[K_N] = { &out->store, &out->push, &out->other };
    for (int k = 0; k < K_N; k++) {
        rows[k]->calls = atomic_exchange_explicit(&g_calls[k], 0, memory_order_relaxed);
        rows[k]->dials = atomic_exchange_explicit(&g_dials[k], 0, memory_order_relaxed);
        rows[k]->us = atomic_exchange_explicit(&g_us[k], 0, memory_order_relaxed);
    }
}

void cb_https_response_free(cb_https_response *r) {
    cb_buf_free(&r->headers);
    cb_buf_free(&r->body);
}

// ---- the parser ---------------------------------------------------------------

// The most a response head, or a chunked body's trailer section, may span: past it the peer is
// refused (CB_E_IO) instead of waited on, so a hostile upstream cannot grow the input buffer.
#define HEAD_MAX 65536

// The end of the line starting at p (the CR of its CRLF), or NULL when no CRLF yet.
static const uint8_t *line_end(const uint8_t *p, const uint8_t *end) {
    for (const uint8_t *q = p; q + 1 < end; q++)
        if (q[0] == '\r' && q[1] == '\n') return q;
    return NULL;
}

// Header `name` in a head (from the line after the status line), value span into v.
static bool head_value(const uint8_t *head, const uint8_t *head_end, const char *name, const uint8_t **v, size_t *vn) {
    size_t nl = strlen(name);
    const uint8_t *p = line_end(head, head_end);
    while (p && p + 2 < head_end) {
        const uint8_t *s = p + 2;
        const uint8_t *e = line_end(s, head_end);
        if (!e) return false;
        if ((size_t)(e - s) > nl && s[nl] == ':' && strncasecmp((const char *)s, name, nl) == 0) {
            s += nl + 1;
            while (s < e && (*s == ' ' || *s == '\t')) s++;
            const uint8_t *t = e;
            while (t > s && (t[-1] == ' ' || t[-1] == '\t')) t--;
            *v = s;
            *vn = (size_t)(t - s);
            return true;
        }
        p = e;
    }
    return false;
}

static bool span_has_token(const uint8_t *v, size_t n, const char *tok) {
    size_t tl = strlen(tok);
    for (size_t i = 0; i + tl <= n; i++)
        if (strncasecmp((const char *)v + i, tok, tl) == 0) return true;
    return false;
}

// Walks a chunked body at p. Returns the bytes it spans (through the last
// CRLF of the trailers), 0 when incomplete, -1 when malformed. When `out` is
// set, appends the data.
static long chunked(const uint8_t *p, const uint8_t *end, cb_buf *out) {
    const uint8_t *s = p;
    size_t total = 0;
    for (;;) {
        const uint8_t *e = line_end(s, end);
        if (!e) return (end - s) > 64 ? -1 : 0;
        size_t sz = 0;
        int digits = 0;
        const uint8_t *q = s;
        for (; q < e; q++) {
            int d;
            if (*q >= '0' && *q <= '9') d = *q - '0';
            else if (*q >= 'a' && *q <= 'f') d = *q - 'a' + 10;
            else if (*q >= 'A' && *q <= 'F') d = *q - 'A' + 10;
            else break;
            if (++digits > 8) return -1;
            sz = sz * 16 + (size_t)d;
        }
        if (digits == 0 || (q < e && *q != ';' && *q != ' ' && *q != '\t')) return -1;
        s = e + 2;
        if (sz == 0) {
            // Trailers: header lines until an empty one, within HEAD_MAX like a head: without the
            // bound a peer that never sends the blank line keeps this "incomplete" while exchange()
            // grows the buffer and parses it again, until the deadline.
            const uint8_t *t0 = s;
            for (;;) {
                const uint8_t *te = line_end(s, end);
                if (!te) return (end - t0) > HEAD_MAX ? -1 : 0;
                bool empty = te == s;
                s = te + 2;
                if ((s - t0) > HEAD_MAX) return -1;
                if (empty) return (long)(s - p);
            }
        }
        total += sz;
        if (total > CB_HTTPS_MAX_BODY) return -1;
        if ((size_t)(end - s) < sz + 2) return 0;
        if (s[sz] != '\r' || s[sz + 1] != '\n') return -1;
        if (out) cb_buf_append(out, s, sz);
        s += sz + 2;
    }
}

int cb_https_parse_response(const uint8_t *buf, size_t len, bool head_only, bool eof, cb_https_response *out,
                            bool *keep_alive) {
    const uint8_t *end = buf + len, *p = buf;
    for (;;) {
        // The head ends at the first empty line.
        const uint8_t *he = NULL;
        for (const uint8_t *q = p; q + 3 < end; q++)
            if (q[0] == '\r' && q[1] == '\n' && q[2] == '\r' && q[3] == '\n') { he = q + 4; break; }
        if (!he) return eof || (end - p) > HEAD_MAX ? CB_E_IO : 0;
        int minor = -1, status = 0;
        if ((size_t)(he - p) < 12 || memcmp(p, "HTTP/1.", 7) != 0 || (p[7] != '0' && p[7] != '1') || p[8] != ' ')
            return CB_E_IO;
        minor = p[7] - '0';
        for (int i = 9; i < 12; i++) {
            if (p[i] < '0' || p[i] > '9') return CB_E_IO;
            status = status * 10 + (p[i] - '0');
        }
        if (status < 100) return CB_E_IO;
        if (status < 200) { p = he; continue; }   // 100 Continue and friends carry no body

        const uint8_t *v;
        size_t vn;
        bool ka = minor == 1;
        if (head_value(p, he, "connection", &v, &vn)) {
            if (span_has_token(v, vn, "close")) ka = false;
            else if (span_has_token(v, vn, "keep-alive")) ka = true;
        }
        bool no_body = head_only || status == 204 || status == 304;
        const uint8_t *body = he;
        size_t consumed;
        bool is_chunked = false;
        size_t clen = 0;
        bool have_len = false;
        if (!no_body && head_value(p, he, "transfer-encoding", &v, &vn)) {
            if (!span_has_token(v, vn, "chunked")) return CB_E_IO;
            is_chunked = true;
        } else if (!no_body && head_value(p, he, "content-length", &v, &vn)) {
            if (vn == 0 || vn > 10) return CB_E_IO;
            for (size_t i = 0; i < vn; i++) {
                if (v[i] < '0' || v[i] > '9') return CB_E_IO;
                clen = clen * 10 + (size_t)(v[i] - '0');
            }
            if (clen > CB_HTTPS_MAX_BODY) return CB_E_IO;
            have_len = true;
        }
        if (no_body) {
            consumed = (size_t)(he - buf);
        } else if (is_chunked) {
            long k = chunked(body, end, NULL);
            if (k < 0) return CB_E_IO;
            if (k == 0) return eof ? CB_E_IO : 0;
            consumed = (size_t)(body - buf) + (size_t)k;
        } else if (have_len) {
            if ((size_t)(end - body) < clen) return eof ? CB_E_IO : 0;
            consumed = (size_t)(body - buf) + clen;
        } else {
            // Neither: the body runs to the close.
            if ((size_t)(end - body) > CB_HTTPS_MAX_BODY) return CB_E_IO;
            if (!eof) return 0;
            ka = false;
            consumed = len;
        }
        cb_buf_reset(&out->headers);
        cb_buf_reset(&out->body);
        out->status = status;
        cb_buf_append(&out->headers, p, (size_t)(he - p));
        if (is_chunked) chunked(body, end, &out->body);
        else if (!no_body) cb_buf_append(&out->body, body, consumed - (size_t)(body - buf));
        if (out->headers.oom || out->body.oom) return CB_E_NOMEM;
        *keep_alive = ka;
        return (int)consumed;
    }
}

// ---- TLS ----------------------------------------------------------------------

static void conn_close(conn *c) {
    if (c->ssl) SSL_free(c->ssl);   // no close_notify: the peer may be long gone
    if (c->fd >= 0) close(c->fd);
    c->ssl = NULL;
    c->fd = -1;
}

// Builds g_ctx under g_lock (tls.h: the CA search both outbound clients share). CB_OK or CB_E_IO.
static int ctx_build(void) {
    SSL_CTX *ctx = cb_tls_client_ctx(g_ca_file, NULL, 0);
    if (!ctx) return CB_E_IO;
    if (g_ctx) SSL_CTX_free(g_ctx);
    g_ctx = ctx;
    return CB_OK;
}

int cb_https_set_ca_file(const char *path) {
    pthread_mutex_lock(&g_lock);
    if (path && cb_strlcpy(g_ca_file, path, sizeof g_ca_file) >= sizeof g_ca_file) {
        pthread_mutex_unlock(&g_lock);
        return CB_E_INVALID;
    }
    if (!path) g_ca_file[0] = 0;
    for (int i = 0; i < g_npool; i++) conn_close(&g_pool[i]);
    g_npool = 0;
    int rc = ctx_build();
    pthread_mutex_unlock(&g_lock);
    return rc;
}

static int64_t left(int64_t deadline) {
    int64_t l = deadline - cb_mono_ms();
    return l > 0 ? l : 0;
}

static _Atomic int64_t g_timeo_sets;

int64_t cb_https_timeout_sets(void) { return atomic_load_explicit(&g_timeo_sets, memory_order_relaxed); }

static void set_timeouts(conn *c, int64_t ms) {
    if (ms < 1) ms = 1;
    struct timeval tv = { (time_t)(ms / 1000), (suseconds_t)((ms % 1000) * 1000) };
    setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(c->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    c->timeo_ms = ms;
    atomic_fetch_add_explicit(&g_timeo_sets, 1, memory_order_relaxed);
}

// Bounds the next blocking read or write by the time left. The socket's
// timeouts are set again only when they are more than TIMEO_SLACK_MS from it:
// a pooled connection whose requests all carry the same timeout keeps the
// value it was given (two setsockopt calls per read and write were 3% of the
// server's work), and a blocking call ends within TIMEO_SLACK_MS of the
// deadline either way.
#define TIMEO_SLACK_MS 100

static void bound(conn *c, int64_t deadline) {
    int64_t need = left(deadline);
    if (need < 1) need = 1;
    if (c->timeo_ms > 0 && c->timeo_ms <= need + TIMEO_SLACK_MS && c->timeo_ms >= need - TIMEO_SLACK_MS) return;
    set_timeouts(c, need);
}

static int dial(const char *host, int port, int64_t deadline) { return cb_net_dial(host, port, deadline, false); }

// Why a dial failed: the deadline ran out, or else no connection could be made (refused,
// unreachable, the name did not resolve). request() logs the why.
static cb_https_fail dial_failure(int64_t deadline) {
    return left(deadline) <= 0 ? CB_HTTPS_FAIL_TIMEOUT : CB_HTTPS_FAIL_CONNECT;
}

// A new connection to host:port. CB_OK, or CB_E_IO with *fail saying why (CB_HTTPS_FAIL_CONNECT,
// _TIMEOUT or _TLS: nothing of a request has been sent), or CB_E_NOMEM.
static int conn_open(conn *c, const char *host, int port, bool tls, int64_t deadline, cb_https_fail *fail) {
    memset(c, 0, sizeof *c);
    c->fd = -1;
    cb_strlcpy(c->host, host, sizeof c->host);
    c->port = port;
    c->tls = tls;
    if (!tls) {
        c->fd = dial(host, port, deadline);
        if (c->fd < 0) { *fail = dial_failure(deadline); return CB_E_IO; }
        return CB_OK;
    }
    pthread_mutex_lock(&g_lock);
    int rc = g_ctx ? CB_OK : ctx_build();
    if (rc == CB_OK) {
        c->ssl = SSL_new(g_ctx);
        if (!c->ssl) rc = CB_E_NOMEM;
    }
    pthread_mutex_unlock(&g_lock);
    if (rc != CB_OK) return rc;
    c->fd = dial(host, port, deadline);
    if (c->fd < 0) { *fail = dial_failure(deadline); conn_close(c); return CB_E_IO; }
    bound(c, deadline);
    SSL_set_fd(c->ssl, c->fd);
    // The certificate must name the host. If the name cannot be set (finding
    // L10: SSL_set1_host's answer was ignored), no connection is made at all,
    // rather than one whose certificate is checked against nothing.
    if (cb_tls_bind_host(c->ssl, host) != CB_OK) {
        CB_WARN("https", "TLS to %s:%d: the host name to verify could not be set", host, port);
        *fail = CB_HTTPS_FAIL_TLS;
        conn_close(c);
        return CB_E_IO;
    }
    if (SSL_connect(c->ssl) != 1) {
        // A handshake the peer never finished is a timeout (bound(): the socket's timeouts end
        // it at the deadline); anything else is TLS refusing the peer.
        bool timed_out = errno == EAGAIN || errno == EWOULDBLOCK || left(deadline) <= 0;
        *fail = timed_out ? CB_HTTPS_FAIL_TIMEOUT : CB_HTTPS_FAIL_TLS;
        long vr = SSL_get_verify_result(c->ssl);
        char e[256];
        ERR_error_string_n(ERR_get_error(), e, sizeof e);
        CB_WARN("https", "TLS to %s:%d failed: %s%s%s", host, port, e, vr != X509_V_OK ? "; verify: " : "",
                vr != X509_V_OK ? X509_verify_cert_error_string(vr) : "");
        ERR_clear_error();
        conn_close(c);
        return CB_E_IO;
    }
    return CB_OK;
}

// An idle pooled connection to host:port, or false.
static bool pool_take(const char *host, int port, bool tls, conn *out) {
    bool found = false;
    int64_t now = cb_mono_ms();
    pthread_mutex_lock(&g_lock);
    for (int i = g_npool - 1; i >= 0; i--) {
        conn *c = &g_pool[i];
        bool stale = now - c->idle_since > IDLE_MAX_MS;
        bool match = c->port == port && c->tls == tls && strcmp(c->host, host) == 0;
        if (stale || (match && !found)) {
            if (stale) conn_close(c);
            else { *out = *c; found = true; }
            g_pool[i] = g_pool[--g_npool];
        }
    }
    pthread_mutex_unlock(&g_lock);
    return found;
}

// Whether a pooled connection can still carry a request: nothing is waiting to be read on it. A
// peer that closed or reset it while idle has left an EOF, an error or (TLS) a close_notify to
// read, and a peer that sent anything unasked is not one to trust with the next request either.
// Either way the connection is dropped before a byte of the request goes out, so a non-idempotent
// request (which is never resent, https.h) does not fail for a close that had already happened.
static bool conn_alive(conn *c) {
    if (c->ssl && SSL_pending(c->ssl) > 0) return false;
    uint8_t b;
    for (;;) {
        ssize_t r = recv(c->fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
        if (r < 0 && errno == EINTR) continue;
        return r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
    }
}

static void pool_put(conn *c) {
    c->idle_since = cb_mono_ms();
    pthread_mutex_lock(&g_lock);
    if (g_npool < POOL_MAX) { g_pool[g_npool++] = *c; c->ssl = NULL; c->fd = -1; }
    pthread_mutex_unlock(&g_lock);
    conn_close(c);
}

// 0, or -1 with *fail: CB_HTTPS_FAIL_TIMEOUT when the socket's write timeout ran out, else
// CB_HTTPS_FAIL_RESET (the peer reset or closed the connection).
static int write_all(conn *c, const void *p, size_t n, cb_https_fail *fail) {
    const char *b = p;
    while (n) {
        int chunk = n > (1u << 30) ? (1 << 30) : (int)n;
        long w;
        if (c->ssl) w = SSL_write(c->ssl, b, chunk);
        else {
#ifdef MSG_NOSIGNAL
            w = send(c->fd, b, (size_t)chunk, MSG_NOSIGNAL);
#else
            w = send(c->fd, b, (size_t)chunk, 0);
#endif
            if (w < 0 && errno == EINTR) continue;
        }
        if (w <= 0) {
            *fail = errno == EAGAIN || errno == EWOULDBLOCK ? CB_HTTPS_FAIL_TIMEOUT : CB_HTTPS_FAIL_RESET;
            return -1;
        }
        b += w;
        n -= (size_t)w;
    }
    return 0;
}

// One read on a plain connection, in SSL_read's terms: > 0 bytes, 0 the peer
// closed, -1 an error, -2 timed out.
static int plain_read(conn *c, uint8_t *p, size_t cap) {
    for (;;) {
        ssize_t r = recv(c->fd, p, cap, 0);
        if (r >= 0) return (int)r;
        if (errno == EINTR) continue;
        return errno == EAGAIN || errno == EWOULDBLOCK ? -2 : -1;
    }
}

// One exchange on c. CB_OK (and *ka); or CB_E_IO with *fail saying why and *unanswered set when
// not one byte of an answer had come (the case a reused connection's request may be resent in,
// request() below); or CB_E_NOMEM.
static int exchange(conn *c, const cb_buf *req, bool head, int64_t deadline, cb_https_response *out, bool *ka,
                    cb_https_fail *fail, bool *unanswered) {
    *unanswered = true;
    bound(c, deadline);
    if (write_all(c, req->p, req->len, fail) != 0) { ERR_clear_error(); return CB_E_IO; }
    cb_buf in;
    cb_buf_init(&in);
    int rc = CB_E_IO;
    *fail = CB_HTTPS_FAIL_RESET;
    for (;;) {
        if (left(deadline) <= 0) { *fail = CB_HTTPS_FAIL_TIMEOUT; break; }
        if (!cb_buf_reserve(&in, 16384)) { rc = CB_E_NOMEM; *fail = CB_HTTPS_FAIL_NONE; break; }
        bound(c, deadline);
        bool eof = false;
        if (!c->ssl) {
            int r = plain_read(c, in.p + in.len, in.cap - in.len - 1);
            if (r == -2) { *fail = CB_HTTPS_FAIL_TIMEOUT; break; }
            if (r < 0) break;
            if (r == 0) eof = true;
            else in.len += (size_t)r;
        } else {
            int r = SSL_read(c->ssl, in.p + in.len, (int)(in.cap - in.len - 1));
            if (r > 0) {
                in.len += (size_t)r;
            } else {
                int e = SSL_get_error(c->ssl, r);
                ERR_clear_error();
                if (e == SSL_ERROR_ZERO_RETURN || (e == SSL_ERROR_SYSCALL && errno == 0)) eof = true;
                else if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) { *fail = CB_HTTPS_FAIL_TIMEOUT; break; }
                    continue;
                } else {
                    break;
                }
            }
        }
        *unanswered = in.len == 0;
        // A close before any byte of an answer: CB_HTTPS_FAIL_RESET, unanswered.
        if (eof && in.len == 0) break;
        int k = cb_https_parse_response(in.p, in.len, head, eof, out, ka);
        if (k > 0) { rc = CB_OK; *fail = CB_HTTPS_FAIL_NONE; if ((size_t)k != in.len) *ka = false; break; }
        if (k < 0) { rc = k; *fail = k == CB_E_IO ? CB_HTTPS_FAIL_PROTOCOL : CB_HTTPS_FAIL_NONE; break; }
        if (eof) break;   // the peer closed partway through an answer
    }
    cb_buf_free(&in);
    return rc;
}

#ifndef SO_NOSIGPIPE
static void ignore_sigpipe(void) { signal(SIGPIPE, SIG_IGN); }
#endif

// Whether a request may be sent again after a reused connection fails before any answer
// (https.h, RFC 9110 9.2.2): only a safe method, unless its caller vouches for it.
static bool resendable(const char *method, unsigned flags) {
    if (flags & CB_HTTP_RETRY_IDEMPOTENT) return true;
    return strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0 || strcmp(method, "OPTIONS") == 0;
}

const char *cb_https_fail_name(cb_https_fail f) {
    switch (f) {
    case CB_HTTPS_FAIL_NONE: return "none";
    case CB_HTTPS_FAIL_CONNECT: return "connect";
    case CB_HTTPS_FAIL_TIMEOUT: return "timeout";
    case CB_HTTPS_FAIL_RESET: return "reset";
    case CB_HTTPS_FAIL_TLS: return "tls";
    case CB_HTTPS_FAIL_PROTOCOL: return "protocol";
    }
    return "unknown";
}

// out->why for a failed request, from what failed and whether any of the request went out.
static void say_why(cb_https_response *out, const char *method, const char *host, int port, int timeout_ms,
                    bool not_resent) {
    const char *applied = out->sent ? "the request may or may not have been applied" : "nothing was sent";
    switch (out->fail) {
    case CB_HTTPS_FAIL_CONNECT:
        cb_fmt_cut(out->why, sizeof out->why, "no connection to %s:%d (refused or unreachable): %s", host, port, applied);
        break;
    case CB_HTTPS_FAIL_TIMEOUT:
        cb_fmt_cut(out->why, sizeof out->why, "%s:%d did not answer within %d ms: %s", host, port, timeout_ms, applied);
        break;
    case CB_HTTPS_FAIL_RESET:
        cb_fmt_cut(out->why, sizeof out->why, "%s:%d closed the connection without a whole answer: %s%s%s%s", host,
                   port, applied, not_resent ? "; not resent, as " : "", not_resent ? method : "",
                   not_resent ? " is not idempotent" : "");
        break;
    case CB_HTTPS_FAIL_TLS:
        cb_fmt_cut(out->why, sizeof out->why, "TLS to %s:%d failed: %s", host, port, applied);
        break;
    case CB_HTTPS_FAIL_PROTOCOL:
        cb_fmt_cut(out->why, sizeof out->why, "%s:%d sent a malformed or oversized answer: %s", host, port, applied);
        break;
    case CB_HTTPS_FAIL_NONE:
        break;
    }
}

// kind: the tally's row (K_*). tls: false for plain TCP.
static int request(int kind, bool tls, unsigned flags, const char *host, int port, const char *method,
                   const char *path, const char *headers, const void *body, size_t body_len, int timeout_ms,
                   cb_https_response *out) {
    memset(out, 0, sizeof *out);
    cb_buf_init(&out->headers);
    cb_buf_init(&out->body);
#ifndef SO_NOSIGPIPE
    // Linux has no per-socket switch and OpenSSL writes with plain write(2):
    // a peer that closed must cost an error, not the process.
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, ignore_sigpipe);
#endif
    if (timeout_ms <= 0) timeout_ms = 10000;
    int64_t deadline = cb_mono_ms() + timeout_ms;
    bool head = strcmp(method, "HEAD") == 0;
    cb_buf req;
    cb_buf_init(&req);
    cb_buf_printf(&req, "%s %s HTTP/1.1\r\n", method, path);
    if (port == 443) cb_buf_printf(&req, "Host: %s\r\n", host);
    else cb_buf_printf(&req, "Host: %s:%d\r\n", host, port);
    if (headers) cb_buf_puts(&req, headers);
    if (body_len || strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0)
        cb_buf_printf(&req, "Content-Length: %zu\r\n", body_len);
    cb_buf_puts(&req, "\r\n");
    if (body_len) cb_buf_append(&req, body, body_len);
    if (req.oom) { cb_buf_free(&req); return CB_E_NOMEM; }

    const int64_t t0 = mono_us();
    int rc = CB_E_IO;
    bool not_resent = false;
    for (int attempt = 0; attempt < 2; attempt++) {
        conn c;
        bool reused = attempt == 0 && pool_take(host, port, tls, &c);
        if (reused && !conn_alive(&c)) { conn_close(&c); reused = false; }   // closed while idle: never used
        if (!reused) {
            atomic_fetch_add_explicit(&g_dials[kind], 1, memory_order_relaxed);
            rc = conn_open(&c, host, port, tls, deadline, &out->fail);
            if (rc != CB_OK) break;
        }
        bool ka = false, unanswered = false;
        out->sent = true;
        rc = exchange(&c, &req, head, deadline, out, &ka, &out->fail, &unanswered);
        if (rc == CB_OK && ka) pool_put(&c);
        else conn_close(&c);
        // A reused connection that failed before any answer most likely died just as the request
        // went out, and a fresh one would carry it: but the peer may have read it and acted
        // before closing, so only a request that may run twice is sent again (https.h).
        bool died = rc == CB_E_IO && unanswered && out->fail == CB_HTTPS_FAIL_RESET && reused;
        if (died && resendable(method, flags)) { out->fail = CB_HTTPS_FAIL_NONE; continue; }
        not_resent = died;
        break;
    }
    if (rc != CB_OK) say_why(out, method, host, port, timeout_ms, not_resent);
    if (rc == CB_E_IO) CB_WARN("https", "%s %s: %s", method, path, out->why);
    atomic_fetch_add_explicit(&g_calls[kind], 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_us[kind], mono_us() - t0, memory_order_relaxed);
    cb_buf_free(&req);
    return rc;
}

int cb_https_request_flags(unsigned flags, const char *host, int port, const char *method, const char *path,
                           const char *headers, const void *body, size_t body_len, int timeout_ms,
                           cb_https_response *out) {
    return request(host_kind(host), true, flags, host, port, method, path, headers, body, body_len, timeout_ms, out);
}

int cb_https_request(const char *host, int port, const char *method, const char *path, const char *headers,
                     const void *body, size_t body_len, int timeout_ms, cb_https_response *out) {
    return cb_https_request_flags(0, host, port, method, path, headers, body, body_len, timeout_ms, out);
}

int cb_http_plain_request_flags(unsigned flags, cb_https_role role, const char *host, int port, const char *method,
                                const char *path, const char *headers, const void *body, size_t body_len,
                                int timeout_ms, cb_https_response *out) {
    const int kind = role == CB_HTTPS_STORE || role == CB_HTTPS_PUSH ? (int)role : K_OTHER;
    return request(kind, false, flags, host, port, method, path, headers, body, body_len, timeout_ms, out);
}

int cb_http_plain_request(cb_https_role role, const char *host, int port, const char *method, const char *path,
                          const char *headers, const void *body, size_t body_len, int timeout_ms,
                          cb_https_response *out) {
    return cb_http_plain_request_flags(0, role, host, port, method, path, headers, body, body_len, timeout_ms, out);
}
