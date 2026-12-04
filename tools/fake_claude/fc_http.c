#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE /* Darwin hides INADDR_LOOPBACK behind this */
#endif
#include "fc_http.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../../lib/num_parse.h"

#define ANSWER_MAX (4u << 20)

/* ---- the string ---- */

void fc_buf_free(fc_buf *b) {
    free(b->p);
    b->p = NULL;
    b->len = b->cap = 0;
}

static bool reserve(fc_buf *b, size_t extra) {
    if (b->len + extra + 1 <= b->cap) return true;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < b->len + extra + 1) cap *= 2;
    char *p = realloc(b->p, cap);
    if (!p) return false;
    b->p = p;
    b->cap = cap;
    return true;
}

bool fc_buf_add(fc_buf *b, const void *data, size_t n) {
    if (!reserve(b, n)) return false;
    if (n) memcpy(b->p + b->len, data, n);
    b->len += n;
    b->p[b->len] = 0;
    return true;
}

bool fc_buf_puts(fc_buf *b, const char *s) { return fc_buf_add(b, s, strlen(s)); }

bool fc_buf_addf(fc_buf *b, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char tmp[1024];
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0) return false;
    if ((size_t)n < sizeof tmp) return fc_buf_add(b, tmp, (size_t)n);
    if (!reserve(b, (size_t)n)) return false;
    va_start(ap, fmt);
    vsnprintf(b->p + b->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
    return true;
}

const char *fc_buf_cstr(fc_buf *b) {
    if (!b->p) reserve(b, 0);
    return b->p ? b->p : "";
}

bool fc_form_add(fc_buf *b, const char *key, const char *value) {
    static const char HEX[] = "0123456789ABCDEF";
    if (b->len && !fc_buf_add(b, "&", 1)) return false;
    if (!fc_buf_puts(b, key) || !fc_buf_add(b, "=", 1)) return false;
    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        char enc[3];
        if ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '-' || *p == '.' || *p == '_' || *p == '~') {
            if (!fc_buf_add(b, p, 1)) return false;
        } else {
            enc[0] = '%';
            enc[1] = HEX[*p >> 4];
            enc[2] = HEX[*p & 15];
            if (!fc_buf_add(b, enc, 3)) return false;
        }
    }
    return true;
}

static int hexval(char c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

bool fc_pct_decode(const char *s, size_t n, char *out, size_t cap) {
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '%') {
            if (i + 2 >= n) return false;
            int h = hexval(s[i + 1]), l = hexval(s[i + 2]);
            if (h < 0 || l < 0) return false;
            c = (char)(h * 16 + l);
            i += 2;
        } else if (c == '+') {
            c = ' ';
        }
        if (o + 1 >= cap) return false;
        out[o++] = c;
    }
    if (cap == 0) return false;
    out[o] = 0;
    return true;
}

/* ---- URLs ---- */

bool fc_url_parse(const char *url, fc_url *u, char *err, size_t err_cap) {
    static const char SCHEME[] = "http://";
    if (strncmp(url, SCHEME, sizeof SCHEME - 1) != 0) {
        snprintf(err, err_cap, "only http:// URLs are spoken (this is a test tool): %.100s", url);
        return false;
    }
    const char *h = url + sizeof SCHEME - 1;
    size_t hn = strcspn(h, "/?#:");
    if (hn == 0 || hn >= sizeof u->host) {
        snprintf(err, err_cap, "no usable host in %.100s", url);
        return false;
    }
    memcpy(u->host, h, hn);
    u->host[hn] = 0;
    if (strcmp(u->host, "127.0.0.1") != 0 && strcmp(u->host, "localhost") != 0) {
        snprintf(err, err_cap, "the host %.60s is not loopback (127.0.0.1 or localhost only)", u->host);
        return false;
    }
    u->port = 80;
    const char *p = h + hn;
    if (*p == ':') {
        size_t pn = strspn(p + 1, "0123456789");
        int64_t v;
        if (!num_parse_i64(p + 1, pn, 1, 65535, &v)) {
            snprintf(err, err_cap, "a bad port in %.100s", url);
            return false;
        }
        u->port = (int)v;
        p += 1 + pn;
    }
    if (*p != 0 && *p != '/' && *p != '?' && *p != '#') {
        snprintf(err, err_cap, "bytes after the host in %.100s", url);
        return false;
    }
    size_t tn = strcspn(p, "#");   /* a fragment is never sent */
    size_t lead = *p == '/' ? 0 : 1;   /* "http://host" and "http://host?q" send a target that starts with a slash */
    if (lead + tn >= sizeof u->target) {
        snprintf(err, err_cap, "the URL is too long");
        return false;
    }
    /* The target goes into the request line as it stands, so a server-supplied URL holding a blank, a CR, an LF or
     * another control byte could end the line and add headers of its own. */
    for (size_t i = 0; i < tn; i++) {
        if ((unsigned char)p[i] <= 0x20 || (unsigned char)p[i] == 0x7f) {
            snprintf(err, err_cap, "a blank or control byte in the URL %.60s", url);
            return false;
        }
    }
    if (lead) u->target[0] = '/';
    memcpy(u->target + lead, p, tn);
    u->target[lead + tn] = 0;
    return true;
}

/* ---- the wire ---- */

static void fc_resp_init(fc_resp *r) { memset(r, 0, sizeof *r); }
void fc_resp_free(fc_resp *r) {
    fc_buf_free(&r->head);
    fc_buf_free(&r->body);
}

static bool send_all(int fd, const void *p, size_t n, int timeout_ms) {
    const char *b = p;
    while (n) {
        struct pollfd pf = { fd, POLLOUT, 0 };
        if (poll(&pf, 1, timeout_ms) <= 0) return false;
        ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
        if (w <= 0) return false;
        b += w;
        n -= (size_t)w;
    }
    return true;
}

/* The header name at the start of line, case-insensitively: the value start, or NULL. */
static const char *header_value(const char *line, const char *name) {
    size_t n = strlen(name);
    if (strncasecmp(line, name, n) != 0 || line[n] != ':') return NULL;
    const char *v = line + n + 1;
    while (*v == ' ' || *v == '\t') v++;
    return v;
}

/* Decodes a chunked body in place of `raw` into out. false when malformed or incomplete. */
static bool dechunk(const char *raw, size_t n, fc_buf *out, bool *complete) {
    size_t i = 0;
    *complete = false;
    while (i < n) {
        size_t ls = strcspn(raw + i, "\r\n");
        if (i + ls + 2 > n) return true;   /* the size line is not all here */
        size_t sz = 0, k = 0;
        for (; k < ls && hexval(raw[i + k]) >= 0; k++) {
            if (sz > (SIZE_MAX >> 5)) return false;
            sz = sz * 16 + (size_t)hexval(raw[i + k]);
        }
        if (k == 0 || (k < ls && raw[i + k] != ';')) return false;
        i += ls + 2;
        if (sz == 0) { *complete = true; return true; }
        if (i + sz + 2 > n) return true;
        if (raw[i + sz] != '\r' || raw[i + sz + 1] != '\n') return false;   /* each chunk's data ends in a CRLF */
        if (!fc_buf_add(out, raw + i, sz)) return false;
        i += sz + 2;
    }
    return true;
}

bool fc_http(const char *method, const char *url, const char *const *headers, const void *body, size_t body_len,
             int timeout_ms, fc_resp *r, char *err, size_t err_cap) {
    fc_url u;
    fc_resp_init(r);
    if (!fc_url_parse(url, &u, err, err_cap)) return false;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { snprintf(err, err_cap, "socket: %s", strerror(errno)); return false; }
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)u.port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        snprintf(err, err_cap, "connect to %s:%d: %s", u.host, u.port, strerror(errno));
        close(fd);
        return false;
    }
    fc_buf req = { 0 };
    fc_buf_addf(&req, "%s %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: fake_claude\r\nConnection: close\r\n", method, u.target, u.host, u.port);
    for (size_t i = 0; headers && headers[i]; i++) fc_buf_addf(&req, "%s\r\n", headers[i]);
    if (body || strcmp(method, "POST") == 0) fc_buf_addf(&req, "Content-Length: %zu\r\n", body_len);
    fc_buf_puts(&req, "\r\n");
    if (body_len) fc_buf_add(&req, body, body_len);
    bool ok = req.p && send_all(fd, req.p, req.len, timeout_ms);
    fc_buf_free(&req);
    if (!ok) {
        snprintf(err, err_cap, "sending the request to %s:%d failed", u.host, u.port);
        close(fd);
        return false;
    }
    fc_buf raw = { 0 };
    char tmp[8192];
    for (;;) {
        struct pollfd pf = { fd, POLLIN, 0 };
        int pr = poll(&pf, 1, timeout_ms);
        if (pr == 0) { snprintf(err, err_cap, "no answer from %s:%d within %d ms", u.host, u.port, timeout_ms); fc_buf_free(&raw); close(fd); return false; }
        if (pr < 0 && errno == EINTR) continue;
        ssize_t n = pr < 0 ? -1 : recv(fd, tmp, sizeof tmp, 0);
        if (n < 0) { snprintf(err, err_cap, "reading from %s:%d: %s", u.host, u.port, strerror(errno)); fc_buf_free(&raw); close(fd); return false; }
        if (n == 0) break;
        if (raw.len + (size_t)n > ANSWER_MAX) { snprintf(err, err_cap, "the answer is over 4 MiB"); fc_buf_free(&raw); close(fd); return false; }
        fc_buf_add(&raw, tmp, (size_t)n);
    }
    close(fd);
    if (!raw.p) { snprintf(err, err_cap, "%s:%d closed without an answer", u.host, u.port); return false; }
    char *he = strstr(raw.p, "\r\n\r\n");
    char *sl = strstr(raw.p, "\r\n");
    int64_t status;
    if (!he || !sl || strncmp(raw.p, "HTTP/1.", 7) != 0 || raw.p[8] != ' ' || !num_parse_i64(raw.p + 9, 3, 100, 599, &status)) {
        snprintf(err, err_cap, "a malformed answer from %s:%d", u.host, u.port);
        fc_buf_free(&raw);
        return false;
    }
    r->status = (int)status;
    fc_buf_add(&r->head, sl + 2, (size_t)(he - sl));   /* up to and with the last header's CRLF */
    size_t hl = (size_t)(he - raw.p) + 4;
    bool chunked = false, have_cl = false, bad_te = false, bad_cl = false;
    int64_t cl = 0;
    for (const char *line = r->head.p; line && *line; line = strstr(line, "\r\n") ? strstr(line, "\r\n") + 2 : NULL) {
        const char *v = header_value(line, "Transfer-Encoding");
        if (v) {
            /* Only the whole token: "chunkedx" or "gzip, chunked" is a coding this client does not undo. */
            size_t vn = strcspn(v, "\r");
            while (vn && (v[vn - 1] == ' ' || v[vn - 1] == '\t')) vn--;
            if (vn == 7 && strncasecmp(v, "chunked", 7) == 0) chunked = true;
            else bad_te = true;
        }
        v = header_value(line, "Content-Length");
        if (v) {
            size_t dn = strspn(v, "0123456789");
            int64_t one;
            size_t after = dn;
            while (v[after] == ' ' || v[after] == '\t') after++;
            if (!dn || (v[after] != '\r' && v[after] != 0) || !num_parse_i64(v, dn, 0, ANSWER_MAX, &one)) bad_cl = true;
            else if (have_cl && one != cl) bad_cl = true;   /* two different lengths: which one frames the body? */
            else { have_cl = true; cl = one; }
        }
    }
    if (bad_te || bad_cl) {
        snprintf(err, err_cap, "%s from %s:%d", bad_te ? "a Transfer-Encoding other than chunked" : "a bad or conflicting Content-Length", u.host, u.port);
        fc_buf_free(&raw);
        fc_resp_free(r);
        return false;
    }
    if (chunked) {
        bool complete;
        if (!dechunk(raw.p + hl, raw.len - hl, &r->body, &complete) || !complete) {
            snprintf(err, err_cap, "a malformed chunked body from %s:%d", u.host, u.port);
            fc_buf_free(&raw);
            fc_resp_free(r);
            return false;
        }
    } else if (have_cl && raw.len - hl != (size_t)cl) {
        snprintf(err, err_cap, "a body of %zu bytes after Content-Length: %lld from %s:%d", raw.len - hl, (long long)cl, u.host, u.port);
        fc_buf_free(&raw);
        fc_resp_free(r);
        return false;
    } else {
        fc_buf_add(&r->body, raw.p + hl, raw.len - hl);
    }
    fc_buf_free(&raw);
    return true;
}

bool fc_header_nth(const fc_resp *r, const char *name, int nth, char *out, size_t cap) {
    if (!r->head.p) return false;
    for (const char *line = r->head.p; *line;) {
        const char *e = strstr(line, "\r\n");
        size_t ln = e ? (size_t)(e - line) : strlen(line);
        char one[2048];
        if (ln < sizeof one) {
            memcpy(one, line, ln);
            one[ln] = 0;
            const char *v = header_value(one, name);
            if (v && nth-- == 0) {
                size_t vn = strlen(v);
                while (vn && (v[vn - 1] == ' ' || v[vn - 1] == '\t')) vn--;
                if (vn + 1 > cap) return false;
                memcpy(out, v, vn);
                out[vn] = 0;
                return true;
            }
        }
        if (!e) break;
        line = e + 2;
    }
    return false;
}

bool fc_header(const fc_resp *r, const char *name, char *out, size_t cap) { return fc_header_nth(r, name, 0, out, cap); }

bool fc_auth_param(const char *h, const char *name, char *out, size_t cap) {
    size_t nl = strlen(name);
    const char *p = h + strcspn(h, " \t");   /* the scheme */
    while (*p) {
        p += strspn(p, " \t,");
        const char *key = p;
        size_t kn = strcspn(p, " \t,=\"");
        p += kn;
        p += strspn(p, " \t");
        if (*p != '=') {
            if (kn == 0 && *p) p++;   /* a stray quote or equals sign: step over it */
            continue;                 /* a token68 or a bare word has no value */
        }
        p++;
        p += strspn(p, " \t");
        char val[2048];
        size_t vn = 0;
        if (*p == '"') {
            for (p++; *p != '"'; p++) {
                if (*p == '\\' && p[1]) p++;
                if (!*p) return false;   /* a quoted string that never ends */
                if (vn + 1 >= sizeof val) return false;
                val[vn++] = *p;
            }
            p++;
        } else {
            size_t tn = strcspn(p, " \t,");
            if (tn + 1 > sizeof val) return false;
            memcpy(val, p, tn);
            vn = tn;
            p += tn;
        }
        val[vn] = 0;
        if (kn == nl && strncasecmp(key, name, nl) == 0) {
            if (vn + 1 > cap) return false;
            memcpy(out, val, vn + 1);
            return true;
        }
    }
    return false;
}
