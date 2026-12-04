/* fc_http: the small HTTP/1.1 client of fake_claude, and a growable string.
 * Plain HTTP to loopback only: it is a test tool, and a URL naming any other host is refused before a
 * socket exists. One request per connection (Connection: close), no redirect is ever followed (the
 * redirect URI of an authorization is Claude's, not reachable, so the caller reads the Location itself). */
#ifndef FC_HTTP_H
#define FC_HTTP_H
#include <stdbool.h>
#include <stddef.h>

typedef struct { char *p; size_t len, cap; } fc_buf;
void fc_buf_free(fc_buf *b);
bool fc_buf_add(fc_buf *b, const void *data, size_t n);
bool fc_buf_puts(fc_buf *b, const char *s);
bool fc_buf_addf(fc_buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
const char *fc_buf_cstr(fc_buf *b);   /* NUL-terminated, "" when empty */

/* application/x-www-form-urlencoded: "k=v" pairs joined by '&', the value percent-encoded. */
bool fc_form_add(fc_buf *b, const char *key, const char *value);
/* Percent-decodes s[0..n) ('+' is a blank) into out; false on a bad escape or when out is too small. */
bool fc_pct_decode(const char *s, size_t n, char *out, size_t cap);

typedef struct {
    char host[64];
    int port;
    char target[2048];   /* the path and query as sent */
} fc_url;

/* http://127.0.0.1[:port]/path or http://localhost[:port]/path. A sentence in err otherwise (a byte of the
 * target that is a blank or a control byte included: the target is written into the request line as it stands). */
bool fc_url_parse(const char *url, fc_url *u, char *err, size_t err_cap);

typedef struct {
    int status;
    fc_buf head;   /* the header lines, "Name: value\r\n" each, status line left out */
    fc_buf body;   /* chunked bodies decoded */
} fc_resp;
void fc_resp_free(fc_resp *r);

/* headers: NULL-terminated "Name: value" strings (Host, Content-Length and Connection are written here).
 * timeout_ms bounds each wait for the peer. The answer is capped at 4 MiB. false and a sentence in err on
 * a refused URL, a connect or I/O failure, a timeout or a malformed answer; a 4xx or 5xx is a true.
 * The answer is read to the close (the request says Connection: close). With a Content-Length the body must be
 * exactly that long (a short or a longer one, or two different lengths, is an error); Transfer-Encoding must be
 * exactly chunked, each chunk's data followed by its CRLF. */
bool fc_http(const char *method, const char *url, const char *const *headers, const void *body, size_t body_len,
             int timeout_ms, fc_resp *r, char *err, size_t err_cap);

/* The nth (from 0) header called name, value trimmed; false when there is none or it does not fit. */
bool fc_header_nth(const fc_resp *r, const char *name, int nth, char *out, size_t cap);
bool fc_header(const fc_resp *r, const char *name, char *out, size_t cap);

/* The value of the auth-param `name` in a WWW-Authenticate value (RFC 9110 section 11.2): a token or a quoted string
 * (backslash escapes undone), the name matched whole and case aside, a quoted value skipped as a unit so a
 * `, scope="x"` inside one is not a parameter. false when there is none, it does not fit, or a quote never closes. */
bool fc_auth_param(const char *h, const char *name, char *out, size_t cap);

#endif
