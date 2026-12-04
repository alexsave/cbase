/* test_units: the pieces of fake_claude that a connector run does not pin by itself: the strict JSON reader, the
 * loopback-only URL rule, form and percent coding, and the HTTP client's framing (Content-Length, chunked, close).
 *
 *   test_units
 *
 *   (1) json: what is read, and each thing the strict reader refuses
 *   (2) json: the string quoter
 *   (3) urls: loopback http only, ports, targets
 *   (4) coding: form encoding and percent decoding
 *   (5) the client: an answer framed by length, by chunks and by the close; a header found by name, case aside
 *   (6) WWW-Authenticate parameters: quoted strings read as a unit */
#define _POSIX_C_SOURCE 200809L
#include "harness.h"

#include "../fc_json.h"

static bool parses(const char *s) {
    char err[100];
    fcj *v = fcj_parse(s, strlen(s), err, sizeof err);
    bool ok = v != NULL;
    fcj_free(v);
    return ok;
}

static void test_json(void) {
    char err[100];
    const char *doc = "{\"a\":[1,-2,{\"b\":\"x\\u00e9\\n\"}],\"t\":true,\"n\":null,\"s\":\"\\ud83d\\ude00\"}";
    fcj *v = fcj_parse(doc, strlen(doc), err, sizeof err);
    CHECK(v != NULL, "(1) a document with nesting, escapes and a surrogate pair is read: %s", err);
    int64_t i = 0;
    bool b = false;
    CHECK(fcj_kind_of(v) == FCJ_OBJ && fcj_len(v) == 4, "(1) an object of four members");
    CHECK(fcj_int(fcj_at(fcj_get(v, "a"), 1), &i) && i == -2, "(1) an integer is read");
    CHECK(fcj_bool(fcj_get(v, "t"), &b) && b, "(1) true is read");
    CHECK(fcj_kind_of(fcj_get(v, "n")) == FCJ_NULL && fcj_get(v, "n") != NULL, "(1) null is a member that is null");
    const char *x = fcj_get_str(fcj_at(fcj_get(v, "a"), 2), "b");
    CHECK(x && strcmp(x, "x\xc3\xa9\n") == 0, "(1) \\u00e9 and \\n decode to UTF-8 and a newline");
    const char *e = fcj_get_str(v, "s");
    CHECK(e && strcmp(e, "\xf0\x9f\x98\x80") == 0, "(1) a surrogate pair decodes to one code point");
    CHECK(fcj_get(v, "zz") == NULL && fcj_str(fcj_get(v, "t")) == NULL && fcj_at(fcj_get(v, "a"), 9) == NULL, "(1) a missing key, a wrong kind and a bad index are NULL");
    fcj_free(v);

    CHECK(parses(" [ ] ") && parses("{}") && parses("0") && parses("-0.5e+3") && parses("\"\""), "(1) the small valid documents");
    CHECK(!parses(""), "(1) nothing is not a document");
    CHECK(!parses("{} x"), "(1) bytes after the value are refused");
    CHECK(!parses("{\"a\":1,\"a\":2}"), "(1) a duplicate key is refused");
    CHECK(!parses("{\"a\":1,}") && !parses("[1,]") && !parses("[1 2]") && !parses("{\"a\" 1}"), "(1) a trailing comma, a missing comma and a missing colon are refused");
    CHECK(!parses("01") && !parses("1.") && !parses("-") && !parses("1e") && !parses("+1") && !parses(".5"), "(1) numbers outside JSON's grammar are refused");
    CHECK(!parses("\"a\nb\"") && !parses("\"a\tb\""), "(1) a raw control byte in a string is refused");
    CHECK(!parses("\"\\x\"") && !parses("\"\\u12\"") && !parses("\"\\u12g4\""), "(1) a bad escape is refused");
    CHECK(!parses("\"\\ud83d\"") && !parses("\"\\ude00\"") && !parses("\"\\ud83d\\u0041\""), "(1) a lone or mismatched surrogate is refused");
    CHECK(!parses("\"\\u0000\""), "(1) a NUL escape is refused (a C string cannot hold it)");
    CHECK(!parses("\"\xc0\xaf\"") && !parses("\"\xed\xa0\x80\"") && !parses("\"\xf4\x90\x80\x80\"") && !parses("\"\xe2\x82\""), "(1) overlong, surrogate, out-of-range and cut UTF-8 are refused");
    CHECK(parses("\"\xe2\x82\xac\""), "(1) well-formed UTF-8 is kept");
    CHECK(!parses("tru") && !parses("nul") && !parses("falsey"), "(1) a cut or longer literal is refused");
    char deep[200];
    memset(deep, '[', 40);
    memset(deep + 40, ']', 40);
    deep[80] = 0;
    CHECK(!parses(deep), "(1) 40 levels of nesting are refused");
    memset(deep, '[', 30);
    memset(deep + 30, ']', 30);
    deep[60] = 0;
    CHECK(parses(deep), "(1) 30 levels are read");
    v = fcj_parse("123456789012", 12, err, sizeof err);
    CHECK(fcj_int(v, &i) && i == 123456789012LL, "(1) a large integer");
    fcj_free(v);
    v = fcj_parse("1.5", 3, err, sizeof err);
    CHECK(!fcj_int(v, &i), "(1) a fraction is not an integer");
    fcj_free(v);
    v = fcj_parse("[\"a\",\"b\"]", 9, err, sizeof err);
    CHECK(fcj_has_str(v, "b") && !fcj_has_str(v, "c"), "(1) a string is found in an array");
    fcj_free(v);

    char q[64];
    CHECK(fcj_quote(q, sizeof q, "a\"b\\c\n\x01") == 17 && strcmp(q, "\"a\\\"b\\\\c\\n\\u0001\"") == 0, "(2) quote, backslash, newline and a control byte are escaped (%s)", q);
    CHECK(fcj_quote(q, 4, "abcdef") == 8 && strcmp(q, "\"ab") == 0, "(2) a short buffer gets the needed length back and a cut, ended string");
}

static void test_urls(void) {
    fc_url u;
    char err[200];
    CHECK(fc_url_parse("http://127.0.0.1:8642/mcp?a=b#frag", &u, err, sizeof err) && u.port == 8642 && strcmp(u.host, "127.0.0.1") == 0 &&
              strcmp(u.target, "/mcp?a=b") == 0,
          "(3) host, port, target; the fragment is dropped (%s)", u.target);
    CHECK(fc_url_parse("http://localhost/x", &u, err, sizeof err) && u.port == 80 && strcmp(u.target, "/x") == 0, "(3) localhost, port 80 by default");
    CHECK(fc_url_parse("http://127.0.0.1", &u, err, sizeof err) && strcmp(u.target, "/") == 0, "(3) no path is /");
    CHECK(fc_url_parse("http://127.0.0.1?q=1", &u, err, sizeof err) && strcmp(u.target, "/?q=1") == 0, "(3) a query with no path is /?q");
    CHECK(!fc_url_parse("https://127.0.0.1/", &u, err, sizeof err) && strstr(err, "only http://"), "(3) https is refused");
    CHECK(!fc_url_parse("http://example.com/", &u, err, sizeof err) && strstr(err, "not loopback"), "(3) another host is refused");
    CHECK(!fc_url_parse("http://127.0.0.1.evil.example/", &u, err, sizeof err), "(3) a host that begins like loopback is refused");
    CHECK(!fc_url_parse("http://127.0.0.1@evil.example/", &u, err, sizeof err), "(3) userinfo is refused");
    CHECK(!fc_url_parse("http://127.0.0.1:0/", &u, err, sizeof err) && !fc_url_parse("http://127.0.0.1:65536/", &u, err, sizeof err) &&
              !fc_url_parse("http://127.0.0.1:80x/", &u, err, sizeof err) && !fc_url_parse("http://127.0.0.1:/", &u, err, sizeof err),
          "(3) a port out of range or not a number is refused");
    char far[2300];
    snprintf(far, sizeof far, "http://127.0.0.1/%02100d", 1);
    CHECK(!fc_url_parse(far, &u, err, sizeof err), "(3) a target past its buffer is refused");
    CHECK(!fc_url_parse("http://127.0.0.1/a b", &u, err, sizeof err) && !fc_url_parse("http://127.0.0.1/a\r\nX-Evil: 1", &u, err, sizeof err) &&
              !fc_url_parse("http://127.0.0.1/a\x01", &u, err, sizeof err) && !fc_url_parse("http://127.0.0.1/a\x7f", &u, err, sizeof err) &&
              !fc_url_parse("http://127.0.0.1/?q=a\tb", &u, err, sizeof err),
          "(3) a blank or a control byte in the target is refused (header injection into the request line)");
    CHECK(fc_url_parse("http://127.0.0.1/a%20b%0d%0a?q=%7f#frag ment", &u, err, sizeof err) && strcmp(u.target, "/a%20b%0d%0a?q=%7f") == 0,
          "(3) an encoded blank or CRLF is fine, and bytes in the fragment (never sent) are not looked at");
    fc_resp r;
    CHECK(!fc_http("GET", "http://127.0.0.1:1/a\r\nX: y", NULL, NULL, 0, 1000, &r, err, sizeof err) && strstr(err, "control byte"),
          "(3) fc_http refuses such a URL before it connects");
}

static void test_coding(void) {
    fc_buf b = { 0 };
    fc_form_add(&b, "a", "x y&z=1~._-");
    fc_form_add(&b, "b", "\xc3\xa9");
    CHECK(strcmp(fc_buf_cstr(&b), "a=x%20y%26z%3D1~._-&b=%C3%A9") == 0, "(4) a form is percent-encoded and joined with & (%s)", fc_buf_cstr(&b));
    fc_buf_free(&b);
    char o[32];
    CHECK(fc_pct_decode("a%20b+c%2Fd", 11, o, sizeof o) && strcmp(o, "a b c/d") == 0, "(4) %%XX and + decode");
    CHECK(!fc_pct_decode("a%2", 3, o, sizeof o) && !fc_pct_decode("a%zz", 4, o, sizeof o) && !fc_pct_decode("%", 1, o, sizeof o), "(4) a cut or bad escape is refused");
    CHECK(!fc_pct_decode("abcdef", 6, o, 6) && fc_pct_decode("abcde", 5, o, 6), "(4) the output must hold the text and its NUL");
}

/* A server that answers one request with `answer` and, when close_after, hangs up. */
static pid_t canned(int *port, const char *answer) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t n = sizeof a;
    if (lfd < 0 || bind(lfd, (struct sockaddr *)&a, sizeof a) != 0 || listen(lfd, 4) != 0 || getsockname(lfd, (struct sockaddr *)&a, &n) != 0) return -1;
    *port = ntohs(a.sin_port);
    pid_t pid = fork();
    if (pid == 0) {
        int c = accept(lfd, NULL, NULL);
        char buf[2048];
        if (c >= 0) {
            recv(c, buf, sizeof buf, 0);
            send(c, answer, strlen(answer), MSG_NOSIGNAL);
            close(c);
        }
        _exit(0);
    }
    close(lfd);
    return pid;
}

static bool fetch(const char *answer, fc_resp *r, char *err, size_t cap) {
    int port;
    pid_t pid = canned(&port, answer);
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%d/", port);
    bool ok = fc_http("GET", url, NULL, NULL, 0, 3000, r, err, cap);
    waitpid(pid, NULL, 0);
    return ok;
}

static void test_client(void) {
    fc_resp r;
    char err[200], v[100];
    CHECK(fetch("HTTP/1.1 201 Created\r\nContent-Length: 5\r\nX-A: one\r\nx-a: two\r\n\r\nhello", &r, err, sizeof err) && r.status == 201 &&
              r.body.len == 5 && memcmp(r.body.p, "hello", 5) == 0,
          "(5) an answer framed by Content-Length: %s", err);
    CHECK(fc_header(&r, "X-A", v, sizeof v) && strcmp(v, "one") == 0 && fc_header_nth(&r, "X-A", 1, v, sizeof v) && strcmp(v, "two") == 0 &&
              !fc_header_nth(&r, "X-A", 2, v, sizeof v) && !fc_header(&r, "X-B", v, sizeof v),
          "(5) a header is found by name, case aside, the nth of repeats too");
    CHECK(!fc_header(&r, "X-A", v, 3), "(5) a header that does not fit is not cut");
    fc_resp_free(&r);
    CHECK(fetch("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n4;ext=1\r\ndefg\r\n0\r\n\r\n", &r, err, sizeof err) && r.body.len == 7 &&
              memcmp(r.body.p, "abcdefg", 7) == 0,
          "(5) a chunked body is decoded: %s", err);
    fc_resp_free(&r);
    CHECK(!fetch("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab", &r, err, sizeof err), "(5) a chunked body cut short is an error");
    CHECK(!fetch("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3x\r\nabc\r\n0\r\n\r\n", &r, err, sizeof err), "(5) a chunk size with trailing junk is an error");
    CHECK(!fetch("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\nabc\r\n0\r\n\r\n", &r, err, sizeof err), "(5) an empty chunk size is an error");
    CHECK(!fetch("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", &r, err, sizeof err) && strstr(err, "after Content-Length"),
          "(5) a close before Content-Length bytes arrived is an error (%s)", err);
    CHECK(!fetch("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef", &r, err, sizeof err) && strstr(err, "after Content-Length"),
          "(5) bytes past Content-Length are an error (%s)", err);
    CHECK(!fetch("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", &r, err, sizeof err) && strstr(err, "conflicting Content-Length"),
          "(5) two different Content-Length headers are an error (%s)", err);
    CHECK(fetch("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc", &r, err, sizeof err) && r.body.len == 3,
          "(5) two equal Content-Length headers are one length: %s", err);
    fc_resp_free(&r);
    CHECK(!fetch("HTTP/1.1 200 OK\r\nContent-Length: 3x\r\n\r\nabc", &r, err, sizeof err), "(5) a Content-Length that is not all digits is an error");
    CHECK(!fetch("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXX0\r\n\r\n", &r, err, sizeof err) && strstr(err, "chunked"),
          "(5) a chunk whose data is not followed by a CRLF is an error (%s)", err);
    CHECK(!fetch("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunkedx\r\n\r\n3\r\nabc\r\n0\r\n\r\n", &r, err, sizeof err) && strstr(err, "Transfer-Encoding"),
          "(5) Transfer-Encoding that only begins with chunked is an error (%s)", err);
    CHECK(!fetch("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", &r, err, sizeof err), "(5) a list of codings is an error");
    CHECK(fetch("HTTP/1.1 200 OK\r\nTransfer-Encoding: CHUNKED \r\n\r\n3\r\nabc\r\n0\r\n\r\n", &r, err, sizeof err) && r.body.len == 3,
          "(5) chunked is the whole token, case aside, blanks around it allowed: %s", err);
    fc_resp_free(&r);
    CHECK(fetch("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil the close", &r, err, sizeof err) && r.body.len == 15, "(5) a body with no framing runs to the close");
    fc_resp_free(&r);
    CHECK(!fetch("garbage\r\n\r\n", &r, err, sizeof err) && strstr(err, "malformed"), "(5) a malformed status line is an error");
    CHECK(fetch("HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n", &r, err, sizeof err) && r.status == 302, "(5) a redirect is an answer, not followed");
    fc_resp_free(&r);
    CHECK(!fc_http("GET", "http://127.0.0.1:1/", NULL, NULL, 0, 1000, &r, err, sizeof err) && strstr(err, "connect"), "(5) a refused connection is an error");
}

static void test_auth_param(void) {
    char v[100];
    const char *h = "Bearer realm=\"x\", resource_metadata=\"http://h/p?a=b, c\", scope=\"mcp other\"";
    CHECK(fc_auth_param(h, "resource_metadata", v, sizeof v) && strcmp(v, "http://h/p?a=b, c") == 0, "(6) a quoted value is read whole, a comma inside it included");
    CHECK(fc_auth_param(h, "scope", v, sizeof v) && strcmp(v, "mcp other") == 0, "(6) the next parameter is found after it");
    CHECK(fc_auth_param("Bearer realm=\"x, scope=\", scope=\"mcp\"", "scope", v, sizeof v) && strcmp(v, "mcp") == 0,
          "(6) a name inside a quoted value is not a parameter (the real one after it is)");
    CHECK(!fc_auth_param("Bearer error_description=\"a, scope=\\\"x\\\"\"", "scope", v, sizeof v), "(6) an escaped-quote string holding `, scope=\"x\"` has no scope parameter");
    CHECK(fc_auth_param("Bearer realm=\"a\\\"b\\\\c\"", "realm", v, sizeof v) && strcmp(v, "a\"b\\c") == 0, "(6) backslash escapes in a quoted string are undone");
    CHECK(!fc_auth_param("Bearer xscope=\"y\"", "scope", v, sizeof v) && !fc_auth_param("Bearer scopes=\"y\"", "scope", v, sizeof v), "(6) the name is matched whole");
    CHECK(fc_auth_param("Bearer SCOPE=mcp, a=b", "scope", v, sizeof v) && strcmp(v, "mcp") == 0, "(6) the name is matched case aside, and a token is a value");
    CHECK(fc_auth_param("Bearer scope = \"m\"", "scope", v, sizeof v) && strcmp(v, "m") == 0, "(6) blanks around the equals sign are allowed");
    CHECK(!fc_auth_param("Bearer scope=\"never closed", "scope", v, sizeof v), "(6) a quoted string that never closes is no value");
    CHECK(!fc_auth_param("Bearer scope=\"mcp\"", "scope", v, 3) && !fc_auth_param("Bearer", "scope", v, sizeof v) && !fc_auth_param("", "scope", v, sizeof v),
          "(6) a value that does not fit, and a header with no parameters, are not found");
}

int main(void) {
    test_json();
    test_urls();
    test_coding();
    test_client();
    test_auth_param();
    printf(fails ? "test_units: %d FAILED\n" : "test_units: ok (%d failed)\n", fails);
    return fails ? 1 : 0;
}
