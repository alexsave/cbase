// unit_oauth_redirect.c - redirect URIs (oauth/redirect.h): the parse and each refusal, the
// registration allow list compared on parsed parts (the host tricks that a string prefix would
// pass), and the exact-match rule at /authorize.
#include "t.h"

#include "oauth/redirect.h"

#include <stdlib.h>
#include <string.h>

#define ALLOW "https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback,http://localhost,http://127.0.0.1"

static void takes(const char *uri) {
    cb_redirect r;
    bool ok = cb_redirect_parse(uri, &r);
    if (!ok) fprintf(stderr, "     refused: [%s]\n", uri);
    T_CHECK(ok);
}

static void refuses(const char *uri) {
    cb_redirect r;
    bool ok = cb_redirect_parse(uri, &r);
    if (ok) fprintf(stderr, "     taken: [%s]\n", uri);
    T_CHECK(!ok);
    T_EQ_INT(r.port, -1);                      // a refusal leaves the empty value
    T_CHECK(r.host[0] == 0 && r.path[0] == 0 && r.scheme[0] == 0);
}

static void parse_parts(void) {
    cb_redirect r;
    T_CHECK(cb_redirect_parse("https://claude.ai/api/mcp/auth_callback", &r));
    T_EQ_STR(r.scheme, "https");
    T_EQ_STR(r.host, "claude.ai");
    T_EQ_INT(r.port, -1);
    T_EQ_STR(r.path, "/api/mcp/auth_callback");
    T_CHECK(r.https && !r.loopback && !r.has_query);
    T_CHECK(cb_redirect_parse("http://localhost:8080/callback?x=1&y=2", &r));
    T_EQ_STR(r.scheme, "http");
    T_EQ_STR(r.host, "localhost");
    T_EQ_INT(r.port, 8080);
    T_EQ_STR(r.path, "/callback");
    T_CHECK(!r.https && r.loopback && r.has_query);
    T_CHECK(cb_redirect_parse("http://[::1]:5/", &r));
    T_EQ_STR(r.host, "[::1]");
    T_EQ_INT(r.port, 5);
    T_CHECK(r.loopback);
    T_CHECK(cb_redirect_parse("HTTPS://Claude.AI/Cb", &r));   // scheme lowercased, host and path as written
    T_EQ_STR(r.scheme, "https");
    T_EQ_STR(r.host, "Claude.AI");
    T_EQ_STR(r.path, "/Cb");
    T_CHECK(cb_redirect_parse("https://a.example", &r));
    T_EQ_STR(r.path, "");
    T_CHECK(cb_redirect_parse("https://a.example?x=1", &r));
    T_EQ_STR(r.path, "");
    T_CHECK(r.has_query);
    T_CHECK(cb_redirect_parse("http://LOCALHOST:65535/x", &r));
    T_CHECK(r.loopback);
    T_EQ_INT(r.port, 65535);
}

static void parse_takes(void) {
    takes("https://claude.ai/api/mcp/auth_callback");
    takes("https://a.example:443/x");
    takes("https://a.example:1/x");
    takes("https://a.example:00080/x");
    takes("http://127.0.0.1:12345/callback");
    takes("http://localhost/");
    takes("http://[::1]/cb");
    takes("https://a.example/a%2Fb/c?next=%2Fx");
    takes("https://a.example/a..b/.hidden/..x/x..");     // dots inside a segment are only dots
    takes("https://xn--e1afmkfd.example/cb");
    takes("https://1.2.3.4/cb");                          // an IPv4 over https is allowed by shape
    char big[260];
    memset(big, 'a', sizeof big);
    memcpy(big, "https://a.example/", 18);
    big[255] = 0;
    takes(big);                                           // exactly 255
}

static void parse_refuses(void) {
    refuses(NULL);
    refuses("");
    char big[260];
    memset(big, 'a', sizeof big);
    memcpy(big, "https://a.example/", 18);
    big[256] = 0;
    refuses(big);                                         // 256
    refuses("ftp://a.example/x");
    refuses("javascript:alert(1)");
    refuses("claude://callback");
    refuses("//a.example/x");
    refuses("/relative");
    refuses("https:/a.example/x");
    refuses("https:a.example/x");
    refuses("https://");
    refuses("https:///x");
    refuses("https://:443/x");
    refuses("https://user@a.example/x");                  // userinfo
    refuses("https://user:pw@a.example/x");
    refuses("https://a.example@evil.test/x");
    refuses("http://localhost:80@evil.test/");
    refuses("http://127.0.0.1@evil.test/");
    refuses("https://a.example/x#frag");                  // a fragment
    refuses("https://a.example/x#");
    refuses("https://a.example#frag");
    refuses("https://a.example/x?q=1#frag");
    refuses("https://a.example/x y");                     // blanks and controls
    refuses("https://a.example/x\ty");
    refuses("https://a.example/x\ny");
    refuses("https://a.example/x\r\nLocation: y");
    refuses("https://a.example/x\x01");
    refuses("https://a.example/x\x7f");
    refuses("https://a.example/\xc3\xa9");                // non-ASCII
    refuses("https://a.example\\@evil.test/");            // backslash
    refuses("https://a.example/x\\y");
    refuses("https://a.example/x\"y");                    // quote and angle brackets
    refuses("https://a.example/x<y");
    refuses("https://a.example/x>y");
    refuses(" https://a.example/x");
    refuses("https://a.example/x ");
    refuses("https://a_b.example/x");                     // host bytes
    refuses("https://a.example%2eevil.test/x");
    refuses("https://a.exa mple/x");
    refuses("https://a.example:/x");                      // ports
    refuses("https://a.example:0/x");
    refuses("https://a.example:65536/x");
    refuses("https://a.example:99999/x");
    refuses("https://a.example:123456/x");
    refuses("https://a.example:-1/x");
    refuses("https://a.example:+1/x");
    refuses("https://a.example:1e3/x");
    refuses("https://a.example:80:80/x");
    refuses("https://a.example:http/x");
    refuses("https://[::1/x");                            // IPv6 literal shapes
    refuses("https://[]/x");
    refuses("https://[::1]x/x");
    refuses("https://[::1]x80/x");
    refuses("https://a.example:000080/x");                // plain digits, five at most
    refuses("https://[::1]:/x");
    refuses("https://[zz]/x");
    refuses("https://[::1%25eth0]/x");
    refuses("http://a.example/x");                        // http off loopback
    refuses("http://localhost.evil.test/x");
    refuses("http://127.0.0.1.evil.test/x");
    refuses("http://127.0.0.2/x");
    refuses("http://[::2]/x");
    refuses("http://0.0.0.0/x");
    refuses("http://localhost./x");
    refuses("http://0x7f.0.0.1/x");
    refuses("https://a.example/a/../b");                  // dot segments
    refuses("https://a.example/a/./b");
    refuses("https://a.example/..");
    refuses("https://a.example/.");
    refuses("https://a.example/a/%2e%2e/b");
    refuses("https://a.example/a/%2E./b");
    refuses("https://a.example/a/.%2e");
    refuses("https://a.example/a/%2e/b");
    refuses("https://a.example/a/..?x=1");
}

static bool reg(const char *uri) { return cb_redirect_registerable(uri, ALLOW); }

static void registerable_allows(void) {
    T_CHECK(reg("https://claude.ai/api/mcp/auth_callback"));
    T_CHECK(reg("https://claude.com/api/mcp/auth_callback"));
    T_CHECK(reg("https://claude.ai/api/mcp/auth_callback/"));            // continues at a '/'
    T_CHECK(reg("https://claude.ai/api/mcp/auth_callback/x?y=1"));
    T_CHECK(reg("https://claude.ai/api/mcp/auth_callback?y=1"));
    T_CHECK(reg("HTTPS://CLAUDE.AI/api/mcp/auth_callback"));              // scheme and host case-insensitive
    T_CHECK(reg("http://localhost"));                                      // loopback: any port, any path
    T_CHECK(reg("http://localhost/"));
    T_CHECK(reg("http://localhost:1/x"));
    T_CHECK(reg("http://localhost:65535/callback"));
    T_CHECK(reg("http://localhost:54321/callback?x=1"));
    T_CHECK(reg("http://LOCALHOST:8080/callback"));
    T_CHECK(reg("http://127.0.0.1:3000/callback"));
    T_CHECK(reg("http://127.0.0.1/"));
    T_CHECK(!reg("http://[::1]:3000/callback"));                           // not in this list
    T_CHECK(cb_redirect_registerable("http://[::1]:3000/callback", "http://[::1]"));
    T_CHECK(cb_redirect_registerable("http://[::1]/", "http://[::1]"));
    T_CHECK(cb_redirect_registerable("http://localhost:9/x", "  http://localhost  "));   // blanks around an entry
    T_CHECK(cb_redirect_registerable("https://b.example/x", "https://a.example/x,\thttps://b.example/ , http://localhost"));
}

static void registerable_refuses(void) {
    // the host tricks a string prefix passes
    T_CHECK(!reg("http://localhost.evil.test"));
    T_CHECK(!reg("http://localhost.evil.test/callback"));
    T_CHECK(!reg("http://localhostevil.test/"));
    T_CHECK(!reg("http://localhost@evil.test/"));
    T_CHECK(!reg("http://127.0.0.1@evil.test"));
    T_CHECK(!reg("http://127.0.0.1.evil.test/"));
    T_CHECK(!reg("http://127.0.0.10/"));
    T_CHECK(!reg("http://localhost:80@evil.test/"));
    T_CHECK(!reg("http://localhost:80@evil.test:80/"));
    T_CHECK(!reg("http://localhost%2eevil.test/"));
    T_CHECK(!reg("http://localhost\\@evil.test/"));
    T_CHECK(!reg("http://evil.test/http://localhost"));
    T_CHECK(!reg("http://evil.test?http://localhost"));
    T_CHECK(!reg("https://localhost:8080/x"));                             // the scheme must agree
    T_CHECK(!reg("https://127.0.0.1/x"));
    T_CHECK(!reg("http://claude.ai/api/mcp/auth_callback"));
    // the https entries
    T_CHECK(!reg("https://claude.ai/API/mcp/auth_callback"));                // paths are case-sensitive
    T_CHECK(!reg("https://claude.ai/api/mcp/auth_callback2"));
    T_CHECK(!reg("https://claude.ai/api/mcp/auth_callbackX/x"));
    T_CHECK(!reg("https://claude.ai/api/mcp/auth_callbac"));
    T_CHECK(!reg("https://claude.ai/api/mcp"));
    T_CHECK(!reg("https://claude.ai/"));
    T_CHECK(!reg("https://claude.ai"));
    T_CHECK(!reg("https://claude.ai/other"));
    T_CHECK(!reg("https://claude.ai:443/api/mcp/auth_callback"));           // an explicit port is another origin string
    T_CHECK(!reg("https://claude.ai:8443/api/mcp/auth_callback"));
    T_CHECK(!reg("https://claude.ai.evil.test/api/mcp/auth_callback"));
    T_CHECK(!reg("https://evilclaude.ai/api/mcp/auth_callback"));
    T_CHECK(!reg("https://sub.claude.ai/api/mcp/auth_callback"));
    T_CHECK(!reg("https://claude.ai@evil.test/api/mcp/auth_callback"));
    T_CHECK(!reg("https://claude.ai/api/mcp/auth_callback/../../evil"));     // dot segments never parse
    T_CHECK(!reg("https://claude.ai/api/mcp/auth_callback/%2e%2e/x"));
    T_CHECK(!reg("https://claude.ai/api/mcp/auth_callback#frag"));
    T_CHECK(!reg("https://claude.ai/api/mcp/auth_callback\r\nX: y"));
    // not a URI, or no list
    T_CHECK(!reg(NULL));
    T_CHECK(!reg(""));
    T_CHECK(!reg("claude.ai"));
    T_CHECK(!reg("javascript:alert(1)"));
    T_CHECK(!cb_redirect_registerable("http://localhost", NULL));
    T_CHECK(!cb_redirect_registerable("http://localhost", ""));
    T_CHECK(!cb_redirect_registerable("http://localhost", " , ,"));
}

static void registerable_entries(void) {
    // an entry that does not parse or has a query matches nothing, and the entries after it still count
    T_CHECK(!cb_redirect_registerable("https://a.example/x", "https://a.example/x?q=1"));
    T_CHECK(!cb_redirect_registerable("https://a.example/x", "ftp://a.example/x"));
    T_CHECK(!cb_redirect_registerable("https://a.example/x", "a.example"));
    T_CHECK(!cb_redirect_registerable("https://a.example/x", "https://a.example/x#f"));
    T_CHECK(cb_redirect_registerable("https://a.example/x", "ftp://a.example/x,garbage,,https://a.example/x"));
    // an entry's explicit port must match, both ways
    T_CHECK(cb_redirect_registerable("https://a.example:8443/x", "https://a.example:8443/x"));
    T_CHECK(!cb_redirect_registerable("https://a.example:8444/x", "https://a.example:8443/x"));
    T_CHECK(!cb_redirect_registerable("https://a.example/x", "https://a.example:8443/x"));
    T_CHECK(!cb_redirect_registerable("https://a.example:8443/x", "https://a.example/x"));
    // an empty or "/" path is the whole host; an entry's trailing slash is dropped
    T_CHECK(cb_redirect_registerable("https://a.example/anything/at/all?x=1", "https://a.example"));
    T_CHECK(cb_redirect_registerable("https://a.example/anything", "https://a.example/"));
    T_CHECK(cb_redirect_registerable("https://a.example", "https://a.example/"));
    T_CHECK(cb_redirect_registerable("https://a.example/app", "https://a.example/app/"));
    T_CHECK(cb_redirect_registerable("https://a.example/app/x", "https://a.example/app/"));
    T_CHECK(!cb_redirect_registerable("https://a.example/app2", "https://a.example/app/"));
    T_CHECK(!cb_redirect_registerable("https://a.example/ap", "https://a.example/app/"));
    // a loopback entry with a path keeps it, with a port of its own ignored
    T_CHECK(cb_redirect_registerable("http://localhost:9999/cb", "http://localhost:1/cb"));
    T_CHECK(cb_redirect_registerable("http://localhost:9999/cb/x", "http://localhost/cb"));
    T_CHECK(!cb_redirect_registerable("http://localhost:9999/cb2", "http://localhost/cb"));
    T_CHECK(!cb_redirect_registerable("http://localhost:9999/other", "http://localhost/cb"));
    T_CHECK(!cb_redirect_registerable("http://127.0.0.1:9999/cb", "http://localhost/cb"));
    // an entry of 255 bytes is read; a longer one is not
    char entry[400] = "https://a.example/";
    memset(entry + 18, 'p', 237);
    entry[255] = 0;
    T_CHECK(cb_redirect_registerable(entry, entry));
    entry[255] = 'p';
    entry[256] = 0;
    T_CHECK(!cb_redirect_registerable("https://a.example/x", entry));
    char list[900];
    memset(list, 'q', 600);
    memcpy(list + 600, ",https://a.example/x", 21);
    T_CHECK(cb_redirect_registerable("https://a.example/x", list));         // a 600-byte entry is skipped, not read
}

static void equal_exact(void) {
    const char *r = "https://claude.ai/api/mcp/auth_callback";
    T_CHECK(cb_redirect_equal(r, "https://claude.ai/api/mcp/auth_callback"));
    T_CHECK(!cb_redirect_equal(r, "https://claude.ai/api/mcp/auth_callback/"));          // a trailing slash
    T_CHECK(!cb_redirect_equal(r, "https://claude.ai:443/api/mcp/auth_callback"));       // another port
    T_CHECK(!cb_redirect_equal(r, "https://Claude.ai/api/mcp/auth_callback"));           // the case of the host
    T_CHECK(!cb_redirect_equal(r, "HTTPS://claude.ai/api/mcp/auth_callback"));           // the case of the scheme
    T_CHECK(!cb_redirect_equal(r, "https://claude.ai/api/mcp/Auth_callback"));           // the case of the path
    T_CHECK(!cb_redirect_equal(r, "https://claude.ai/api/mcp/auth_callback?x=1"));       // an extra query
    T_CHECK(!cb_redirect_equal(r, "https://claude.ai/api/mcp/auth_callback#f"));         // a fragment
    T_CHECK(!cb_redirect_equal(r, "https://claude.ai/api/mcp/auth%5Fcallback"));         // a percent-encoding
    T_CHECK(!cb_redirect_equal("https://a.example/a%2fb", "https://a.example/a%2Fb"));
    T_CHECK(!cb_redirect_equal("https://a.example/a%2Fb", "https://a.example/a/b"));
    T_CHECK(!cb_redirect_equal(r, "https://claude.ai/api/mcp/auth_callbac"));            // a prefix, both ways
    T_CHECK(!cb_redirect_equal("https://claude.ai/api/mcp/auth_callbac", r));
    T_CHECK(!cb_redirect_equal(r, " https://claude.ai/api/mcp/auth_callback"));
    T_CHECK(!cb_redirect_equal("http://localhost:8080/cb", "http://localhost:8081/cb"));  // a loopback port is part of it
    T_CHECK(cb_redirect_equal("http://localhost:8080/cb", "http://localhost:8080/cb"));
    T_CHECK(!cb_redirect_equal(NULL, r));
    T_CHECK(!cb_redirect_equal(r, NULL));
    T_CHECK(!cb_redirect_equal(NULL, NULL));
    T_CHECK(!cb_redirect_equal("", ""));
}

static void host_for_display(void) {
    char h[64];
    T_CHECK(cb_redirect_host("https://claude.ai/api/mcp/auth_callback", h, sizeof h));
    T_EQ_STR(h, "claude.ai");
    T_CHECK(cb_redirect_host("http://localhost:8080/cb", h, sizeof h));
    T_EQ_STR(h, "localhost");
    T_CHECK(cb_redirect_host("http://[::1]:8080/cb", h, sizeof h));
    T_EQ_STR(h, "[::1]");
    T_CHECK(cb_redirect_host("https://Claude.AI/x", h, sizeof h));
    T_EQ_STR(h, "Claude.AI");                                              // as written
    T_CHECK(cb_redirect_host("https://a.example", h, 10));                 // 9 bytes and the NUL fit exactly
    T_EQ_STR(h, "a.example");
    memset(h, 'x', sizeof h);
    T_CHECK(!cb_redirect_host("https://a.example", h, 9));                 // one short
    T_EQ_STR(h, "");
    memset(h, 'x', sizeof h);
    T_CHECK(!cb_redirect_host("https://user@a.example/x", h, sizeof h));
    T_EQ_STR(h, "");
    T_CHECK(!cb_redirect_host(NULL, h, sizeof h));
    T_CHECK(!cb_redirect_host("https://a.example", h, 0));
}

int main(void) {
    T_RUN(parse_parts);
    T_RUN(parse_takes);
    T_RUN(parse_refuses);
    T_RUN(registerable_allows);
    T_RUN(registerable_refuses);
    T_RUN(registerable_entries);
    T_RUN(equal_exact);
    T_RUN(host_for_display);
    return T_DONE();
}
