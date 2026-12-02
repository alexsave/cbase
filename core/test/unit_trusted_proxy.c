// unit_trusted_proxy.c - the trusted proxy list (net/trusted_proxy.h): what its parse takes and
// refuses, what its matcher says, the client address read from a Forwarded or X-Forwarded-For
// chain, and cb_viewer_key's use of them: a header is believed from a configured proxy and from
// no one else.
#include "t.h"

#include "cbase/provider.h"
#include "config.h"
#include "ctx.h"
#include "net/http.h"
#include "net/trusted_proxy.h"
#include "rate_limits.h"

#include <string.h>

static cb_proxy_list parsed(const char *s) {
    cb_proxy_list l;
    char err[200];
    bool ok = cb_proxy_list_parse(s, &l, err, sizeof err);
    if (!ok) fprintf(stderr, "     refused: [%s]: %s\n", s, err);
    T_CHECK(ok);
    return l;
}

static void refused(const char *s, const char *words) {
    cb_proxy_list l;
    char err[200] = "";
    bool ok = cb_proxy_list_parse(s, &l, err, sizeof err);
    if (ok) fprintf(stderr, "     taken: [%s]\n", s);
    T_CHECK(!ok);
    T_EQ_INT(l.n, 0);                                  // a refusal leaves the empty list
    if (words && !strstr(err, words)) fprintf(stderr, "     sentence [%s] lacks [%s]\n", err, words);
    T_CHECK(!words || strstr(err, words) != NULL);
}

static void the_list_takes(void) {
    T_EQ_INT(parsed("").n, 0);
    T_EQ_INT(parsed("   \t ").n, 0);                   // all blank is empty
    T_EQ_INT(parsed(NULL).n, 0);
    T_EQ_INT(parsed("10.0.0.1").n, 1);
    T_EQ_INT(parsed("10.0.0.0/8").n, 1);
    T_EQ_INT(parsed("10.0.0.0/0").n, 1);
    T_EQ_INT(parsed("10.0.0.0/32").n, 1);
    T_EQ_INT(parsed("2001:db8::1").n, 1);
    T_EQ_INT(parsed("2001:db8::/32").n, 1);
    T_EQ_INT(parsed("::/0").n, 1);
    T_EQ_INT(parsed("::1/128").n, 1);
    T_EQ_INT(parsed("  10.0.0.0/8 ,\t2001:db8::/32 , 192.0.2.1  ").n, 3);   // blanks around an entry
    T_EQ_INT(parsed("10.0.0.0/8,10.0.0.0/8").n, 2);    // a repeat is harmless
    char sixteen[200] = "";
    for (int i = 0; i < CB_PROXY_MAX; i++) {
        char one[32];
        snprintf(one, sizeof one, "%s10.0.0.%d", i ? "," : "", i);
        strcat(sixteen, one);
    }
    T_EQ_INT(parsed(sixteen).n, CB_PROXY_MAX);
    cb_proxy_list m = parsed("::ffff:10.0.0.0/104");   // a mapped entry is the IPv4 it maps
    T_EQ_INT(m.e[0].family, 4);
    T_EQ_INT(m.e[0].prefix, 8);
}

static void the_list_refuses(void) {
    refused("10.0.0.256", "10.0.0.256");
    refused("not-an-ip", "not-an-ip");
    refused("10.0.0.1:80", "10.0.0.1:80");             // no port
    refused("[::1]", "[::1]");                         // no brackets
    refused("10.0.0.0/33", "10.0.0.0/33");             // prefix past the family
    refused("2001:db8::/129", "2001:db8::/129");
    refused("10.0.0.0/-1", "prefix");
    refused("10.0.0.0/+8", "prefix");
    refused("10.0.0.0/08x", "prefix");
    refused("10.0.0.0/", "prefix");
    refused("10.0.0.0/1000", "prefix");
    refused("10.0.0.0/8/8", "prefix");
    refused("10.0.0.1,,10.0.0.2", "empty entry");
    refused("10.0.0.1,", "empty entry");
    refused(",10.0.0.1", "empty entry");
    refused("10.0.0.1 10.0.0.2", "10.0.0.1 10.0.0.2");  // blanks do not separate
    refused("::ffff:10.0.0.0/64", "IPv4-mapped");
    refused("10.0.0.1,bad,10.0.0.2", "bad");           // the sentence names the entry
    char seventeen[300] = "";
    for (int i = 0; i < CB_PROXY_MAX + 1; i++) {
        char one[32];
        snprintf(one, sizeof one, "%s10.0.0.%d", i ? "," : "", i);
        strcat(seventeen, one);
    }
    refused(seventeen, "more than 16");
    char longone[200];
    memset(longone, '1', sizeof longone - 1);
    longone[sizeof longone - 1] = 0;
    refused(longone, "too long");
}

static void the_matcher(void) {
    cb_proxy_list l = parsed("10.0.0.0/8,192.0.2.7,2001:db8::/32,fd00::1");
    T_CHECK(cb_proxy_list_has(&l, "10.1.2.3"));
    T_CHECK(cb_proxy_list_has(&l, "10.255.255.255"));
    T_CHECK(!cb_proxy_list_has(&l, "11.0.0.1"));
    T_CHECK(cb_proxy_list_has(&l, "192.0.2.7"));       // a host entry matches that host only
    T_CHECK(!cb_proxy_list_has(&l, "192.0.2.8"));
    T_CHECK(cb_proxy_list_has(&l, "2001:db8:ffff::5"));
    T_CHECK(!cb_proxy_list_has(&l, "2001:db9::1"));
    T_CHECK(cb_proxy_list_has(&l, "fd00::1"));
    T_CHECK(!cb_proxy_list_has(&l, "fd00::2"));
    T_CHECK(cb_proxy_list_has(&l, "::ffff:10.1.2.3"));  // a dual-stack socket's spelling of an IPv4 peer
    T_CHECK(!cb_proxy_list_has(&l, "::ffff:11.1.2.3"));
    T_CHECK(!cb_proxy_list_has(&l, "10.0.0.1:80"));     // bare addresses only
    T_CHECK(!cb_proxy_list_has(&l, "[2001:db8::1]"));
    T_CHECK(!cb_proxy_list_has(&l, ""));
    T_CHECK(!cb_proxy_list_has(&l, "garbage"));
    T_CHECK(!cb_proxy_list_has(&l, NULL));
    // The family decides: 0.0.0.0/0 holds no IPv6 address and ::/0 no IPv4 one.
    cb_proxy_list v4all = parsed("0.0.0.0/0"), v6all = parsed("::/0");
    T_CHECK(cb_proxy_list_has(&v4all, "203.0.113.9") && !cb_proxy_list_has(&v4all, "2001:db8::1"));
    T_CHECK(cb_proxy_list_has(&v6all, "2001:db8::1") && !cb_proxy_list_has(&v6all, "203.0.113.9"));
    // A prefix that is not a byte boundary, and host bits written in an entry are ignored.
    cb_proxy_list odd = parsed("172.16.5.9/12");
    T_CHECK(cb_proxy_list_has(&odd, "172.31.255.255") && !cb_proxy_list_has(&odd, "172.32.0.0") && cb_proxy_list_has(&odd, "172.16.0.0"));
    cb_proxy_list empty = parsed("");
    T_CHECK(!cb_proxy_list_has(&empty, "10.0.0.1"));
    T_CHECK(!cb_proxy_list_has(NULL, "10.0.0.1"));
}

// cb_forwarded_client's answer, or "-" when it refuses.
static const char *client(const char *fwd, const char *xff, const cb_proxy_list *l) {
    static char out[64];
    memset(out, 'x', sizeof out);
    bool ok = cb_forwarded_client(fwd, xff, l, out, sizeof out);
    if (!ok) T_CHECK(out[0] == 0);                     // a refusal leaves it empty
    return ok ? out : "-";
}

static void the_chain_right_to_left(void) {
    cb_proxy_list l = parsed("10.0.0.0/8,192.0.2.1");
    // The nearest untrusted entry from the right is the client.
    T_EQ_STR(client(NULL, "203.0.113.7", &l), "203.0.113.7");
    T_EQ_STR(client(NULL, "203.0.113.7, 10.0.0.5", &l), "203.0.113.7");
    T_EQ_STR(client(NULL, "203.0.113.7,10.0.0.5,192.0.2.1", &l), "203.0.113.7");
    // A spoofed leftmost entry is not believed: the one our own proxy appended wins.
    T_EQ_STR(client(NULL, "6.6.6.6, 203.0.113.7, 10.0.0.5", &l), "203.0.113.7");
    T_EQ_STR(client(NULL, "6.6.6.6, 7.7.7.7", &l), "7.7.7.7");
    // Every entry trusted: the leftmost.
    T_EQ_STR(client(NULL, "10.0.0.9, 10.0.0.5", &l), "10.0.0.9");
    T_EQ_STR(client(NULL, "10.0.0.9", &l), "10.0.0.9");
    // The empty list trusts no entry: the right-most one stands.
    cb_proxy_list none = parsed("");
    T_EQ_STR(client(NULL, "6.6.6.6, 203.0.113.7", &none), "203.0.113.7");
    // Ports and canonical text.
    T_EQ_STR(client(NULL, "203.0.113.7:4711", &l), "203.0.113.7");
    T_EQ_STR(client(NULL, "2001:DB8:0:0:0:0:0:1", &l), "2001:db8::1");
    T_EQ_STR(client(NULL, "[2001:db8::1]:443", &l), "2001:db8::1");
    T_EQ_STR(client(NULL, "[2001:db8::1]", &l), "2001:db8::1");
    T_EQ_STR(client(NULL, "  203.0.113.7  ,   10.0.0.5  ", &l), "203.0.113.7");
    // A trusted IPv6 proxy.
    cb_proxy_list l6 = parsed("2001:db8::/32");
    T_EQ_STR(client(NULL, "203.0.113.7, 2001:db8::9", &l6), "203.0.113.7");
}

static void forwarded_header(void) {
    cb_proxy_list l = parsed("10.0.0.0/8");
    T_EQ_STR(client("for=203.0.113.7", NULL, &l), "203.0.113.7");
    T_EQ_STR(client("For=203.0.113.7;proto=https;by=10.0.0.1", NULL, &l), "203.0.113.7");   // the name is case-blind
    T_EQ_STR(client("proto=https;for=203.0.113.7", NULL, &l), "203.0.113.7");
    T_EQ_STR(client("for=203.0.113.7, for=10.0.0.5", NULL, &l), "203.0.113.7");
    T_EQ_STR(client("for=6.6.6.6, for=203.0.113.7;by=10.0.0.9, for=10.0.0.5", NULL, &l), "203.0.113.7");
    T_EQ_STR(client("for=\"203.0.113.7:4711\"", NULL, &l), "203.0.113.7");
    T_EQ_STR(client("for=203.0.113.7:4711", NULL, &l), "203.0.113.7");
    // IPv6 comes quoted and bracketed.
    T_EQ_STR(client("for=\"[2001:db8:cafe::17]:4711\"", NULL, &l), "2001:db8:cafe::17");
    T_EQ_STR(client("for=\"[2001:db8:cafe::17]\"", NULL, &l), "2001:db8:cafe::17");
    T_EQ_STR(client("for=\"[2001:db8:cafe::17]\", for=10.1.1.1", NULL, &l), "2001:db8:cafe::17");
    // A comma or semicolon inside a quoted string is not a separator.
    T_EQ_STR(client("for=\"[2001:db8::1]:80\";by=\"a,b;c\", for=10.0.0.2", NULL, &l), "2001:db8::1");
    // A for= inside a quoted string of another parameter is that string's text, not a hop.
    T_EQ_STR(client("for=203.0.113.7;by=\"x, for=6.6.6.6\", for=10.0.0.5", NULL, &l), "203.0.113.7");
    T_EQ_STR(client("for=203.0.113.7;by=\"x;for=6.6.6.6\"", NULL, &l), "203.0.113.7");
    // Forwarded wins over X-Forwarded-For when it has a for=; an element with none is passed over.
    T_EQ_STR(client("for=203.0.113.7", "198.51.100.1", &l), "203.0.113.7");
    T_EQ_STR(client("proto=https", "198.51.100.1", &l), "198.51.100.1");
    T_EQ_STR(client("", "198.51.100.1", &l), "198.51.100.1");
    T_EQ_STR(client("proto=https, for=203.0.113.7, by=10.0.0.1", "198.51.100.1", &l), "203.0.113.7");
    // Every for= trusted: the leftmost.
    T_EQ_STR(client("for=10.0.0.9, for=10.0.0.5", NULL, &l), "10.0.0.9");
}

static void the_chain_refuses(void) {
    cb_proxy_list l = parsed("10.0.0.0/8");
    T_EQ_STR(client(NULL, NULL, &l), "-");
    T_EQ_STR(client("", "", &l), "-");
    T_EQ_STR(client(NULL, "   ", &l), "-");
    T_EQ_STR(client(NULL, "garbage", &l), "-");
    T_EQ_STR(client(NULL, "203.0.113.7, garbage", &l), "-");          // the entry nearest to us is not an address
    T_EQ_STR(client(NULL, "203.0.113.7,", &l), "-");                  // empty entry on the right
    T_EQ_STR(client(NULL, ",203.0.113.7", &l), "203.0.113.7");        // an empty one beyond the client is never reached
    T_EQ_STR(client(NULL, "203.0.113.7:0", &l), "-");                 // port out of range
    T_EQ_STR(client(NULL, "203.0.113.7:65536", &l), "-");
    T_EQ_STR(client(NULL, "203.0.113.256", &l), "-");
    T_EQ_STR(client(NULL, "[2001:db8::1", &l), "-");                  // unclosed bracket
    T_EQ_STR(client(NULL, "[203.0.113.7]", &l), "-");                 // a bracket holds IPv6 only
    T_EQ_STR(client(NULL, "[2001:db8::1]x", &l), "-");
    T_EQ_STR(client(NULL, "unknown", &l), "-");
    T_EQ_STR(client("for=unknown", NULL, &l), "-");
    T_EQ_STR(client("for=_hidden", NULL, &l), "-");                   // obfuscated
    T_EQ_STR(client("for=\"_hidden\"", NULL, &l), "-");
    T_EQ_STR(client("for=_hidden:80", NULL, &l), "-");
    T_EQ_STR(client("for=UNKNOWN", NULL, &l), "-");
    T_EQ_STR(client("for=203.0.113.7, for=unknown", NULL, &l), "-");  // an obfuscated hop nearest to us ends the walk
    T_EQ_STR(client("for=unknown, for=10.0.0.5", NULL, &l), "-");     // ... even behind a trusted one
    T_EQ_STR(client("for=2001:db8::1", NULL, &l), "-");               // an IPv6 address needs its brackets in Forwarded
    T_EQ_STR(client("for=\"2001:db8::1\"", NULL, &l), "-");
    T_EQ_STR(client("for=[2001:db8::1]", NULL, &l), "2001:db8::1");   // (the bracket is a legal token byte here: lenient)
    T_EQ_STR(client("for=", NULL, &l), "-");
    T_EQ_STR(client("for=\"\"", NULL, &l), "-");
    T_EQ_STR(client("for=\"203.0.113.7", NULL, &l), "-");             // unclosed quote
    T_EQ_STR(client("for=203.0.113.7\"", NULL, &l), "-");
    T_EQ_STR(client("for=\"203.0.\\113.7\"", NULL, &l), "-");         // an escape in an address
    T_EQ_STR(client("for=203.0.113.7;for=198.51.100.1", NULL, &l), "-");   // twice in one element
    T_EQ_STR(client("for=a b", NULL, &l), "-");
    // A bad Forwarded does not fall through to a possibly forged X-Forwarded-For.
    T_EQ_STR(client("for=unknown", "198.51.100.1", &l), "-");
    // A chain of more than 64 hops is refused whole.
    char many[600] = "";
    for (int i = 0; i < 65; i++) strcat(many, i ? ",1.1.1.1" : "1.1.1.1");
    T_EQ_STR(client(NULL, many, &l), "-");
    T_EQ_STR(client(NULL, many + 8, &l), "1.1.1.1");                  // 64 are taken
    char manyfor[900] = "";
    for (int i = 0; i < 65; i++) strcat(manyfor, i ? ",for=1.1.1.1" : "for=1.1.1.1");
    T_EQ_STR(client(manyfor, NULL, &l), "-");                         // the same bound on Forwarded
    T_EQ_STR(client(manyfor + 11, NULL, &l), "1.1.1.1");
    // A cap too small for the address.
    char tiny[4];
    T_CHECK(!cb_forwarded_client(NULL, "203.0.113.7", &l, tiny, sizeof tiny));
    T_EQ_INT(tiny[0], 0);
    T_CHECK(!cb_forwarded_client(NULL, "203.0.113.7", &l, tiny, 0));
}

// ---- cb_viewer_key -------------------------------------------------------------------------

static const cb_provider P_SERVE = { .name = "unit-serve" };

static void key(const cb_config *cfg, const char *peer, const char *fwd, const char *xff, const char *xff2, char *out, size_t cap) {
    cb_http_req req;
    memset(&req, 0, sizeof req);
    if (xff) req.headers[req.n_headers++] = (cb_http_header){ "X-Forwarded-For", xff };
    if (fwd) req.headers[req.n_headers++] = (cb_http_header){ "forwarded", fwd };
    if (xff2) req.headers[req.n_headers++] = (cb_http_header){ "x-forwarded-for", xff2 };
    snprintf(req.peer, sizeof req.peer, "%s", peer);
    cb_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = cfg;
    ctx.prov = &P_SERVE;
    cb_viewer_key(&ctx, &req, out, cap);
}

static void configured(cb_config *c, const char *proxies) {
    memset(c, 0, sizeof *c);
    char err[200];
    T_CHECK(cb_proxy_list_parse(proxies, &c->trusted_proxies, err, sizeof err));
}

static void viewer_key_behind_a_proxy(void) {
    char k[64];
    cb_config c;
    configured(&c, "10.0.0.0/8, 2001:db8:aaaa::/48");
    // A peer outside the list: its headers are a client's to forge.
    key(&c, "198.51.100.9:5555", NULL, "6.6.6.6", NULL, k, sizeof k);
    T_EQ_STR(k, "198.51.100.9");
    key(&c, "198.51.100.9:5555", "for=6.6.6.6", NULL, NULL, k, sizeof k);
    T_EQ_STR(k, "198.51.100.9");
    key(&c, "198.51.100.9", NULL, "10.0.0.5, 6.6.6.6", NULL, k, sizeof k);
    T_EQ_STR(k, "198.51.100.9");
    // A peer inside it: the chain's client.
    key(&c, "10.0.0.5:5555", NULL, "203.0.113.7", NULL, k, sizeof k);
    T_EQ_STR(k, "203.0.113.7");
    key(&c, "10.0.0.5", NULL, "6.6.6.6, 203.0.113.7", NULL, k, sizeof k);
    T_EQ_STR(k, "203.0.113.7");
    key(&c, "10.0.0.5:5555", "for=203.0.113.7", "6.6.6.6", NULL, k, sizeof k);
    T_EQ_STR(k, "203.0.113.7");
    key(&c, "[2001:db8:aaaa::1]:5555", NULL, "203.0.113.7", NULL, k, sizeof k);
    T_EQ_STR(k, "203.0.113.7");
    key(&c, "2001:db8:aaaa::1", NULL, "203.0.113.7", NULL, k, sizeof k);
    T_EQ_STR(k, "203.0.113.7");
    key(&c, "::ffff:10.0.0.5", NULL, "203.0.113.7", NULL, k, sizeof k);   // a dual-stack socket's peer
    T_EQ_STR(k, "203.0.113.7");
    // An IPv6 client is cut to its /64 like any other key.
    key(&c, "10.0.0.5", "for=\"[2001:db8:1:2:3:4:5:6]:9\"", NULL, NULL, k, sizeof k);
    T_EQ_STR(k, "2001:db8:1:2::/64");
    // A trusted peer whose header is no address: the peer.
    key(&c, "10.0.0.5", NULL, "garbage", NULL, k, sizeof k);
    T_EQ_STR(k, "10.0.0.5");
    key(&c, "10.0.0.5", "for=_hidden", NULL, NULL, k, sizeof k);
    T_EQ_STR(k, "10.0.0.5");
    // A trusted peer with no header: the peer.
    key(&c, "10.0.0.5", NULL, NULL, NULL, k, sizeof k);
    T_EQ_STR(k, "10.0.0.5");
    // Two X-Forwarded-For lines are one list: a client's first line does not hide the proxy's.
    key(&c, "10.0.0.5", NULL, "6.6.6.6", "203.0.113.7", k, sizeof k);
    T_EQ_STR(k, "203.0.113.7");
    // A cap of 0 writes nothing; a small cap holds a NUL.
    key(&c, "10.0.0.5", NULL, "203.0.113.7", NULL, k, 0);
    char s[5];
    key(&c, "10.0.0.5", NULL, "203.0.113.7", NULL, s, sizeof s);
    T_CHECK(memchr(s, 0, sizeof s) != NULL);
}

static void viewer_key_with_no_proxies(void) {
    char k[64];
    cb_config c;
    configured(&c, "");
    // The empty list believes no header, from anyone, whatever the peer is.
    key(&c, "10.0.0.5:5555", NULL, "203.0.113.7", NULL, k, sizeof k);
    T_EQ_STR(k, "10.0.0.5");
    key(&c, "10.0.0.5:5555", "for=203.0.113.7", "203.0.113.7", NULL, k, sizeof k);
    T_EQ_STR(k, "10.0.0.5");
    key(&c, "127.0.0.1:1", NULL, "203.0.113.7", NULL, k, sizeof k);
    T_EQ_STR(k, "127.0.0.1");
}

int main(void) {
    T_RUN(the_list_takes);
    T_RUN(the_list_refuses);
    T_RUN(the_matcher);
    T_RUN(the_chain_right_to_left);
    T_RUN(forwarded_header);
    T_RUN(the_chain_refuses);
    T_RUN(viewer_key_behind_a_proxy);
    T_RUN(viewer_key_with_no_proxies);
    return T_DONE();
}
