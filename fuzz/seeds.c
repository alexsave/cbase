// seeds.c - writes the seed inputs of the platform's fuzz targets into
// <dir>/<target>/ (`make fuzz-seeds`, then `make fuzz-merge` minimises them with
// what the fuzzers found; a product's own targets get theirs from its own seed
// writer, APP_FUZZ_SEEDS). Each seed is made by the code that makes the real
// thing: the DynamoDB items the store's own writers produce, the tests' recorded
// Lambda event, a real bcrypt hash and a real minted token. A
// seed that is bytes nobody sends teaches the fuzzer nothing a random byte
// would not.
//
// Seed files are named seed-<what>, so a merge keeps them recognisable.
#include "fz.h"

#include "auth/bcrypt.h"
#include "auth/jwt.h"
#include "aws_json.h"
#include "store/store_priv.h"
#include "net/ws.h"
#include "net/h2_session.h"
#include "net/hpack.h"
#include "b64/b64.h"
#include "sha256.h"

#include "mqtt/mqtt.h"
#include "hex/hex.h"
#include "util/str.h"

#include "fixture_cloudfront_event.h"


#include <errno.h>
#include <sys/stat.h>

static const char *g_root;
static int g_written;

static void put(const char *target, const char *name, const void *p, size_t n) {
    char dir[512], path[700];
    snprintf(dir, sizeof dir, "%s/%s", g_root, target);
    mkdir(dir, 0755);
    snprintf(path, sizeof path, "%s/seed-%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); exit(1); }
    if (n) fwrite(p, 1, n, f);
    fclose(f);
    g_written++;
}
static void puts_(const char *target, const char *name, const char *s) { put(target, name, s, strlen(s)); }
// A seed with one leading selector byte.
static void put1(const char *target, const char *name, uint8_t sel, const void *p, size_t n) {
    uint8_t *b = malloc(n + 1);
    b[0] = sel;
    memcpy(b + 1, p, n);
    put(target, name, b, n + 1);
    free(b);
}

#define U1 "a0000000-0000-4000-8000-000000000001"
#define U2 "a0000000-0000-4000-8000-000000000002"
#define B1 "b0000000-0000-4000-8000-000000000001"

// ---- a real game, played through the kernel ------------------------------------------------


// ---- WebAuthn: the CBOR reader and the passkey readers (fz_cbor.c, fz_webauthn.c) -----------------

static void wa_head(uint8_t *out, size_t *at, int major, uint64_t v) {
    uint8_t m = (uint8_t)(major << 5);
    if (v < 24) out[(*at)++] = m | (uint8_t)v;
    else if (v <= 0xff) { out[(*at)++] = m | 24; out[(*at)++] = (uint8_t)v; }
    else { out[(*at)++] = m | 25; out[(*at)++] = (uint8_t)(v >> 8); out[(*at)++] = (uint8_t)v; }
}
static void wa_bytes(uint8_t *out, size_t *at, const uint8_t *p, size_t n) { wa_head(out, at, 2, n); memcpy(out + *at, p, n); *at += n; }
static void wa_text(uint8_t *out, size_t *at, const char *s) { wa_head(out, at, 3, strlen(s)); memcpy(out + *at, s, strlen(s)); *at += strlen(s); }

// P-256's generator (a point on the curve, SEC 2) and RFC 8032 section 7.1 test 1's public key: real keys' shapes.
static const uint8_t P256_GX[32] = { 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
                                     0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96 };
static const uint8_t P256_GY[32] = { 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
                                     0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5 };
static const uint8_t ED_PUB[32] = { 0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
                                    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a };

static size_t wa_cose(uint8_t *out, bool ed) {
    size_t at = 0;
    if (ed) {
        wa_head(out, &at, 5, 4);
        out[at++] = 0x01; out[at++] = 0x01; out[at++] = 0x03; out[at++] = 0x27; out[at++] = 0x20; out[at++] = 0x06; out[at++] = 0x21;
        wa_bytes(out, &at, ED_PUB, 32);
        return at;
    }
    wa_head(out, &at, 5, 5);
    out[at++] = 0x01; out[at++] = 0x02; out[at++] = 0x03; out[at++] = 0x26; out[at++] = 0x20; out[at++] = 0x01; out[at++] = 0x21;
    wa_bytes(out, &at, P256_GX, 32);
    out[at++] = 0x22;
    wa_bytes(out, &at, P256_GY, 32);
    return at;
}

// Authenticator data for rp "api.example" (its SHA-256 written out), flags, a counter, and a credential when attested.
static size_t wa_auth_data(uint8_t *out, uint8_t flags, bool ed, bool ext) {
    size_t at = 32;
    sha256("api.example", 11, out);   // the fuzz target's relying party, so a registration seed reaches the key's checks
    out[at++] = flags;
    out[at++] = 0; out[at++] = 0; out[at++] = 0; out[at++] = 7;
    if (flags & 0x40) {
        memset(out + at, 0, 16);
        at += 16;
        out[at++] = 0;
        out[at++] = 16;
        for (int i = 0; i < 16; i++) out[at++] = (uint8_t)(0xc0 + i);
        at += wa_cose(out + at, ed);
    }
    if (ext) {
        wa_head(out, &at, 5, 1);
        wa_text(out, &at, "credProps");
        wa_head(out, &at, 5, 1);
        wa_text(out, &at, "rk");
        out[at++] = 0xf5;
    }
    return at;
}

static size_t wa_att_obj(uint8_t *out, const char *fmt, const uint8_t *ad, size_t ad_n) {
    size_t at = 0;
    wa_head(out, &at, 5, 3);
    wa_text(out, &at, "fmt");
    wa_text(out, &at, fmt);
    wa_text(out, &at, "attStmt");
    wa_head(out, &at, 5, 0);
    wa_text(out, &at, "authData");
    wa_bytes(out, &at, ad, ad_n);
    return at;
}

static void seeds_webauthn(void) {
    uint8_t cose[128], ad[512], att[700];
    size_t n = wa_cose(cose, false);
    put("cbor", "cose-es256", cose, n);
    put1("webauthn", "cose-es256", 1, cose, n);
    n = wa_cose(cose, true);
    put("cbor", "cose-eddsa", cose, n);
    put1("webauthn", "cose-eddsa", 1, cose, n);
    size_t adn = wa_auth_data(ad, 0x45, false, false);   // UP, UV, AT
    put1("webauthn", "auth-data-registration", 0, ad, adn);
    n = wa_att_obj(att, "none", ad, adn);
    put("cbor", "attestation-none", att, n);
    put1("webauthn", "attestation-none", 2, att, n);
    adn = wa_auth_data(ad, 0xc5, true, true);            // UP, UV, AT, ED: an EdDSA key and credProps
    put1("webauthn", "auth-data-extensions", 0, ad, adn);
    n = wa_att_obj(att, "packed", ad, adn);
    put("cbor", "attestation-packed-ed", att, n);
    put1("webauthn", "attestation-packed-ed", 2, att, n);
    adn = wa_auth_data(ad, 0x1d, false, false);           // UP, UV, BE, BS: an assertion's
    put1("webauthn", "auth-data-assertion", 0, ad, adn);
    // Mode 4's inputs: a DER-shaped ES256 signature taken whole, an EdDSA-sized one, and an edit script (flip one byte of
    // the genuine signature) for each algorithm. The genuine signatures are made by the target itself.
    static const uint8_t DER[] = { 4, 0, 0x30, 0x44, 0x02, 0x20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
                                   24, 25, 26, 27, 28, 29, 30, 31, 32, 0x02, 0x20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                                   18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };
    put("webauthn", "signature-der", DER, sizeof DER);
    uint8_t ed[2 + 64];
    ed[0] = 4;
    ed[1] = 1;
    for (int i = 0; i < 64; i++) ed[2 + i] = (uint8_t)(i * 3);
    put("webauthn", "signature-eddsa", ed, sizeof ed);
    static const uint8_t EDIT_ES[] = { 4, 2, 10, 1 }, EDIT_ED[] = { 4, 3, 5, 0x80 };
    put("webauthn", "signature-edit-es256", EDIT_ES, sizeof EDIT_ES);
    put("webauthn", "signature-edit-eddsa", EDIT_ED, sizeof EDIT_ED);
    puts_("webauthn", "client-data-get-x",
          "\x03{\"type\":\"webauthn.get\",\"challenge\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"origin\":\"https://api.example\","
          "\"crossOrigin\":false,\"other_keys_can_be_added_here\":\"do not compare clientDataJSON against a template\"}");
    puts_("webauthn", "client-data-create-x",
          "\x03{\"type\":\"webauthn.create\",\"challenge\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"origin\":\"https://api.example\"}");
    // RFC 8949 appendix A's items that this reader takes, and two it refuses.
    static const uint8_t NESTED[] = { 0x83, 0x01, 0x82, 0x02, 0x03, 0xa2, 0x61, 'a', 0x01, 0x61, 'b', 0x82, 0xf4, 0xf6 };
    put("cbor", "nested", NESTED, sizeof NESTED);
    static const uint8_t BIG[] = { 0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00 };
    put("cbor", "uint64", BIG, sizeof BIG);
    static const uint8_t INDEF[] = { 0x9f, 0x01, 0x02, 0xff };
    put("cbor", "indefinite", INDEF, sizeof INDEF);
    static const uint8_t TAGGED[] = { 0xc0, 0x74, '2', '0', '1', '3', '-', '0', '3', '-', '2', '1', 'T', '2', '0', ':', '0', '4', ':', '0', '0', 'Z' };
    put("cbor", "tagged", TAGGED, sizeof TAGGED);
}

// ---- the targets -----------------------------------------------------------------------------

static void seeds_http(void) {
    puts_("http", "get", "\x10GET /v1/games?since=3 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer abc.def.ghi\r\n\r\n");
    puts_("http", "post", "\x10POST /v1/action HTTP/1.1\r\nHost: x\r\nContent-Type: application/octet-stream\r\nContent-Length: 5\r\n\r\nhello");
    puts_("http", "upgrade", "\xffGET /mqtt HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                             "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                             "Sec-WebSocket-Protocol: mqtt\r\n\r\n");
    puts_("http", "chunked", "\x10POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
    puts_("http", "close10", "\x01HEAD / HTTP/1.0\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
}

static void seeds_ws(void) {
    uint8_t f[64];
    uint8_t mask[4] = { 1, 2, 3, 4 };
    size_t h = cb_ws_frame_header(f + 1, true, CB_WS_OP_TEXT, 5, mask);
    f[0] = 0xff;
    memcpy(f + 1 + h, "hello", 5);
    cb_ws_unmask(f + 1 + h, 5, mask);
    put("ws", "text-masked", f, 1 + h + 5);
    h = cb_ws_frame_header(f + 1, true, CB_WS_OP_CLOSE, 2, NULL);
    f[1 + h] = 0x03; f[2 + h] = 0xe8;
    put("ws", "close", f, 1 + h + 2);
    uint8_t big[600];
    big[0] = 0xff;
    h = cb_ws_frame_header(big + 1, false, CB_WS_OP_BIN, 300, mask);
    memset(big + 1 + h, 'x', 300);
    size_t at = 1 + h + 300;
    at += cb_ws_frame_header(big + at, true, CB_WS_OP_CONT, 4, mask);
    memcpy(big + at, "tail", 4);
    put("ws", "fragmented", big, at + 4);
    f[0] = 0x7f;
    h = cb_ws_frame_header(f + 1, true, CB_WS_OP_PING, 0, NULL);
    put("ws", "ping", f, 1 + h);
}

static void seeds_codec(void) {
    put1("codec", "b64", 0, "aGVsbG8gd29ybGQ=", 16);
    put1("codec", "b64url", 1, "aGVsbG8gd29ybGQ_-A", 18);
    put1("codec", "hex", 2, "\\x0102abCD", 10);
    put1("codec", "uuid", 3, U1, 36);
    put1("codec", "iso", 4, "2026-01-05 10:11:12.345678+00", 29);
    put1("codec", "isoz", 4, "2026-10-17T14:43:00Z", 20);
    put1("codec", "url", 5, "a%20b%2Fc", 9);
    put1("codec", "urlplus", 6, "a+b%3D", 6);
}

static void seeds_query(void) {
    puts_("query", "token", "token=a.b.c");
    puts_("query", "many", "select=view&game_id=eq.abc&apikey=k%20y&a=b+c&empty=&flag");
    puts_("query", "bad", "a=%zz&b=%");
}

// cb_viewer_addr_parse: [cap][text] (core/fuzz/fz_viewer_addr.c); cb_viewer_key: [mode][cap][header NUL xff NUL peer]
// (core/fuzz/fz_viewer_key.c).
#define PUT1L(t, n, sel, lit) put1(t, n, sel, lit, sizeof(lit) - 1)
static void seeds_viewer(void) {
    PUT1L("viewer_addr", "v4", 64, "203.0.113.7:50238");
    PUT1L("viewer_addr", "v4-port-1", 64, "203.0.113.7:1");
    PUT1L("viewer_addr", "v4-port-65535", 64, "203.0.113.7:65535");
    PUT1L("viewer_addr", "v4-port-0", 64, "203.0.113.7:0");
    PUT1L("viewer_addr", "v4-port-65536", 64, "203.0.113.7:65536");
    PUT1L("viewer_addr", "v4-no-port", 64, "203.0.113.7");
    PUT1L("viewer_addr", "v6-bare", 64, "2001:db8:1:2::9:50238");
    PUT1L("viewer_addr", "v6-bracket", 64, "[2001:db8:1:2::9]:50238");
    PUT1L("viewer_addr", "v6-bracket-v4", 64, "[203.0.113.7]:80");
    PUT1L("viewer_addr", "v6-unclosed", 64, "[2001:db8::1:80");
    PUT1L("viewer_addr", "v6-loopback", 64, "[::1]:80");
    PUT1L("viewer_addr", "blank", 64, "203.0.113.7:80 ");
    PUT1L("viewer_addr", "x63", 64, "1111111111111111111111111111111111111111111111111111111111111:1");
    PUT1L("viewer_addr", "x64", 64, "11111111111111111111111111111111111111111111111111111111111111:1");
    PUT1L("viewer_addr", "cap-0", 0, "203.0.113.7:80");
    PUT1L("viewer_addr", "cap-8", 8, "[2001:db8:1:2::9]:443");
    PUT1L("viewer_addr", "cap-exact", 8, "1.2.3.4:1");
    PUT1L("viewer_key", "serve-proven", 3, "\x40" "203.0.113.7:50238\0" "203.0.113.99:80\0" "130.176.0.1");
    PUT1L("viewer_key", "serve-unproven", 1, "\x40" "203.0.113.7:50238\0\0" "130.176.0.1");
    PUT1L("viewer_key", "serve-no-secret", 0, "\x40" "203.0.113.7:50238\0\0" "130.176.0.1");
    PUT1L("viewer_key", "edge", 4, "\x40" "[2001:db8:1:2::9]:443\0\0" "130.176.0.1");
    PUT1L("viewer_key", "xff-only", 3, "\x40\0" "203.0.113.99:80\0" "130.176.0.1");
    PUT1L("viewer_key", "trusted-proxy", 8, "\x40\0" "6.6.6.6, 203.0.113.7\0" "10.0.0.5:4000");
    PUT1L("viewer_key", "untrusted-peer", 8, "\x40\0" "6.6.6.6, 203.0.113.7\0" "130.176.0.1");
    PUT1L("viewer_key", "small-cap", 3, "\x08" "203.0.113.7:50238\0\0" "130.176.0.1");
}

// cb_proxy_list_parse and cb_forwarded_client: [cap][list NUL Forwarded NUL X-Forwarded-For] (core/fuzz/fz_forwarded.c).
static void seeds_forwarded(void) {
    PUT1L("forwarded", "xff-chain", 64, "10.0.0.0/8\0\0" "6.6.6.6, 203.0.113.7, 10.0.0.5");
    PUT1L("forwarded", "forwarded-v4", 64, "10.0.0.0/8\0" "for=203.0.113.7;proto=https, for=10.0.0.5\0");
    PUT1L("forwarded", "forwarded-v6", 64, "2001:db8::/32\0" "for=\"[2001:db9::17]:4711\", for=\"[2001:db8::1]\"\0");
    PUT1L("forwarded", "obfuscated", 64, "10.0.0.0/8\0" "for=_hidden, for=10.0.0.5\0");
    PUT1L("forwarded", "unknown", 64, "10.0.0.0/8\0" "for=unknown\0" "203.0.113.7");
    PUT1L("forwarded", "all-trusted", 64, "10.0.0.0/8\0\0" "10.0.0.9, 10.0.0.5");
    PUT1L("forwarded", "bad-list", 64, "10.0.0.0/33,bad,,\0\0" "203.0.113.7");
    PUT1L("forwarded", "mapped-list", 64, "::ffff:10.0.0.0/104\0\0" "203.0.113.7, ::ffff:10.0.0.5");
    PUT1L("forwarded", "quoted-comma", 64, "10.0.0.0/8\0" "for=\"[2001:db8::1]:80\";by=\"a,b;c\", for=10.0.0.2\0");
    PUT1L("forwarded", "unclosed-quote", 64, "\0" "for=\"203.0.113.7\0");
    PUT1L("forwarded", "unbracketed-v6", 64, "\0" "for=2001:db8::1\0");
    PUT1L("forwarded", "small-cap", 8, "\0\0" "[2001:db8::1]:443");
    PUT1L("forwarded", "cap-0", 0, "\0\0" "203.0.113.7");
}

// num_parse_i64: [mode][range for mode 3][text] (core/fuzz/fz_num.c).
static void seeds_num(void) {
    put1("num", "speedup", 0, "20", 2);
    put1("num", "space", 0, " 20", 3);
    put1("num", "plus", 0, "+20", 3);
    put1("num", "trailing", 0, "20x", 3);
    put1("num", "neg", 0, "-5", 2);
    put1("num", "max", 0, "9223372036854775807", 19);
    put1("num", "min", 0, "-9223372036854775808", 20);
    put1("num", "max-plus-one", 0, "9223372036854775808", 19);
    put1("num", "min-minus-one", 0, "-9223372036854775809", 20);
    put1("num", "u64-max", 0, "18446744073709551615", 20);
    put1("num", "zeros", 0, "0007", 4);
    put1("num", "neg-zero", 0, "-0", 2);
    put1("num", "empty", 0, "", 0);
    put1("num", "dash", 0, "-", 1);
    put1("num", "nul", 0, "12\0" "3", 4);
    put1("num", "after-wrap", 1, "-1", 2);
    put1("num", "cursor", 1, "42", 2);
    put1("num", "port", 2, "8443", 4);
    put1("num", "port-zero", 2, "0", 1);
    put1("num", "port-over", 2, "65536", 5);
    // Mode 3: the range from the input, little-endian lo then hi.
    uint8_t r[18];
    int64_t lo = -5, hi = 5;
    memcpy(r, &lo, 8);
    memcpy(r + 8, &hi, 8);
    memcpy(r + 16, "-5", 2);
    put1("num", "range", 3, r, 18);
    memcpy(r, &hi, 8);
    memcpy(r + 8, &lo, 8);
    r[16] = '0';
    put1("num", "range-reversed", 3, r, 17);
}

static void seeds_event(void) {
    puts_("event", "cloudfront", CLOUDFRONT_SIGNUP_EVENT);
    puts_("event", "fn-url-b64",
          "{\"version\":\"2.0\",\"rawPath\":\"/v1/action\",\"rawQueryString\":\"a=1\",\"cookies\":[\"s=1\",\"t=2\"],"
          "\"headers\":{\"authorization\":\"Bearer x.y.z\",\"content-type\":\"application/octet-stream\"},"
          "\"requestContext\":{\"http\":{\"method\":\"POST\",\"path\":\"/v1/action\"}},\"body\":\"AQIDBA==\",\"isBase64Encoded\":true}");
    puts_("event", "scan", "\"scan\"");
    puts_("event", "bot-drive", "\"bot_drive:ab12cd\"");
    puts_("event", "eventbridge", "{\"source\":\"aws.events\",\"detail-type\":\"Scheduled Event\",\"detail\":{}}");
    // The literals at the edges of jobs.h: a 63-byte key taken and a 64-byte
    // one refused, a second colon, a schedule name of 31 and 32 bytes.
    char lit[128];
    snprintf(lit, sizeof lit, "\"drive:%.63s\"", "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_");
    puts_("event", "job-key-63", lit);
    snprintf(lit, sizeof lit, "\"drive:%.64s\"", "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_x");
    puts_("event", "job-key-64", lit);
    puts_("event", "job-two-colons", "\"a:b:c\"");
    puts_("event", "schedule-31", "\"abcdefghijklmnopqrstuvwxyz_0123\"");
    puts_("event", "schedule-32", "\"abcdefghijklmnopqrstuvwxyz_01234\"");
}

// Every object under an "Item" key, anywhere in a request body: the item
// layout exactly as the store writes it, and so as DynamoDB hands it back.
static int g_n_items;
static char *g_items[64];
static void harvest(cb_span v, int depth) {
    if (depth > 12 || v.n == 0) return;
    size_t pos = 0;
    cb_span k, x;
    if (v.p[0] == '{') {
        while (dw_object_next(v, &pos, &k, &x)) {
            if (k.n == 6 && memcmp(k.p, "\"Item\"", 6) == 0 && g_n_items < 64) g_items[g_n_items++] = fz_cstr((const uint8_t *)x.p, x.n);
            harvest(x, depth + 1);
        }
    } else if (v.p[0] == '[') {
        while (dw_array_next(v, &pos, &x)) harvest(x, depth + 1);
    }
}
// The DynamoDB store itself, answering 200 "{}" to everything: every request
// body it sends is harvested, so the items are exactly the ones its writes
// put (the row codecs in store/rows_foolish.c and rows_auth.c).
static int harvest_send(void *ud, const char *target, const uint8_t *body, size_t len, int *status, cb_buf *resp) {
    (void)ud; (void)target;
    harvest(cb_span_of((const char *)body, len), 0);
    *status = 200;
    cb_buf_puts(resp, "{}");
    return CB_OK;
}

static void dynamo_items(void) {
    cb_store *st = NULL;
    if (cb_store_open_dynamo_with("cbase", harvest_send, NULL, &st) != CB_OK) abort();
    cb_user_row u;
    memset(&u, 0, sizeof u);
    snprintf(u.id, sizeof u.id, U1);
    snprintf(u.email, sizeof u.email, "ann@x.io");
    snprintf(u.password_hash, sizeof u.password_hash, "$2b$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234");
    snprintf(u.username, sizeof u.username, "ANN");
    u.created_at = 1000;
    (void)CB_STORE_CALL(st, user_create, &u);
    (void)CB_STORE_CALL(st, user_import, &u);
    cb_refresh_row rf;
    memset(&rf, 0, sizeof rf);
    memset(rf.token_hash, 'a', 64);
    snprintf(rf.user_id, sizeof rf.user_id, U1);
    snprintf(rf.session_id, sizeof rf.session_id, U2);
    rf.created_at = 5;
    rf.expires_at = 9000;
    (void)CB_STORE_CALL(st, refresh_put, &rf);
    cb_store_close(st);
}

static void seeds_dynamo(void) {
    cb_buf b;
    cb_buf_init(&b);
    for (int i = 0; i < g_n_items; i++) {
        char name[32];
        cb_buf_reset(&b);
        cb_buf_putc(&b, 0);
        cb_buf_printf(&b, "{\"Item\":%s}", g_items[i]);
        snprintf(name, sizeof name, "item-%d", i);
        put("dynamo", name, b.p, b.len);
        put("json", name, b.p, b.len);
        cb_buf_reset(&b);
        cb_buf_putc(&b, 0);
        cb_buf_printf(&b, "{\"Items\":[%s,%s],\"Count\":2,\"LastEvaluatedKey\":{\"pk\":{\"S\":\"x\"}},\"ConsumedCapacity\":{\"CapacityUnits\":1.5}}",
                      g_items[i], g_items[(i + 1) % g_n_items]);
        snprintf(name, sizeof name, "items-%d", i);
        put("dynamo", name, b.p, b.len);
        cb_buf_reset(&b);
        cb_buf_putc(&b, 0);
        cb_buf_printf(&b, "{\"Responses\":{\"cbase\":[%s]},\"UnprocessedKeys\":{}}", g_items[i]);
        snprintf(name, sizeof name, "batch-%d", i);
        put("dynamo", name, b.p, b.len);
    }
    put1("dynamo", "cond", 0x80 | 0, "{\"__type\":\"com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException\",\"message\":\"The conditional request failed\",\"Item\":{\"pk\":{\"S\":\"GAME#ab12cd\"}}}", 132);
    puts_("dynamo", "cancel",
          "\x80{\"__type\":\"com.amazonaws.dynamodb.v20120810#TransactionCanceledException\",\"message\":\"Transaction cancelled\","
          "\"CancellationReasons\":[{\"Code\":\"None\"},{\"Code\":\"ConditionalCheckFailed\",\"Item\":{\"pk\":{\"S\":\"x\"}}},{\"Code\":\"ThrottlingError\"}]}");
    puts_("dynamo", "throttle", "\x80{\"__type\":\"com.amazonaws.dynamodb.v20120810#ProvisionedThroughputExceededException\",\"message\":\"slow down\"}");
    puts_("dynamo", "describe",
          "\x01{\"Table\":{\"ProvisionedThroughput\":{\"ReadCapacityUnits\":25,\"WriteCapacityUnits\":25},"
          "\"GlobalSecondaryIndexes\":[{\"IndexName\":\"gsi1\",\"ProvisionedThroughput\":{\"ReadCapacityUnits\":5,\"WriteCapacityUnits\":5}}]}}");
    puts_("dynamo", "execute", "\x01{\"Items\":[],\"NextToken\":\"abc\"}");
    // The one-pass decode's corners (core_json.c or aws_json.c "one pass over an item"): an
    // escaped key, a type twice, a second type, an escaped slash in a blob,
    // backslash runs before a quote, an object keyed "0" in ConsumedCapacity.
    puts_("dynamo", "decode-escaped-key", "\x01{\"\\u0049tem\":{\"id\":{\"S\":\"a\\\\\\\"b\"},\"email\":{\"S\":\"e\"},\"password_hash\":{\"S\":\"h\"},\"created_at\":{\"N\":\"1\",\"N\":\"2\"}},\"ConsumedCapacity\":{\"0\":{\"CapacityUnits\":3}}}");
    puts_("dynamo", "decode-types", "\x01{\"Item\":{\"id\":{\"X\":1,\"S\":\"g\"},\"status\":{\"N\":\"1\"},\"version\":{\"N\":\"1\"},\"state\":{\"B\":\"AQ\\/9\"},\"id\":{\"S\":\"h\"},\"version\":\"7\"}}");
    puts_("dynamo", "decode-runs", "\x01{\"Items\":[{\"pk\":{\"S\":\"\\\\\\\\\"},\"sk\":{\"S\":\"\\\\\\\"\\\\\"}}],\"ConsumedCapacity\":[{\"CapacityUnits\":\"2\"}]}");
    cb_buf_free(&b);

    // The backend against a fake AWS: a program, then answers.
    // [split][program...][status pick][u16 len][body]...
    static const struct { uint8_t op; int item; } P[] = { { 0, 0 }, { 2, 3 }, { 3, -1 }, { 8, -1 }, { 11, -1 }, { 12, -1 }, { 13, -1 } };
    for (size_t i = 0; i < sizeof P / sizeof P[0]; i++) {
        cb_buf a;
        cb_buf_init(&a);
        cb_buf_putc(&a, 0);
        cb_buf_putc(&a, (char)P[i].op);
        a.p[0] = (uint8_t)((a.len) * 256 / 64);   // patched below
        size_t split = a.len;
        cb_buf body;
        cb_buf_init(&body);
        int it = P[i].item >= 0 && P[i].item < g_n_items ? P[i].item : (int)(i % (size_t)g_n_items);
        if (P[i].item >= 0) cb_buf_printf(&body, "{\"Item\":%s}", g_items[it]);
        else cb_buf_printf(&body, "{\"Items\":[%s],\"Count\":1}", g_items[it]);
        cb_buf_putc(&a, 0);
        uint16_t n = (uint16_t)body.len;
        cb_buf_putc(&a, (char)(n & 0xff));
        cb_buf_putc(&a, (char)(n >> 8));
        cb_buf_append(&a, body.p, body.len);
        // data[0] * (size - 1) / 256 + 1 == split
        size_t size = a.len;
        for (int d = 0; d < 256; d++)
            if (1 + (size_t)d * (size - 1) / 256 == split) { a.p[0] = (uint8_t)d; break; }
        char name[32];
        snprintf(name, sizeof name, "prog-%zu", i);
        put("dynamo_store", name, a.p, a.len);
        cb_buf_free(&a);
        cb_buf_free(&body);
    }
}

static void seeds_jwt(void) {
    cb_jwt_claims c;
    memset(&c, 0, sizeof c);
    snprintf(c.sub, sizeof c.sub, U1);
    snprintf(c.session_id, sizeof c.session_id, U2);
    snprintf(c.email, sizeof c.email, "ann@x.io");
    snprintf(c.username, sizeof c.username, "ANN");
    c.iat = 1790000000;
    c.exp = 1790003600;
    char tok[CB_JWT_MAX + 1];
    tok[0] = 0;
    int n = cb_jwt_mint("fuzz-secret-fuzz-secret-fuzz-secret!", &c, tok + 1, sizeof tok - 1);
    put("jwt", "minted", tok, (size_t)n + 1);
    // Version 2 (the OAuth token): the minted text, then payloads the target MAC's (odd selector) with the
    // tail wrong in each way, then the claims shape (0x80, fields cut at 0xFF).
    snprintf(c.aud, sizeof c.aud, "https://mcp.example/mcp");
    snprintf(c.scope, sizeof c.scope, "read write");
    n = cb_jwt_mint("fuzz-secret-fuzz-secret-fuzz-secret!", &c, tok + 1, sizeof tok - 1);
    put("jwt", "v2-minted", tok, (size_t)n + 1);
    {
        uint8_t pl[160];
        size_t o = 0;
        pl[o++] = 1;   // the selector: a payload to MAC
        pl[o++] = 2;   // version
        for (int i = 0; i < 32; i++) pl[o++] = (uint8_t)(0xA0 + (i < 16 ? 0 : 1) + (i % 16 == 15 ? 1 : 0));   // sub, session id
        const uint64_t iat = 1790000000, exp = 1790003600;
        for (int i = 0; i < 8; i++) pl[o++] = (uint8_t)(iat >> (56 - 8 * i));
        for (int i = 0; i < 8; i++) pl[o++] = (uint8_t)(exp >> (56 - 8 * i));
        pl[o++] = 8; memcpy(pl + o, "ann@x.io", 8); o += 8;
        pl[o++] = 3; memcpy(pl + o, "ANN", 3); o += 3;
        const size_t tail = o;
        pl[o++] = 23; memcpy(pl + o, "https://mcp.example/mcp", 23); o += 23;
        pl[o++] = 10; memcpy(pl + o, "read write", 10); o += 10;
        put("jwt", "v2-valid", pl, o);
        pl[o] = 0;
        put("jwt", "v2-scope-trailing-byte", pl, o + 1);
        uint8_t keep = pl[tail];
        pl[tail] = 200;   // aud_len runs past the end
        put("jwt", "v2-aud-overrun", pl, o);
        pl[tail] = keep;
        pl[tail + 1 + 23] = 11;   // scope_len one more than is there
        put("jwt", "v2-scope-overrun", pl, o);
        pl[tail + 1 + 23] = 10;
        pl[tail] = 0; pl[tail + 1] = 0;   // an empty audience in a version 2 token
        put("jwt", "v2-empty-aud", pl, tail + 2);
        pl[tail] = 0; pl[tail + 1] = 4; memcpy(pl + tail + 2, "read", 4);   // and a scope behind it
        put("jwt", "v2-empty-aud-scope", pl, tail + 6);
        pl[tail] = keep;
        pl[tail + 1 + 23] = 10;
        memcpy(pl + tail + 1, "https://mcp.example/mcp", 23);
        pl[tail + 1] = 0x01;   // a control byte in the audience
        put("jwt", "v2-aud-control", pl, o);
        pl[tail + 1] = 0x7f;
        put("jwt", "v2-aud-del", pl, o);
        pl[tail + 1] = 'h';
        pl[tail + 1 + 23 + 1 + 5] = ' ';   // "read  write": a double space in the scope
        put("jwt", "v2-scope-double-space", pl, o);
        pl[tail + 1 + 23 + 1 + 5] = 'w';
        pl[1] = 3;   // version 3
        put("jwt", "v3", pl, o);
        pl[1] = 1;   // a version 1 payload with the v2 tail behind it
        put("jwt", "v1-with-tail", pl, o);
    }
    put("jwt", "claims-v2", "\x80" "ann@x.io\xff" "ANN\xff" "https://mcp.example/mcp\xff" "read write", 1 + 8 + 1 + 3 + 1 + 23 + 1 + 10);
    put("jwt", "claims-v1", "\x80" "ann@x.io\xff" "ANN\xff\xff", 1 + 8 + 1 + 3 + 1 + 1);
    put("jwt", "claims-scope-no-aud", "\x80" "ann@x.io\xff" "ANN\xff\xff" "read", 1 + 8 + 1 + 3 + 1 + 1 + 4);
    put("jwt", "claims-del-in-aud", "\x80" "a@x.io\xff" "A\xff" "https://r\x7f.example", 1 + 6 + 1 + 1 + 1 + 14);
    put("jwt", "claims-bad-scope", "\x80" "a@x.io\xff" "A\xff" "https://r.example\xff" "read  write", 1 + 6 + 1 + 1 + 1 + 17 + 1 + 11);
    puts_("json", "admin-query", "\x00{\"statement\":\"SELECT 1\",\"confirm\":\"yes \\u00e9\"}");
    puts_("json", "admin-id", "\x00{\"id\":\"" U1 "\"}");
}

static void seeds_bcrypt(void) {
    char h[CB_BCRYPT_HASH_LEN + 1];
    if (cb_bcrypt_hash("password", 4, h) != 0) { fprintf(stderr, "seeds: bcrypt failed\n"); exit(1); }
    char b[128];
    int n = snprintf(b, sizeof b, "%s%cpassword", h, 0);
    put("bcrypt", "cost4", b, (size_t)n);
    puts_("bcrypt", "gotrue", "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234");
}

static void seeds_https(void) {
    puts_("https_response", "len", "\x00HTTP/1.1 200 OK\r\nContent-Type: application/x-amz-json-1.0\r\nContent-Length: 2\r\n\r\n{}");
    puts_("https_response", "chunked", "\x00HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nTrailer: x\r\n\r\n");
    puts_("https_response", "eof", "\x02HTTP/1.1 202 Accepted\r\nConnection: close\r\n\r\nbody to the close");
    puts_("https_response", "head", "\x01HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n");
    puts_("https_response", "nobody", "\x00HTTP/1.1 204 No Content\r\n\r\n");
}

// The sequence target's programs (fz_sequence.c): op = 12 * user + step.
#define OP(user, step) (uint8_t)(12 * (user) + (step))

// The MQTT codec, the hub's side and the IoT authorizer's request: packets the
// shared codec writes, a whole session as WebSocket messages, and the event IoT
// documents with a real token's shape.
static void seeds_mqtt(void) {
    uint8_t b[2048], all[4096];
    const char *uid = U1;
    char id[64], tok[64], topic[96];
    snprintf(id, sizeof id, "%s-seed", uid);
    snprintf(tok, sizeof tok, "tok-%s", uid);
    snprintf(topic, sizeof topic, "u/%s/#", uid);
    MqttTopic t[2] = { { topic, (int)strlen(topic), 0 }, { "s/ab12cd", 8, 0 } };
    // Client packets, back to back (mode 1), and server packets (mode 0).
    int at = 0;
    all[at++] = 0x11;
    at += mqtt_write_connect(all + at, (int)sizeof all - at, id, (int)strlen(id), 60, "token", 5, (const uint8_t *)tok, (int)strlen(tok));
    at += mqtt_write_subscribe(all + at, (int)sizeof all - at, 1, t, 2);
    at += mqtt_write_unsubscribe(all + at, (int)sizeof all - at, 2, t, 1);
    at += mqtt_write_bare(all + at, (int)sizeof all - at, MQTT_PINGREQ);
    at += mqtt_write_bare(all + at, (int)sizeof all - at, MQTT_DISCONNECT);
    put("mqtt", "client-stream", all, (size_t)at);
    at = 0;
    all[at++] = 0x10;
    static const uint8_t codes[] = { 0, MQTT_SUBACK_FAILURE };
    at += mqtt_write_connack(all + at, (int)sizeof all - at, 0, 0);
    at += mqtt_write_suback(all + at, (int)sizeof all - at, 1, codes, 2);
    snprintf(topic, sizeof topic, "u/%s/v", uid);
    static const uint8_t push[] = { 1, 0x21, 6, 'a', 'b', '1', '2', 'c', 'd', 7, 0, 0, 0, 1, 0, 0, 0, 0xee };
    at += mqtt_write_publish(all + at, (int)sizeof all - at, topic, (int)strlen(topic), push, sizeof push);
    at += mqtt_write_unsuback(all + at, (int)sizeof all - at, 2);
    at += mqtt_write_bare(all + at, (int)sizeof all - at, MQTT_PINGRESP);
    put("mqtt", "server-stream", all, (size_t)at);
    static const char match[] = "\x02u/+/c/#\0u/a/c/g1";
    put("mqtt", "match", match, sizeof match - 1);
    // The hub: [query token?] then messages of [length/8][time step][bytes].
    at = 0;
    all[at++] = 0;
    int parts[4], np = 0;
    parts[np++] = mqtt_write_connect(b, sizeof b, id, (int)strlen(id), 60, "token", 5, (const uint8_t *)tok, (int)strlen(tok));
    for (int i = 0; i < 1; i++) {
        all[at++] = (uint8_t)((parts[0] - 1) / 8);
        all[at++] = 0;
        memcpy(all + at, b, (size_t)parts[0]);
        at += parts[0];
    }
    int n = mqtt_write_subscribe(b, sizeof b, 1, t, 2);
    all[at++] = (uint8_t)((n - 1) / 8);
    all[at++] = 0;
    memcpy(all + at, b, (size_t)n);
    at += n;
    n = mqtt_write_bare(b, sizeof b, MQTT_PINGREQ);
    all[at++] = 0;
    all[at++] = 0;
    memcpy(all + at, b, (size_t)n);
    at += n;
    put("mqtt_hub", "session", all, (size_t)at);
    // The authorizer: the request IoT documents, the token as the MQTT password.
    char pw64[128], ev[1024];
    b64_encode((const uint8_t *)tok, strlen(tok), pw64, sizeof pw64);
    snprintf(ev, sizeof ev,
             "{\"token\":\"\",\"signatureVerified\":false,\"protocols\":[\"tls\",\"http\",\"mqtt\"],"
             "\"protocolData\":{\"tls\":{\"serverName\":\"api.foolish.cards\"},\"http\":{\"headers\":"
             "{\"X-Cbase-Origin\":\"0123456789abcdef0123456789abcdef\"},\"queryString\":"
             "\"?x-amz-customauthorizer-name=cbase-stream\"},\"mqtt\":{\"username\":\"token\",\"password\":\"%s\","
             "\"clientId\":\"%s\"}},\"connectionMetadata\":{\"id\":\"c1\"}}",
             pw64, id);
    puts_("iot_auth", "connect", ev);
    puts_("event", "iot-connect", ev);   // the Lambda's own decoder takes the same event
    snprintf(ev, sizeof ev, "{\"protocolData\":{\"http\":{\"headers\":{},\"queryString\":\"?token=%s\"}}}", tok);
    puts_("iot_auth", "query-token", ev);
}

// ---- HTTP/2: HPACK blocks and a server's frames ---------------------------------------------
// RFC 7541's own examples (C.3 to C.6: a peer's blocks on one connection, its table filled,
// evicted and named by index), a table size update, and a gRPC request as the client's
// encoder writes it.
static size_t unhex(const char *h, uint8_t *out, size_t cap) {
    size_t n = 0;
    for (; *h && n < cap; h++) {
        if (*h == ' ') continue;
        unsigned v;
        if (sscanf(h, "%2x", &v) != 1) break;
        out[n++] = (uint8_t)v;
        h++;
    }
    return n;
}

// fz_hpack's input: the table selector, then each block as <u16 length><bytes>.
static void hpack_seed(const char *name, uint8_t sel, const char *const *blocks, int n) {
    cb_buf b;
    cb_buf_init(&b);
    cb_buf_putc(&b, (char)sel);
    for (int i = 0; i < n; i++) {
        uint8_t raw[512];
        size_t k = unhex(blocks[i], raw, sizeof raw);
        uint8_t len[2] = { (uint8_t)k, (uint8_t)(k >> 8) };
        cb_buf_append(&b, len, 2);
        cb_buf_append(&b, raw, k);
    }
    put("hpack", name, b.p, b.len);
    cb_buf_free(&b);
}

static void seeds_hpack(void) {
    static const char *const c3[] = {
        "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
        "8286 84be 5808 6e6f 2d63 6163 6865",
        "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
    };
    static const char *const c4[] = {
        "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
        "8286 84be 5886 a8eb 1064 9cbf",
        "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
    };
    static const char *const c5[] = {
        "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3120 474d"
        " 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
        "4803 3330 37c1 c0bf",
        "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3220 474d 54c0 5a04 677a 6970 7738 666f"
        " 6f3d 4153 444a 4b48 514b 425a 584f 5157 454f 5049 5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 3630 303b"
        " 2076 6572 7369 6f6e 3d31",
    };
    static const char *const c6[] = {
        "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7"
        " 8f0b 97c8 e9ae 82ae 43d3",
        "4883 640e ffc1 c0bf",
        "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335"
        " dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07",
    };
    static const char *const resize[] = {
        "400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572", "20 3fe1 1f 82", "3f0f be",
    };
    hpack_seed("c3-requests", 0, c3, 3);
    hpack_seed("c4-requests-huffman", 0, c4, 3);
    hpack_seed("c5-responses", 2, c5, 3);
    hpack_seed("c6-responses-huffman", 2, c6, 3);
    hpack_seed("table-size-update", 0, resize, 3);
    // Never-indexed literals, one of a pair the static table holds (:method GET): the
    // encoder must keep it a never-indexed literal, not the index.
    static const char *const never[] = { "1203 4745 54 1f00 0673 6563 7265 74", "82" };
    hpack_seed("never-indexed", 0, never, 2);
    // A gRPC request as the client writes it: static indexes, never-indexed literals, Huffman.
    cb_buf blk, b;
    cb_buf_init(&blk);
    cb_buf_init(&b);
    cb_hpack_encode(&blk, ":method", 7, "POST", 4, false);
    cb_hpack_encode(&blk, ":scheme", 7, "https", 5, false);
    cb_hpack_encode(&blk, ":path", 5, "/google.ai.generativelanguage.v1beta.GenerativeService/GenerateContent", 70, false);
    cb_hpack_encode(&blk, "content-type", 12, "application/grpc", 16, false);
    cb_hpack_encode(&blk, "te", 2, "trailers", 8, false);
    cb_hpack_encode(&blk, "grpc-timeout", 12, "60000m", 6, false);
    cb_hpack_encode(&blk, "x-goog-api-key", 14, "AIzaSyExampleExampleExample", 27, true);
    cb_buf_putc(&b, 0);
    uint8_t len[2] = { (uint8_t)blk.len, (uint8_t)(blk.len >> 8) };
    cb_buf_append(&b, len, 2);
    cb_buf_append(&b, blk.p, blk.len);
    put("hpack", "grpc-request", b.p, b.len);
    cb_buf_free(&blk);
    cb_buf_free(&b);
}

// fz_h2_session's input: <mode><k>, then the peer's bytes as pieces <u8 length><bytes>.
static void h2_seed(const char *name, uint8_t mode, uint8_t k, const cb_buf *peer, size_t piece) {
    cb_buf b;
    cb_buf_init(&b);
    cb_buf_putc(&b, (char)mode);
    cb_buf_putc(&b, (char)k);
    for (size_t at = 0; at < peer->len; at += piece) {
        size_t n = peer->len - at < piece ? peer->len - at : piece;
        cb_buf_putc(&b, (char)n);
        cb_buf_append(&b, peer->p + at, n);
    }
    put("h2_session", name, b.p, b.len);
    cb_buf_free(&b);
}

static void h2_headers(cb_buf *out, uint32_t stream, bool end, const char *const *kv, int n) {
    cb_buf blk;
    cb_buf_init(&blk);
    for (int i = 0; i < n; i++)
        cb_hpack_encode(&blk, kv[2 * i], strlen(kv[2 * i]), kv[2 * i + 1], strlen(kv[2 * i + 1]), false);
    cb_h2_frame_headers(out, stream, blk.p, blk.len, end, CB_H2_DEFAULT_FRAME);
    cb_buf_free(&blk);
}

static void h2_data(cb_buf *out, uint32_t stream, const void *p, size_t n, bool end) {
    cb_h2_frame_head(out, (uint32_t)n, CB_H2_DATA, end ? CB_H2_F_END_STREAM : 0, stream);
    cb_buf_append(out, p, n);
}

static void seeds_h2_session(void) {
    static const char *const head[] = { ":status", "200", "content-type", "application/grpc" };
    static const char *const ok[] = { "grpc-status", "0" };
    static const char *const quota[] = { ":status", "200", "content-type", "application/grpc", "grpc-status", "8",
                                         "grpc-message", "quota%20used", "grpc-status-details-bin", "CAgSBHF1b3Q" };
    static const uint8_t msg[] = { 0, 0, 0, 0, 3, 'h', 'e', 'y' };
    uint8_t opaque[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    // Both answered: stream 1 with a body and trailers, stream 3 trailers-only; the server's
    // ACK, a PING and window updates around them.
    cb_buf p;
    cb_buf_init(&p);
    cb_h2_frame_settings(&p, NULL, NULL, 0, true);
    cb_h2_frame_ping(&p, opaque, false);
    cb_h2_frame_u32(&p, CB_H2_WINDOW_UPDATE, 0, 1 << 20);
    cb_h2_frame_u32(&p, CB_H2_WINDOW_UPDATE, 1, 1 << 20);
    h2_headers(&p, 1, false, head, 2);
    h2_data(&p, 1, msg, sizeof msg, false);
    h2_headers(&p, 1, true, ok, 1);
    h2_headers(&p, 3, true, quota, 5);
    h2_seed("answered", 0, 0, &p, 255);
    h2_seed("answered-small-pieces", 0, 0, &p, 7);
    h2_seed("answered-refusing", 3, 1, &p, 64);
    // A body over 100 bytes, refused by the caller, then the other stream cancelled.
    cb_buf_reset(&p);
    cb_h2_frame_settings(&p, NULL, NULL, 0, true);
    h2_headers(&p, 1, false, head, 2);
    static uint8_t big[300];
    h2_data(&p, 1, big, sizeof big, true);
    h2_headers(&p, 3, false, head, 2);
    h2_seed("body-refused-then-cancel", 5, 2, &p, 200);
    // Refused and gone away: a REFUSED_STREAM, then a GOAWAY below stream 3.
    cb_buf_reset(&p);
    cb_h2_frame_settings(&p, NULL, NULL, 0, true);
    cb_h2_frame_u32(&p, CB_H2_RST_STREAM, 1, CB_H2_REFUSED_STREAM);
    cb_h2_frame_goaway(&p, 1, CB_H2_NO_ERROR);
    h2_seed("refused-goaway", 0, 0, &p, 255);
    // One stream at a time: the GET waits, then the GOAWAY (or the end) ends it waiting.
    h2_seed("one-at-a-time-goaway", 16, 0, &p, 255);
    cb_buf_reset(&p);
    cb_h2_frame_settings(&p, NULL, NULL, 0, true);
    h2_headers(&p, 1, false, head, 2);
    h2_data(&p, 1, msg, sizeof msg, false);
    h2_seed("one-at-a-time-cut", 16 | 4, 0, &p, 9);
    // A server with settings of its own (a stream limit of 1, a small window), then a
    // CONTINUATION-split block, then a protocol error (DATA on stream 0).
    cb_buf_reset(&p);
    const uint16_t ids[] = { CB_H2_S_MAX_CONCURRENT_STREAMS, CB_H2_S_INITIAL_WINDOW_SIZE, CB_H2_S_MAX_FRAME_SIZE };
    const uint32_t vals[] = { 1, 100, 16384 };
    cb_h2_frame_settings(&p, ids, vals, 3, false);
    cb_h2_frame_settings(&p, NULL, NULL, 0, true);
    cb_buf blk;
    cb_buf_init(&blk);
    for (int i = 0; i < 2; i++) cb_hpack_encode(&blk, head[2 * i], strlen(head[2 * i]), head[2 * i + 1], strlen(head[2 * i + 1]), false);
    cb_h2_frame_headers(&p, 1, blk.p, blk.len, true, 8);
    cb_buf_free(&blk);
    h2_data(&p, 0, "x", 1, false);
    h2_seed("settings-continuation-error", 8, 3, &p, 33);
    cb_buf_free(&p);
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: seeds <corpus dir>\n"); return 2; }
    g_root = argv[1];
    if (mkdir(g_root, 0755) != 0 && errno != EEXIST) { perror(g_root); return 1; }
    dynamo_items();
    seeds_http();
    seeds_ws();
    seeds_codec();
    seeds_query();
    seeds_num();
    seeds_viewer();
    seeds_forwarded();
    seeds_event();
    seeds_dynamo();
    seeds_jwt();
    seeds_bcrypt();
    seeds_https();
    seeds_mqtt();
    seeds_hpack();
    seeds_h2_session();
    seeds_webauthn();
    printf("seeds: %d files (%d DynamoDB items)\n", g_written, g_n_items);
    return 0;
}
