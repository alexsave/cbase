// unit_jwt.c - access tokens (auth/jwt.h): the round trip, the skew window, and
// every refusal of the binary layout (tampered byte, wrong key, expired,
// truncated, wrong version, wrong lengths, a second spelling), and version 2 (the
// OAuth token's audience and scope), with a recorded version 1 token that must keep verifying.
#include "t.h"

#include "auth/jwt.h"
#include "b64/b64.h"
#include "util/err.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>

static const char SECRET[] = "unit-test-secret-of-some-length";
static const char UID[] = "0f8fad5b-d9cb-469f-a165-70867728950e";
static const char SID[] = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
#define NOW 1800000000LL

static cb_jwt_claims sample(void) {
    cb_jwt_claims c;
    memset(&c, 0, sizeof c);
    memcpy(c.sub, UID, sizeof c.sub);
    memcpy(c.session_id, SID, sizeof c.session_id);
    strcpy(c.email, "abcdef0123456789@foolish.cards");
    strcpy(c.username, "ANNA \"Q\" \xc3\x85");
    c.iat = NOW;
    c.exp = NOW + 3600;
    return c;
}

// A token over raw payload bytes, MAC'd independently of jwt.c (so a refusal is
// the verifier's, not the minter's).
static void forge(const char *secret, const uint8_t *payload, size_t n, char *out, size_t cap) {
    uint8_t raw[2048];
    memcpy(raw, payload, n);
    unsigned int ml = 0;
    HMAC(EVP_sha256(), secret, (int)strlen(secret), raw, n, raw + n, &ml);
    b64url_encode(raw, n + ml, out, cap);
}

// The payload of a token minted by jwt.c, MAC cut off.
static size_t payload_of(const char *tok, uint8_t *raw, size_t cap) {
    int k = b64_decode(tok, strlen(tok), raw, cap);
    return k > 32 ? (size_t)k - 32 : 0;
}

static void round_trip(void) {
    cb_jwt_claims c = sample(), got;
    char tok[CB_JWT_MAX];
    int n = cb_jwt_mint(SECRET, &c, tok, sizeof tok);
    T_CHECK(n > 0);
    T_EQ_INT(strlen(tok), n);
    T_CHECK(n < 200);   // no JSON, no header: the layout is small
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW + 10, &got), CB_OK);
    T_EQ_STR(got.sub, UID);
    T_EQ_STR(got.session_id, SID);
    T_EQ_STR(got.email, c.email);
    T_EQ_STR(got.username, c.username);
    T_EQ_INT(got.iat, NOW);
    T_EQ_INT(got.exp, NOW + 3600);
    T_EQ_INT(cb_jwt_mint(SECRET, &c, tok, 16), CB_E_FULL);
    T_EQ_INT(cb_jwt_mint("", &c, tok, sizeof tok), CB_E_INVALID);
    cb_jwt_claims bad = c;
    strcpy(bad.sub, "u-anna");
    T_EQ_INT(cb_jwt_mint(SECRET, &bad, tok, sizeof tok), CB_E_INVALID);
    bad = c;
    strcpy(bad.session_id, "0F8FAD5B-D9CB-469F-A165-70867728950E");   // not canonical lowercase
    T_EQ_INT(cb_jwt_mint(SECRET, &bad, tok, sizeof tok), CB_E_INVALID);
    // Empty strings round trip.
    bad = c;
    bad.email[0] = 0;
    bad.username[0] = 0;
    T_EQ_INT(cb_jwt_mint(SECRET, &bad, tok, sizeof tok) > 0, 1);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &got), CB_OK);
    T_EQ_STR(got.email, "");
}

// The per-thread verified-token cache answers a repeat exactly as a fresh
// verification would: same claims, the clock still checked, another secret
// still refused (a hit must not skip any of that).
static void repeat_verify_matches_fresh(void) {
    cb_jwt_claims c = sample(), a, b;
    char tok[CB_JWT_MAX];
    cb_jwt_mint(SECRET, &c, tok, sizeof tok);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &a), CB_OK);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &b), CB_OK);
    T_CHECK(memcmp(&a, &b, sizeof a) == 0);
    char other[64];
    snprintf(other, sizeof other, "%s", SECRET);
    other[strlen(other) - 1] ^= 1;                                  // same length, one bit off
    T_EQ_INT(cb_jwt_verify(other, tok, NOW, &b), CB_E_AUTH);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW + 3600 + 31, &b), CB_E_AUTH);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &b), CB_OK);
}

// Every client a busy worker serves stays in its cache: 200 distinct tokens verified twice
// compute the HMAC about once each (the old 32 direct-mapped entries missed nearly every one).
static void many_tokens_stay_cached(void) {
    static char toks[200][CB_JWT_MAX];
    cb_jwt_claims c = sample(), got;
    for (int i = 0; i < 200; i++) {
        snprintf(c.username, sizeof c.username, "user-%03d", i);
        T_CHECK(cb_jwt_mint(SECRET, &c, toks[i], sizeof toks[i]) > 0);
    }
    const uint64_t m0 = cb_jwt_macs();
    for (int i = 0; i < 200; i++) T_EQ_INT(cb_jwt_verify(SECRET, toks[i], NOW, &got), CB_OK);
    const uint64_t m1 = cb_jwt_macs();
    for (int i = 0; i < 200; i++) {
        T_EQ_INT(cb_jwt_verify(SECRET, toks[i], NOW, &got), CB_OK);
        snprintf(c.username, sizeof c.username, "user-%03d", i);
        T_EQ_STR(got.username, c.username);
    }
    const uint64_t m2 = cb_jwt_macs();
    T_EQ_INT((int)(m1 - m0), 200);
    T_CHECK(m2 - m1 <= 20);
    // A hit still checks the clock, and another secret still finds nothing.
    T_EQ_INT(cb_jwt_verify(SECRET, toks[7], NOW + 3600 + 31, &got), CB_E_AUTH);
    T_EQ_INT(cb_jwt_verify("another secret", toks[7], NOW, &got), CB_E_AUTH);
    cb_jwt_vcache_drain();
}

static void expiry_and_skew(void) {
    cb_jwt_claims c = sample(), got;
    char tok[CB_JWT_MAX];
    cb_jwt_mint(SECRET, &c, tok, sizeof tok);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW + 3600 + 30, &got), CB_OK);     // inside the skew
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW + 3600 + 31, &got), CB_E_AUTH); // expired
    // The largest exp is far in the future, not a signed overflow (exp + the
    // skew was one under UBSan: core/fuzz/fz_jwt.c found it), the smallest long past.
    c.exp = INT64_MAX;
    cb_jwt_mint(SECRET, &c, tok, sizeof tok);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &got), CB_OK);
    c.exp = INT64_MIN;
    cb_jwt_mint(SECRET, &c, tok, sizeof tok);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &got), CB_E_AUTH);
}

static void refusals(void) {
    cb_jwt_claims c = sample(), got;
    char tok[CB_JWT_MAX], t2[CB_JWT_MAX + 8];
    cb_jwt_mint(SECRET, &c, tok, sizeof tok);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &got), CB_OK);
    T_EQ_INT(cb_jwt_verify("another secret", tok, NOW, &got), CB_E_AUTH);
    T_EQ_INT(cb_jwt_verify("", tok, NOW, &got), CB_E_AUTH);

    // Any single flipped bit anywhere in the token (payload or MAC) is refused.
    uint8_t raw[1024];
    int k = b64_decode(tok, strlen(tok), raw, sizeof raw);
    for (int i = 0; i < k; i++) {
        raw[i] ^= 0x40;
        b64url_encode(raw, (size_t)k, t2, sizeof t2);
        T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
        raw[i] ^= 0x40;
    }
    // Truncated at every length, and extended by a byte.
    for (size_t n = 0; n < strlen(tok); n++) {
        snprintf(t2, sizeof t2, "%.*s", (int)n, tok);
        T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    }
    snprintf(t2, sizeof t2, "%sA", tok);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    T_EQ_INT(cb_jwt_verify(SECRET, NULL, NOW, &got), CB_E_AUTH);
    T_EQ_INT(cb_jwt_verify(SECRET, "", NOW, &got), CB_E_AUTH);

    // Correctly MAC'd payloads that are wrong: version, a length that leaves
    // bytes over or runs past the end, a missing string.
    uint8_t pl[512];
    size_t pn = payload_of(tok, pl, sizeof pl);
    T_CHECK(pn > 50);
    forge(SECRET, pl, pn, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_OK);                   // the forger agrees with the minter
    pl[0] = 2;
    forge(SECRET, pl, pn, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);               // version
    pl[0] = 1;
    forge(SECRET, pl, pn + 1, t2, sizeof t2);                                // one byte too many (the zero left in pl)
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    forge(SECRET, pl, pn - 1, t2, sizeof t2);                                // one byte short
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    pl[1 + 16 + 16 + 8 + 8] = 255;                                           // email longer than the token
    forge(SECRET, pl, pn, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    forge(SECRET, pl, 20, t2, sizeof t2);                                    // shorter than the fixed part
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);

    // A second spelling of the same bytes: padding, the other alphabet, a
    // non-zero trailing bit in the last character.
    snprintf(t2, sizeof t2, "%s=", tok);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    strcpy(t2, tok);
    for (char *p = t2; *p; p++) { if (*p == '-') *p = '+'; else if (*p == '_') *p = '/'; }
    if (strcmp(t2, tok) != 0) T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    strcpy(t2, tok);
    char *last = t2 + strlen(t2) - 1;
    *last = (char)(*last ^ 1);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);

    // The old format (three dotted parts) is not a token.
    T_EQ_INT(cb_jwt_verify(SECRET, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.AAAA", NOW, &got), CB_E_AUTH);
}

// A version 1 token minted by the code before version 2 existed (sample() claims, SECRET): the
// first-party clients (foolish, amgi) hold tokens like it, and it must verify to the same claims
// with an empty aud and scope, and mint back byte for byte.
#define RECORDED_V1 "AQ-PrVvZy0afoWVwhncolQ58nmZ5dCVA3pRL4H_B-QrnAAAAAGtJ0gAAAAAAa0ngEB5hYmNkZWYwMTIzNDU2Nzg5QGZvb2xpc2guY2FyZHMLQU5OQSAiUSIgw4XVIuhwW-VYtAmkK--bZYaEA2aTX2nhX7J-kLVqLjZkqQ"
static void recorded_v1_token_verifies(void) {
    cb_jwt_claims want = sample(), got;
    memset(&got, 0xAA, sizeof got);
    T_EQ_INT(cb_jwt_verify(SECRET, RECORDED_V1, NOW + 10, &got), CB_OK);
    T_EQ_STR(got.sub, UID);
    T_EQ_STR(got.session_id, SID);
    T_EQ_STR(got.email, want.email);
    T_EQ_STR(got.username, want.username);
    T_EQ_STR(got.aud, "");
    T_EQ_STR(got.scope, "");
    T_EQ_INT(got.iat, NOW);
    T_EQ_INT(got.exp, NOW + 3600);
    char tok[CB_JWT_MAX];
    T_CHECK(cb_jwt_mint(SECRET, &want, tok, sizeof tok) > 0);
    T_EQ_STR(tok, RECORDED_V1);   // an empty aud still writes version 1
    T_EQ_INT(cb_jwt_verify(SECRET, RECORDED_V1, NOW + 10, &got), CB_OK);   // and through the cache
}

static cb_jwt_claims sample_v2(void) {
    cb_jwt_claims c = sample();
    strcpy(c.aud, "https://mcp.example.test/mcp");
    strcpy(c.scope, "read write");
    return c;
}

static void v2_round_trip(void) {
    cb_jwt_claims c = sample_v2(), got;
    char tok[CB_JWT_MAX];
    T_CHECK(cb_jwt_mint(SECRET, &c, tok, sizeof tok) > 0);
    uint8_t pl[512];
    size_t pn = payload_of(tok, pl, sizeof pl);
    T_EQ_INT(pl[0], 2);
    T_EQ_INT(pn, 1 + 16 + 16 + 8 + 8 + 1 + strlen(c.email) + 1 + strlen(c.username)
                 + 1 + strlen(c.aud) + 1 + strlen(c.scope));
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW + 10, &got), CB_OK);
    T_EQ_STR(got.sub, UID);
    T_EQ_STR(got.session_id, SID);
    T_EQ_STR(got.email, c.email);
    T_EQ_STR(got.username, c.username);
    T_EQ_STR(got.aud, c.aud);
    T_EQ_STR(got.scope, c.scope);
    T_EQ_INT(got.exp, NOW + 3600);
    // An empty scope is fine with an audience.
    c.scope[0] = 0;
    T_CHECK(cb_jwt_mint(SECRET, &c, tok, sizeof tok) > 0);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &got), CB_OK);
    T_EQ_STR(got.aud, c.aud);
    T_EQ_STR(got.scope, "");
    // The version 1 minter's output is unchanged when only the audience is empty and the scope is too.
    c.aud[0] = 0;
    T_CHECK(cb_jwt_mint(SECRET, &c, tok, sizeof tok) > 0);
    T_EQ_INT(payload_of(tok, pl, sizeof pl) > 0 ? pl[0] : 0, 1);
}

// The largest token: 255-byte email and username, 255-byte aud and scope. It round trips, fits
// CB_JWT_MAX, and is too long for the cache so it is verified (and its MAC computed) every time.
static void v2_largest_token(void) {
    cb_jwt_claims c = sample_v2(), got;
    memset(c.email, 'e', 255); c.email[255] = 0;
    memset(c.username, 'u', 64); c.username[64] = 0;   // CB_USERNAME_MAX
    memset(c.aud, 'a', 255); c.aud[255] = 0;
    for (int i = 0; i < 255; i++) c.scope[i] = i % 8 == 7 ? ' ' : 's';
    c.scope[254] = 'x';
    c.scope[255] = 0;
    char tok[CB_JWT_MAX];
    int n = cb_jwt_mint(SECRET, &c, tok, sizeof tok);
    T_CHECK(n > 1000 && n < CB_JWT_MAX);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &got), CB_OK);
    T_EQ_STR(got.aud, c.aud);
    T_EQ_STR(got.scope, c.scope);
    T_EQ_STR(got.email, c.email);
    const uint64_t m0 = cb_jwt_macs();
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &got), CB_OK);
    T_EQ_INT((int)(cb_jwt_macs() - m0), 1);   // over the cache's token size: not cached
    // Longest email the store holds (320) does not fit a length byte: refused by the minter.
    memset(c.email, 'e', 256); c.email[256] = 0;
    T_EQ_INT(cb_jwt_mint(SECRET, &c, tok, sizeof tok), CB_E_INVALID);
    cb_jwt_vcache_drain();
}

// A v2 token that fits the cache is served by it on its second visit (no HMAC), with the same
// claims, the clock still checked.
static void v2_served_by_cache(void) {
    cb_jwt_claims c = sample_v2(), a, b;
    char tok[CB_JWT_MAX];
    T_CHECK(cb_jwt_mint(SECRET, &c, tok, sizeof tok) > 0);
    T_CHECK(strlen(tok) < 400);
    const uint64_t m0 = cb_jwt_macs();
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &a), CB_OK);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &b), CB_OK);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW + 5, &b), CB_OK);
    T_EQ_INT((int)(cb_jwt_macs() - m0), 1);
    T_CHECK(memcmp(&a, &b, sizeof a) == 0);
    T_EQ_STR(b.aud, c.aud);
    T_EQ_STR(b.scope, c.scope);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW + 3600 + 31, &b), CB_E_AUTH);
    T_EQ_INT(cb_jwt_verify("another secret", tok, NOW, &b), CB_E_AUTH);
    // A longer audience and scope (a token of 257..512 characters, past the v1 cache size) is cached too.
    snprintf(c.aud, sizeof c.aud, "https://mcp.example.test/%0100d", 7);
    strcpy(c.scope, "read write offline_access profile");
    T_CHECK(cb_jwt_mint(SECRET, &c, tok, sizeof tok) > 0);
    T_CHECK(strlen(tok) > 256 && strlen(tok) <= 512);
    const uint64_t m1 = cb_jwt_macs();
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &a), CB_OK);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &b), CB_OK);
    T_EQ_INT((int)(cb_jwt_macs() - m1), 1);
    T_EQ_STR(b.aud, c.aud);
    T_EQ_STR(b.scope, c.scope);
    cb_jwt_vcache_drain();
}

static void v2_mint_refusals(void) {
    char tok[CB_JWT_MAX];
    cb_jwt_claims c = sample_v2();
    c.aud[0] = 0;                                   // a scope with no audience
    T_EQ_INT(cb_jwt_mint(SECRET, &c, tok, sizeof tok), CB_E_INVALID);
    c = sample_v2();
    memset(c.aud, 'a', sizeof c.aud);               // no NUL: over 255
    T_EQ_INT(cb_jwt_mint(SECRET, &c, tok, sizeof tok), CB_E_INVALID);
    c = sample_v2();
    memset(c.scope, 's', sizeof c.scope);
    T_EQ_INT(cb_jwt_mint(SECRET, &c, tok, sizeof tok), CB_E_INVALID);
    static const char *bad_aud[] = { "a b", "a\tb", "a\nb", "\x7f", "a\x80", " a", "a ", "\xc3\xa5", NULL };
    for (int i = 0; bad_aud[i]; i++) {
        c = sample_v2();
        snprintf(c.aud, sizeof c.aud, "%s", bad_aud[i]);
        T_EQ_INT(cb_jwt_mint(SECRET, &c, tok, sizeof tok), CB_E_INVALID);
    }
    static const char *bad_scope[] = { " read", "read ", "read  write", "read\twrite", "read\nwrite", "re\x01" "ad", "r\x7f", "r\xc3\xa5", " ", NULL };
    for (int i = 0; bad_scope[i]; i++) {
        c = sample_v2();
        snprintf(c.scope, sizeof c.scope, "%s", bad_scope[i]);
        T_EQ_INT(cb_jwt_mint(SECRET, &c, tok, sizeof tok), CB_E_INVALID);
    }
    // The edges of the alphabet are allowed.
    c = sample_v2();
    strcpy(c.aud, "!~");
    strcpy(c.scope, "! ~ a");
    cb_jwt_claims got;
    T_CHECK(cb_jwt_mint(SECRET, &c, tok, sizeof tok) > 0);
    T_EQ_INT(cb_jwt_verify(SECRET, tok, NOW, &got), CB_OK);
    T_EQ_STR(got.aud, "!~");
    T_EQ_STR(got.scope, "! ~ a");
}

// MAC'd payloads that are wrong in the version 2 tail.
static void v2_verify_refusals(void) {
    cb_jwt_claims c = sample_v2(), got;
    char tok[CB_JWT_MAX], t2[CB_JWT_MAX + 8];
    cb_jwt_mint(SECRET, &c, tok, sizeof tok);
    uint8_t pl[512];
    size_t pn = payload_of(tok, pl, sizeof pl);
    forge(SECRET, pl, pn, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_OK);                   // the forger agrees
    const size_t aud_at = 1 + 16 + 16 + 8 + 8 + 1 + strlen(c.email) + 1 + strlen(c.username);
    const size_t scope_at = aud_at + 1 + strlen(c.aud);
    forge(SECRET, pl, pn + 1, t2, sizeof t2);                                // a trailing byte
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    forge(SECRET, pl, pn - 1, t2, sizeof t2);                                // scope one short
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    forge(SECRET, pl, aud_at, t2, sizeof t2);                                // version 2 cut after the username
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    forge(SECRET, pl, aud_at + 1, t2, sizeof t2);                            // aud_len says 28 and nothing follows
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    uint8_t save = pl[aud_at];
    pl[aud_at] = 200;                                                        // aud_len overruns
    forge(SECRET, pl, pn, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    pl[aud_at] = (uint8_t)(save + 1);                                        // aud eats the scope_len byte
    forge(SECRET, pl, pn, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    pl[aud_at] = save;
    save = pl[scope_at];
    pl[scope_at] = (uint8_t)(save + 1);                                      // scope_len overruns by one
    forge(SECRET, pl, pn, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    pl[scope_at] = (uint8_t)(save - 1);                                      // scope_len leaves a byte over
    forge(SECRET, pl, pn, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    pl[scope_at] = save;
    // An empty audience in a version 2 token: the MAC is right, the token is refused.
    uint8_t e[512];
    size_t en = aud_at;
    memcpy(e, pl, aud_at);
    e[en++] = 0;   // aud_len 0
    e[en++] = 0;   // scope_len 0
    forge(SECRET, e, en, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    e[en - 1] = 4;   // and with a scope behind it
    memcpy(e + en, "read", 4);
    forge(SECRET, e, en + 4, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    // The same body with a one-byte audience is a token.
    memcpy(e, pl, aud_at);
    en = aud_at;
    e[en++] = 1; e[en++] = 'a'; e[en++] = 0;
    forge(SECRET, e, en, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_OK);
    T_EQ_STR(got.aud, "a");
    // A v1 payload with a byte behind the username is not a token.
    memcpy(e, pl, aud_at);
    e[0] = 1;
    forge(SECRET, e, aud_at, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_OK);
    forge(SECRET, e, aud_at + 1, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    forge(SECRET, e, pn, t2, sizeof t2);                                     // a v2 tail under version 1
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    // Version 3 and 0 are not tokens, over a v2 body and over a v1 body.
    for (int v = 0; v < 256; v++) {
        if (v == 1 || v == 2) continue;
        memcpy(e, pl, pn);
        e[0] = (uint8_t)v;
        forge(SECRET, e, pn, t2, sizeof t2);
        T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
        forge(SECRET, e, aud_at, t2, sizeof t2);
        T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    }
    // Bytes outside the alphabet, behind a correct MAC.
    static const struct { size_t off; uint8_t b; } flips[] = {
        { 0, ' ' }, { 0, 0x1f }, { 0, 0x7f }, { 0, 0x80 },
    };
    for (size_t i = 0; i < sizeof flips / sizeof *flips; i++) {
        memcpy(e, pl, pn);
        e[aud_at + 1 + flips[i].off] = flips[i].b;                           // in the audience
        forge(SECRET, e, pn, t2, sizeof t2);
        T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
        memcpy(e, pl, pn);
        e[scope_at + 1 + flips[i].off] = flips[i].b;                         // in the scope (its first byte)
        forge(SECRET, e, pn, t2, sizeof t2);
        T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    }
    memcpy(e, pl, pn);
    e[scope_at + 1 + 4] = ' ';                                               // "read write": a double space
    e[scope_at + 1 + 5] = ' ';
    forge(SECRET, e, pn, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    memcpy(e, pl, pn);
    e[pn - 1] = ' ';                                                         // a trailing space
    forge(SECRET, e, pn, t2, sizeof t2);
    T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
    // Every bit flip of a v2 token is refused, like a v1.
    uint8_t raw[1024];
    int k = b64_decode(tok, strlen(tok), raw, sizeof raw);
    for (int i = 0; i < k; i++) {
        raw[i] ^= 0x40;
        b64url_encode(raw, (size_t)k, t2, sizeof t2);
        T_EQ_INT(cb_jwt_verify(SECRET, t2, NOW, &got), CB_E_AUTH);
        raw[i] ^= 0x40;
    }
}

int main(void) {
    T_RUN(round_trip);
    T_RUN(repeat_verify_matches_fresh);
    T_RUN(many_tokens_stay_cached);
    T_RUN(expiry_and_skew);
    T_RUN(refusals);
    T_RUN(recorded_v1_token_verifies);
    T_RUN(v2_round_trip);
    T_RUN(v2_largest_token);
    T_RUN(v2_served_by_cache);
    T_RUN(v2_mint_refusals);
    T_RUN(v2_verify_refusals);
    return T_DONE();
}
