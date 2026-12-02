// fz_jwt.c - access token verification (auth/jwt.h cb_jwt_verify), the one
// check between a bearer header and a user id.
//
// Three shapes of input, by the first byte:
//   even, bit 7 clear   the token text as is: what an attacker can send.
//         Nothing past the signature check should matter, and nothing before it
//         may crash.
//   odd   a payload (the input after the first byte) MAC'd here with the
//         server's secret: the token a server minted, or one a leaked secret
//         could mint. This is the only way to reach the layout parser behind
//         the HMAC (versions 1 and 2).
//   even, bit 7 set   claims: email, username, aud and scope, separated by 0xFF
//         bytes (a field ends at a NUL too, as a C string does). The mint and
//         verify round trip: mint refuses exactly what this file's own model of
//         the alphabet refuses, and what it writes verifies to the same claims
//         (version 1 with an empty aud, version 2 with one), and no second
//         spelling of the text verifies.
// A token that verifies must mint back to one that verifies to the same claims.
#include "fz.h"

#include "auth/jwt.h"
#include "b64/b64.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#define SECRET "fuzz-secret-fuzz-secret-fuzz-secret!"
#define NOW_S  1790000000

// The alphabet of an audience or scope (jwt.h), written out again here as the model the minter is
// held to: bytes 0x21..0x7e, and in a scope single spaces between words.
static int model_text_ok(const char *s, int spaces) {
    size_t n = strlen(s);
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c == ' ') {
            if (!spaces || i == 0 || i + 1 == n || s[i + 1] == ' ') return 0;
        } else if (c < 0x21 || c > 0x7e) {
            return 0;
        }
    }
    return 1;
}

// One field of the claims input: up to the next 0xFF (or the end), copied into `out` as a C string
// cut at `cap - 1`. Returns where the next field starts.
static size_t field(const uint8_t *p, size_t n, size_t at, char *out, size_t cap) {
    size_t e = at;
    while (e < n && p[e] != 0xFF) e++;
    size_t k = e - at < cap - 1 ? e - at : cap - 1;
    memcpy(out, p + at, k);
    out[k] = 0;
    return e < n ? e + 1 : n;
}

static void round_trip(const uint8_t *p, size_t n) {
    cb_jwt_claims c;
    memset(&c, 0, sizeof c);
    memcpy(c.sub, "a0000000-0000-4000-8000-000000000001", sizeof c.sub);
    memcpy(c.session_id, "a0000000-0000-4000-8000-000000000002", sizeof c.session_id);
    c.iat = NOW_S - 10;
    c.exp = NOW_S + 3600;
    size_t at = 0;
    at = field(p, n, at, c.email, sizeof c.email);
    at = field(p, n, at, c.username, sizeof c.username);
    at = field(p, n, at, c.aud, sizeof c.aud);
    at = field(p, n, at, c.scope, sizeof c.scope);
    const size_t el = strlen(c.email), ul = strlen(c.username), al = strlen(c.aud), sl = strlen(c.scope);
    const int want = el <= 255 && ul <= 255 && (sl == 0 || al > 0) && model_text_ok(c.aud, 0) && model_text_ok(c.scope, 1);
    char tok[CB_JWT_MAX];
    int m = cb_jwt_mint(SECRET, &c, tok, sizeof tok);
    FZ_CHECK(want ? m > 0 : m == CB_E_INVALID);
    if (!want) return;
    FZ_CHECK((size_t)m == strlen(tok));
    cb_jwt_claims back;
    memset(&back, 0, sizeof back);
    if (ul > CB_USERNAME_MAX) {   // the minter's bound is 255; the verifier's is the store's
        FZ_CHECK(cb_jwt_verify(SECRET, tok, NOW_S, &back) != 0);
        return;
    }
    FZ_CHECK(cb_jwt_verify(SECRET, tok, NOW_S, &back) == 0);
    FZ_CHECK(strcmp(back.email, c.email) == 0 && strcmp(back.username, c.username) == 0);
    FZ_CHECK(strcmp(back.aud, c.aud) == 0 && strcmp(back.scope, c.scope) == 0);
    FZ_CHECK(back.exp == c.exp && back.iat == c.iat);
    cb_jwt_claims again;
    FZ_CHECK(cb_jwt_verify(SECRET, tok, NOW_S, &again) == 0 && memcmp(&again, &back, sizeof again) == 0);   // the cache's answer
    // No second spelling: padding, the standard alphabet, a trailing character.
    char t2[CB_JWT_MAX + 8];
    snprintf(t2, sizeof t2, "%s=", tok);
    FZ_CHECK(cb_jwt_verify(SECRET, t2, NOW_S, &again) != 0);
    snprintf(t2, sizeof t2, "%sA", tok);
    FZ_CHECK(cb_jwt_verify(SECRET, t2, NOW_S, &again) != 0);
    int swapped = 0;
    snprintf(t2, sizeof t2, "%s", tok);
    for (char *q = t2; *q; q++) {
        if (*q == '-') { *q = '+'; swapped = 1; } else if (*q == '_') { *q = '/'; swapped = 1; }
    }
    if (swapped) FZ_CHECK(cb_jwt_verify(SECRET, t2, NOW_S, &again) != 0);
    // Under another secret neither version verifies.
    FZ_CHECK(cb_jwt_verify(SECRET "x", tok, NOW_S, &again) != 0);
}

static size_t part(const uint8_t *p, size_t n, char *out, size_t cap) {
    int k = b64url_encode(p, n, out, cap);
    return k < 0 ? 0 : (size_t)k;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1 || size > 6000) return 0;
    if ((data[0] & 0x81) == 0x80) {
        round_trip(data + 1, size - 1);
        return 0;
    }
    char *tok;
    if (!(data[0] & 1)) {
        tok = fz_cstr(data + 1, size - 1);
    } else {
        size_t pn = size - 1;
        size_t cap = 2 * size + 128;
        uint8_t *raw = malloc(pn + EVP_MAX_MD_SIZE);
        tok = malloc(cap);
        if (!raw || !tok) abort();
        memcpy(raw, data + 1, pn);
        unsigned int ml = 0;
        HMAC(EVP_sha256(), SECRET, (int)strlen(SECRET), raw, pn, raw + pn, &ml);
        tok[part(raw, pn + ml, tok, cap)] = 0;
        free(raw);
    }
    cb_jwt_claims cl;
    memset(&cl, 0, sizeof cl);
    if (cb_jwt_verify(SECRET, tok, NOW_S, &cl) == 0) {
        FZ_CHECK(memchr(cl.email, 0, sizeof cl.email) && memchr(cl.username, 0, sizeof cl.username));
        // An audience and scope that verified are in the alphabet, and a scope has an audience.
        FZ_CHECK(memchr(cl.aud, 0, sizeof cl.aud) && memchr(cl.scope, 0, sizeof cl.scope));
        FZ_CHECK(model_text_ok(cl.aud, 0) && model_text_ok(cl.scope, 1));
        FZ_CHECK(cl.scope[0] == 0 || cl.aud[0] != 0);
        FZ_CHECK(cb_uuid_valid(cl.sub, strlen(cl.sub)) && cb_uuid_valid(cl.session_id, strlen(cl.session_id)));
        char again[CB_JWT_MAX];
        if (cb_jwt_mint(SECRET, &cl, again, sizeof again) > 0) {
            cb_jwt_claims back;
            memset(&back, 0, sizeof back);
            FZ_CHECK(cb_jwt_verify(SECRET, again, NOW_S, &back) == 0);
            FZ_CHECK(strcmp(back.sub, cl.sub) == 0 && strcmp(back.session_id, cl.session_id) == 0);
            FZ_CHECK(strcmp(back.email, cl.email) == 0 && strcmp(back.username, cl.username) == 0);
            FZ_CHECK(strcmp(back.aud, cl.aud) == 0 && strcmp(back.scope, cl.scope) == 0);
            FZ_CHECK(back.exp == cl.exp && back.iat == cl.iat);
        }
        // The same token under another secret never verifies.
        FZ_CHECK(cb_jwt_verify(SECRET "x", tok, NOW_S, &cl) != 0);
    }
    free(tok);
    return 0;
}
