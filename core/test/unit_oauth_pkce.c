// unit_oauth_pkce.c - PKCE S256 (oauth/pkce.h): RFC 7636 Appendix B's vector, and every way a
// verifier or a challenge can be wrong.
#include "t.h"

#include "oauth/pkce.h"

#include <string.h>

#define RFC_VERIFIER  "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
#define RFC_CHALLENGE "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

static void rfc_vector(void) {
    T_CHECK(cb_pkce_verifier_valid(RFC_VERIFIER));
    T_CHECK(cb_pkce_challenge_valid(RFC_CHALLENGE));
    T_CHECK(cb_pkce_check_s256(RFC_VERIFIER, RFC_CHALLENGE));
}

static void a_wrong_verifier(void) {
    T_CHECK(!cb_pkce_check_s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl", RFC_CHALLENGE));   // one char off
    T_CHECK(!cb_pkce_check_s256("XBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", RFC_CHALLENGE));   // first char off
    T_CHECK(!cb_pkce_check_s256("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", RFC_CHALLENGE));
    T_CHECK(!cb_pkce_check_s256(RFC_VERIFIER RFC_VERIFIER, RFC_CHALLENGE));                        // a longer one
    // one char off in the challenge: the last char (canonical) and the first
    T_CHECK(!cb_pkce_check_s256(RFC_VERIFIER, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cA"));
    T_CHECK(!cb_pkce_check_s256(RFC_VERIFIER, "A9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
}

static void verifier_shapes(void) {
    char v[200];
    size_t want[] = { 42, 43, 128, 129, 199 };
    bool good[] = { false, true, true, false, false };
    for (int i = 0; i < 5; i++) {
        memset(v, 'a', sizeof v);
        v[want[i]] = 0;
        T_EQ_INT(cb_pkce_verifier_valid(v), good[i]);
    }
    // every unreserved character is fine
    T_CHECK(cb_pkce_verifier_valid("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"));
    // anything else is not, at the start, middle and end
    const char *bad = "+/= %\"\\<>&:;@\t\n\x7f\x80";
    for (const char *p = bad; *p; p++) {
        char t[64];
        memset(t, 'b', 50);
        t[50] = 0;
        t[0] = *p;
        T_CHECK(!cb_pkce_verifier_valid(t));
        t[0] = 'b';
        t[25] = *p;
        T_CHECK(!cb_pkce_verifier_valid(t));
        t[25] = 'b';
        t[49] = *p;
        T_CHECK(!cb_pkce_verifier_valid(t));
    }
    T_CHECK(!cb_pkce_verifier_valid(""));
    T_CHECK(!cb_pkce_verifier_valid(NULL));
}

static void challenge_shapes(void) {
    T_CHECK(!cb_pkce_challenge_valid(NULL));
    T_CHECK(!cb_pkce_challenge_valid(""));
    T_CHECK(!cb_pkce_challenge_valid("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c"));     // 42
    T_CHECK(!cb_pkce_challenge_valid("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cMM"));   // 44
    T_CHECK(!cb_pkce_challenge_valid("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM="));   // padded
    T_CHECK(!cb_pkce_challenge_valid("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c."));    // outside the alphabet
    T_CHECK(!cb_pkce_challenge_valid("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM"));    // standard alphabet
    T_CHECK(!cb_pkce_challenge_valid("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw/cM"));
    T_CHECK(!cb_pkce_challenge_valid("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cN"));    // not canonical: low bits set
    T_CHECK(!cb_pkce_challenge_valid("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c1"));
    T_CHECK(cb_pkce_challenge_valid("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));      // 32 zero bytes
    T_CHECK(cb_pkce_challenge_valid("__________________________________________w"));
    T_CHECK(!cb_pkce_challenge_valid("___________________________________________"));    // last char 63: not canonical
    // a check never compares a short challenge, whatever its prefix
    T_CHECK(!cb_pkce_check_s256(RFC_VERIFIER, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-c"));
    T_CHECK(!cb_pkce_check_s256(RFC_VERIFIER, ""));
    T_CHECK(!cb_pkce_check_s256(RFC_VERIFIER, RFC_CHALLENGE "A"));
}

static void plain_is_refused(void) {
    // a "plain" client sends the verifier as the challenge: 43 characters, so it passes for a
    // challenge's shape only when canonical, and its hash is never the verifier
    T_CHECK(!cb_pkce_check_s256(RFC_VERIFIER, RFC_VERIFIER));
    T_CHECK(!cb_pkce_check_s256(RFC_CHALLENGE, RFC_CHALLENGE));
    const char *long_plain = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXkdBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    T_CHECK(!cb_pkce_check_s256(long_plain, long_plain));
}

static void nulls(void) {
    T_CHECK(!cb_pkce_check_s256(NULL, RFC_CHALLENGE));
    T_CHECK(!cb_pkce_check_s256(RFC_VERIFIER, NULL));
    T_CHECK(!cb_pkce_check_s256(NULL, NULL));
    T_CHECK(!cb_pkce_check_s256("", ""));
}

int main(void) {
    T_RUN(rfc_vector);
    T_RUN(a_wrong_verifier);
    T_RUN(verifier_shapes);
    T_RUN(challenge_shapes);
    T_RUN(plain_is_refused);
    T_RUN(nulls);
    return T_DONE();
}
