#include "pkce.h"

#include "b64/b64.h"

#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <string.h>

bool cb_pkce_verifier_valid(const char *s) {
    if (!s) return false;
    size_t n = 0;
    for (; s[n]; n++) {
        char c = s[n];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' ||
                  c == '_' || c == '~';
        if (!ok || n >= CB_PKCE_VERIFIER_MAX) return false;
    }
    return n >= CB_PKCE_VERIFIER_MIN;
}

bool cb_pkce_challenge_valid(const char *s) {
    if (!s || strlen(s) != CB_PKCE_CHALLENGE_LEN) return false;
    for (size_t i = 0; i < CB_PKCE_CHALLENGE_LEN; i++) {
        char c = s[i];
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return false;   // the standard alphabet's + and /, and padding, are not base64url
    }
    // b64_decode is canonical: it refuses a last character whose unused low bits are not zero.
    uint8_t raw[32];
    return b64_decode(s, CB_PKCE_CHALLENGE_LEN, raw, sizeof raw) == (int)sizeof raw;
}

bool cb_pkce_check_s256(const char *verifier, const char *challenge) {
    if (!cb_pkce_verifier_valid(verifier) || !cb_pkce_challenge_valid(challenge)) return false;
    uint8_t digest[SHA256_DIGEST_LENGTH];
    char want[CB_PKCE_CHALLENGE_LEN + 1];
    SHA256((const unsigned char *)verifier, strlen(verifier), digest);
    if (b64url_encode(digest, sizeof digest, want, sizeof want) != CB_PKCE_CHALLENGE_LEN) return false;
    return CRYPTO_memcmp(want, challenge, CB_PKCE_CHALLENGE_LEN) == 0;
}
