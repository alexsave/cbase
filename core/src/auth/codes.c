// codes.c - invites and recovery codes (codes.h).
#include "auth/codes.h"

#include "util/uuid.h"

#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <string.h>

// The 32 characters and a NUL (a 32-byte array with no room for the NUL is an error on newer clang).
static const char ALPHABET[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
_Static_assert(sizeof ALPHABET == 33, "Crockford base32: 32 characters");

void cb_code_new(char out[CB_CODE_TEXT]) {
    uint8_t raw[13];   // 104 bits; the first 100 are the code
    cb_random_bytes(raw, sizeof raw);
    int at = 0;
    for (int i = 0; i < CB_CODE_CHARS; i++) {
        if (i && i % 5 == 0) out[at++] = '-';
        const int bit = i * 5;
        const unsigned v = ((unsigned)raw[bit / 8] << 8 | raw[bit / 8 + 1]) >> (11 - bit % 8);
        out[at++] = ALPHABET[v & 31];
    }
    out[at] = 0;
    OPENSSL_cleanse(raw, sizeof raw);
}

// The value of one typed character, or -1; a dash or a blank is -2 (skipped).
static int value_of(unsigned char c) {
    if (c == '-' || c == ' ' || c == '\t') return -2;
    if (c >= 'a' && c <= 'z') c = (unsigned char)(c - 'a' + 'A');
    if (c == 'O') c = '0';
    if (c == 'I' || c == 'L') c = '1';
    const char *p = c ? memchr(ALPHABET, c, sizeof ALPHABET - 1) : NULL;
    return p ? (int)(p - ALPHABET) : -1;
}

int cb_code_norm(const char *in, char out[CB_CODE_CHARS + 1]) {
    if (!in) return -1;
    int n = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        const int v = value_of(*p);
        if (v == -2) continue;
        if (v < 0 || n == CB_CODE_CHARS) { out[0] = 0; return -1; }
        out[n++] = ALPHABET[v];
    }
    out[n] = 0;
    return n == CB_CODE_CHARS ? 0 : -1;
}

void cb_code_hash(const char *domain, const char *salt, const char norm[CB_CODE_CHARS + 1], uint8_t out[CB_CODE_HASH]) {
    char buf[256];
    const size_t d = strlen(domain) + 1, s = (salt ? strlen(salt) : 0) + 1, n = strnlen(norm, CB_CODE_CHARS);
    size_t at = 0;
    if (d + s + n <= sizeof buf) {   // always: the domains are this file's, a salt is an account id
        memcpy(buf, domain, d);
        memcpy(buf + d, salt ? salt : "", s);
        memcpy(buf + d + s, norm, n);
        at = d + s + n;
    }
    SHA256((const unsigned char *)buf, at, out);
    OPENSSL_cleanse(buf, sizeof buf);
}
