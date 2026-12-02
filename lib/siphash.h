/* siphash.h - SipHash-2-4 with a 64-bit output: a keyed hash for a table an
 * attacker can address.
 *
 * Under a secret 128-bit key it is a pseudo-random function, so whoever does
 * not hold the key cannot choose inputs that land in one slot (or in one
 * slot's probe window) of a hash table. FNV (fnv.h) cannot do that, and
 * seeding it does not help: a table index takes the hash's low bits, and the
 * low bits of an FNV state depend only on the low bits of the state and of
 * each byte folded in, so a seed changes little of what an attacker must
 * know. Use this one wherever the keys are chosen by a client (addresses,
 * account ids, names) and a flooded slot costs something.
 *
 * The key is two little-endian 64-bit words, k0 = bytes 0..7 and k1 = bytes
 * 8..15 of the 16-byte key (the reference key 00 01 .. 0f is
 * k0 = 0x0706050403020100, k1 = 0x0f0e0d0c0b0a0908). The message is read
 * byte by byte, little-endian, so there is no unaligned load and the result
 * does not depend on the host's byte order.
 *
 * Header-only and freestanding. The key's source is the caller's: it must
 * come from the process's random source, never from a clock or an address.
 *
 * Source: Jean-Philippe Aumasson and Daniel J. Bernstein, "SipHash: a fast
 * short-input PRF", INDOCRYPT 2012 (https://131002.net/siphash/); the
 * reference implementation and test vectors are
 * https://github.com/veorq/SipHash. siphash_test.c checks all 64 vectors. */
#ifndef SHARED_SIPHASH_H
#define SHARED_SIPHASH_H

#include <stddef.h>
#include <stdint.h>

#define SIPHASH_ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))

#define SIPHASH_ROUND(v0, v1, v2, v3)                                             \
    do {                                                                          \
        v0 += v1; v1 = SIPHASH_ROTL(v1, 13); v1 ^= v0; v0 = SIPHASH_ROTL(v0, 32); \
        v2 += v3; v3 = SIPHASH_ROTL(v3, 16); v3 ^= v2;                            \
        v0 += v3; v3 = SIPHASH_ROTL(v3, 21); v3 ^= v0;                            \
        v2 += v1; v1 = SIPHASH_ROTL(v1, 17); v1 ^= v2; v2 = SIPHASH_ROTL(v2, 32); \
    } while (0)

static inline uint64_t siphash24(uint64_t k0, uint64_t k1, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;
    uint64_t v0 = UINT64_C(0x736f6d6570736575) ^ k0;
    uint64_t v1 = UINT64_C(0x646f72616e646f6d) ^ k1;
    uint64_t v2 = UINT64_C(0x6c7967656e657261) ^ k0;
    uint64_t v3 = UINT64_C(0x7465646279746573) ^ k1;
    const size_t whole = len - (len % 8);
    for (size_t i = 0; i < whole; i += 8) {
        uint64_t m = 0;
        for (int j = 7; j >= 0; j--) m = (m << 8) | p[i + (size_t)j];
        v3 ^= m;
        SIPHASH_ROUND(v0, v1, v2, v3);
        SIPHASH_ROUND(v0, v1, v2, v3);
        v0 ^= m;
    }
    uint64_t b = (uint64_t)len << 56;
    for (size_t j = len - whole; j > 0; j--) b |= (uint64_t)p[whole + j - 1] << (8 * (j - 1));
    v3 ^= b;
    SIPHASH_ROUND(v0, v1, v2, v3);
    SIPHASH_ROUND(v0, v1, v2, v3);
    v0 ^= b;
    v2 ^= 0xff;
    SIPHASH_ROUND(v0, v1, v2, v3);
    SIPHASH_ROUND(v0, v1, v2, v3);
    SIPHASH_ROUND(v0, v1, v2, v3);
    SIPHASH_ROUND(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

#endif
