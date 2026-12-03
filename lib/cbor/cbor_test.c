/* cbor_test.c - the strict CBOR reader (cbor.h): RFC 8949 appendix A's examples that this reader takes, a COSE_Key
 * and an attestation object as WebAuthn writes them, the navigation, and one refusal of each kind.
 *
 * Exits 1 on any failure. */
#include "../test/check.h"
#include "cbor.h"

#include <stdint.h>

static int parse_all(const uint8_t *b, size_t n) {
    cbor_item it;
    return cbor_parse_all(b, n, &it);
}
#define REFUSE(code, ...) do {                                                       \
        static const uint8_t in_[] = { __VA_ARGS__ };                                 \
        int rc_ = parse_all(in_, sizeof in_);                                         \
        CHECK(rc_ == (code), "%s: got %d (%s)", #code, rc_, cbor_strerror(rc_));     \
    } while (0)

int main(void)
{
    cbor_item it, k, v;
    int64_t i64;

    TEST("cbor: integers of every width, shortest form");
    {
        static const uint8_t b0[] = { 0x17 }, b1[] = { 0x18, 0x18 }, b2[] = { 0x19, 0x03, 0xe8 }, b4[] = { 0x1a, 0x00, 0x0f, 0x42, 0x40 },
                             b8[] = { 0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00 }, n1[] = { 0x20 }, n100[] = { 0x38, 0x63 },
                             nmin[] = { 0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
                             nbig[] = { 0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
        CHECK(cbor_parse_all(b0, 1, &it) == CBOR_OK && cbor_int(&it, &i64) && i64 == 23, "23");
        CHECK(cbor_parse_all(b1, 2, &it) == CBOR_OK && cbor_int(&it, &i64) && i64 == 24, "24");
        CHECK(cbor_parse_all(b2, 3, &it) == CBOR_OK && cbor_int(&it, &i64) && i64 == 1000, "1000");
        CHECK(cbor_parse_all(b4, 5, &it) == CBOR_OK && cbor_int(&it, &i64) && i64 == 1000000, "1000000");
        CHECK(cbor_parse_all(b8, 9, &it) == CBOR_OK && cbor_int(&it, &i64) && i64 == 1000000000000LL, "1000000000000");
        CHECK(cbor_parse_all(n1, 1, &it) == CBOR_OK && it.type == CBOR_NEGINT && cbor_int(&it, &i64) && i64 == -1, "-1");
        CHECK(cbor_parse_all(n100, 2, &it) == CBOR_OK && cbor_int(&it, &i64) && i64 == -100, "-100");
        CHECK(cbor_parse_all(nmin, 9, &it) == CBOR_OK && cbor_int(&it, &i64) && i64 == INT64_MIN, "INT64_MIN");
        CHECK(cbor_parse_all(nbig, 9, &it) == CBOR_OK && !cbor_int(&it, &i64), "-2^64 is CBOR but no int64");
    }

    TEST("cbor: strings, arrays, maps, and the three simple values");
    {
        static const uint8_t doc[] = { 0xa3, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e',   /* "fmt": "none" */
                                       0x01, 0x42, 0xde, 0xad,                                /* 1: h'dead' */
                                       0x20, 0x84, 0xf4, 0xf5, 0xf6, 0x80 };                  /* -1: [false, true, null, []] */
        size_t used = 0;
        CHECK(cbor_parse(doc, sizeof doc, &it, &used) == CBOR_OK && used == sizeof doc && it.type == CBOR_MAP && it.v == 3, "the map");
        CHECK(it.head == doc && it.len == sizeof doc, "the item spans the document");
        CHECK(cbor_map_get_text(&it, "fmt", &v) && cbor_text_is(&v, "none"), "fmt");
        CHECK(!cbor_map_get_text(&it, "fm", &v) && !cbor_map_get_text(&it, "fmtx", &v), "a prefix is no key");
        CHECK(cbor_map_get_int(&it, 1, &v) && v.type == CBOR_BYTES && v.v == 2 && v.p[0] == 0xde && v.p[1] == 0xad, "1: bytes");
        CHECK(cbor_map_get_int(&it, -1, &v) && v.type == CBOR_ARRAY && v.v == 4, "-1: the array");
        cbor_item e;
        CHECK(cbor_array_at(&v, 0, &e) && e.type == CBOR_FALSE, "[0] false");
        CHECK(cbor_array_at(&v, 1, &e) && e.type == CBOR_TRUE, "[1] true");
        CHECK(cbor_array_at(&v, 2, &e) && e.type == CBOR_NULL, "[2] null");
        CHECK(cbor_array_at(&v, 3, &e) && e.type == CBOR_ARRAY && e.v == 0, "[3] []");
        CHECK(!cbor_array_at(&v, 4, &e), "past the end");
        CHECK(!cbor_map_get_int(&it, 2, &v), "an absent key");
        CHECK(cbor_map_at(&it, 2, &k, &v) && cbor_int(&k, &i64) && i64 == -1, "the third pair");
        CHECK(!cbor_map_at(&it, 3, &k, &v), "no fourth pair");
        CHECK(!cbor_array_at(&it, 0, &e) && !cbor_map_get_int(&v, 0, &e), "the wrong container type");
        static const uint8_t two[] = { 0x01, 0x02 };
        CHECK(cbor_parse(two, 2, &it, &used) == CBOR_OK && used == 1, "an item with bytes after it");
        CHECK(cbor_parse_all(two, 2, &it) == CBOR_E_TRAILING, "parse_all wants the one item");
    }

    TEST("cbor: a COSE_Key as an authenticator writes it (ES256, RFC 9053)");
    {
        uint8_t key[77] = { 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20 };
        for (int i = 0; i < 32; i++) key[10 + i] = (uint8_t)i;
        key[42] = 0x22;
        key[43] = 0x58;
        key[44] = 0x20;
        for (int i = 0; i < 32; i++) key[45 + i] = (uint8_t)(0x80 + i);
        CHECK(cbor_parse_all(key, sizeof key, &it) == CBOR_OK, "accepted");
        CHECK(cbor_map_get_int(&it, 1, &v) && cbor_int(&v, &i64) && i64 == 2, "kty EC2");
        CHECK(cbor_map_get_int(&it, 3, &v) && cbor_int(&v, &i64) && i64 == -7, "alg ES256");
        CHECK(cbor_map_get_int(&it, -1, &v) && cbor_int(&v, &i64) && i64 == 1, "crv P-256");
        CHECK(cbor_map_get_int(&it, -2, &v) && v.type == CBOR_BYTES && v.v == 32 && v.p[31] == 31, "x");
        CHECK(cbor_map_get_int(&it, -3, &v) && v.type == CBOR_BYTES && v.v == 32 && v.p[0] == 0x80, "y");
    }

    TEST("cbor: refusals, one of each kind");
    REFUSE(CBOR_E_TRUNCATED, 0x19, 0x01);                          /* a 2-byte argument cut short */
    REFUSE(CBOR_E_TRUNCATED, 0x43, 0x01, 0x02);                    /* 3 bytes promised, 2 there */
    REFUSE(CBOR_E_TRUNCATED, 0x82, 0x01);                          /* an array of 2 holding 1 */
    REFUSE(CBOR_E_TRUNCATED, 0xa1, 0x01);                          /* a key and no value */
    REFUSE(CBOR_E_INDEFINITE, 0x5f, 0x41, 0x00, 0xff);             /* an indefinite byte string */
    REFUSE(CBOR_E_INDEFINITE, 0x9f, 0xff);                         /* an indefinite array */
    REFUSE(CBOR_E_INDEFINITE, 0xbf, 0xff);                         /* an indefinite map */
    REFUSE(CBOR_E_RESERVED, 0x1c);                                 /* additional information 28 */
    REFUSE(CBOR_E_NOT_SHORTEST, 0x18, 0x17);                       /* 23 in a 1-byte argument */
    REFUSE(CBOR_E_NOT_SHORTEST, 0x19, 0x00, 0xff);                 /* 255 in a 2-byte argument */
    REFUSE(CBOR_E_NOT_SHORTEST, 0x1a, 0x00, 0x00, 0xff, 0xff);     /* 65535 in a 4-byte argument */
    REFUSE(CBOR_E_NOT_SHORTEST, 0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff);
    REFUSE(CBOR_E_NOT_SHORTEST, 0x58, 0x01, 0x00);                 /* a length too */
    REFUSE(CBOR_E_TAG, 0xc1, 0x1a, 0x51, 0x4b, 0x67, 0xb0);        /* tag 1, an epoch time */
    REFUSE(CBOR_E_FLOAT, 0xf9, 0x3c, 0x00);                        /* 1.0, half */
    REFUSE(CBOR_E_FLOAT, 0xfa, 0x47, 0xc3, 0x50, 0x00);            /* 100000.0, single */
    REFUSE(CBOR_E_FLOAT, 0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a);
    REFUSE(CBOR_E_SIMPLE, 0xf7);                                   /* undefined */
    REFUSE(CBOR_E_SIMPLE, 0xf0);                                   /* simple(16) */
    REFUSE(CBOR_E_SIMPLE, 0xf8, 0xff);                             /* simple(255) */
    REFUSE(CBOR_E_SIMPLE, 0xff);                                   /* a break outside anything */
    REFUSE(CBOR_E_UTF8, 0x62, 0xc0, 0x80);                         /* an overlong NUL */
    REFUSE(CBOR_E_UTF8, 0x63, 0xed, 0xa0, 0x80);                   /* a surrogate */
    REFUSE(CBOR_E_UTF8, 0x61, 0xff);
    REFUSE(CBOR_E_DUPLICATE, 0xa2, 0x01, 0x00, 0x01, 0x01);        /* {1: 0, 1: 1} */
    REFUSE(CBOR_E_DUPLICATE, 0xa2, 0x61, 'a', 0x00, 0x61, 'a', 0x01);
    {
        uint8_t deep[CBOR_DEPTH_MAX + 2];
        for (int i = 0; i < CBOR_DEPTH_MAX + 1; i++) deep[i] = 0x81;   /* [[[...]]] */
        deep[CBOR_DEPTH_MAX + 1] = 0x00;
        CHECK(parse_all(deep, CBOR_DEPTH_MAX + 2) == CBOR_E_DEPTH, "one container past the depth limit");
        CHECK(parse_all(deep + 1, CBOR_DEPTH_MAX + 1) == CBOR_OK, "exactly the depth limit is accepted");
        uint8_t wide[2 + CBOR_CONTAINER_MAX + 1] = { 0x98, CBOR_CONTAINER_MAX + 1 };
        CHECK(parse_all(wide, sizeof wide) == CBOR_E_LIMIT, "an array past the element limit");
        wide[1] = CBOR_CONTAINER_MAX;
        CHECK(parse_all(wide, sizeof wide - 1) == CBOR_OK, "an array at the element limit");
        /* CBOR_ITEMS_MAX: arrays of 64 arrays of 64 zeros, past 4096 items in all */
        static uint8_t many[1 + 2 + 65 * (2 + 64)];
        size_t at = 0;
        many[at++] = 0x98;
        many[at++] = 64;
        for (int a = 0; a < 64; a++) {
            many[at++] = 0x98;
            many[at++] = 64;
            for (int z = 0; z < 64; z++) many[at++] = 0x00;
        }
        CHECK(parse_all(many, at) == CBOR_E_LIMIT, "past the item limit (%d items)", 1 + 64 + 64 * 64);
    }
    CHECK(cbor_parse(NULL, 1, &it, NULL) == CBOR_E_ARG && cbor_parse(NULL, 0, &it, NULL) == CBOR_E_TRUNCATED, "NULL buffers");
    CHECK(cbor_parse((const uint8_t *)"", 0, NULL, NULL) == CBOR_E_ARG, "a NULL out");
    {
        static const uint8_t bad[] = { 0xa1, 0x01, 0xf7 };
        size_t used = 7;
        CHECK(cbor_parse(bad, sizeof bad, &it, &used) == CBOR_E_SIMPLE && used == 0 && it.head == NULL && it.len == 0,
              "a refusal leaves the item zero");
        CHECK(cbor_strerror(CBOR_E_DUPLICATE)[0] && cbor_strerror(12345)[0], "every code has a name");
    }

    return report("cbor");
}
