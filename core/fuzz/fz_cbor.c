// fz_cbor.c - the strict CBOR reader (lib/cbor/cbor.h) on any bytes: the attestation objects, COSE_Keys and
// extension maps a WebAuthn client hands the server.
//
// Invariants:
//   - cbor_parse answers CBOR_OK or one of its codes; a refusal leaves the item zero and used 0;
//   - an accepted item starts at the input and spans exactly `used` bytes, no more than the input;
//     cbor_parse_all accepts exactly when used is the whole input;
//   - every element of an accepted array and every pair of an accepted map can be read back (i below the count),
//     none past it, and each lies inside its container's bytes, recursively;
//   - reading is deterministic: the same input answers the same item twice.
#include "fz.h"

#include "cbor/cbor.h"

static void walk(const cbor_item *it, int depth) {
    FZ_CHECK(depth <= CBOR_DEPTH_MAX + 1);
    const uint8_t *lo = it->head, *hi = it->head + it->len;
    cbor_item a, b;
    int64_t v;
    switch (it->type) {
    case CBOR_ARRAY:
        FZ_CHECK(it->v <= CBOR_CONTAINER_MAX);
        for (uint64_t i = 0; i < it->v; i++) {
            FZ_CHECK(cbor_array_at(it, i, &a));
            FZ_CHECK(a.head >= lo && a.head + a.len <= hi);
            walk(&a, depth + 1);
        }
        FZ_CHECK(!cbor_array_at(it, it->v, &a));
        break;
    case CBOR_MAP:
        FZ_CHECK(it->v <= CBOR_CONTAINER_MAX);
        for (uint64_t i = 0; i < it->v; i++) {
            FZ_CHECK(cbor_map_at(it, i, &a, &b));
            FZ_CHECK(a.head >= lo && b.head >= a.head + a.len && b.head + b.len <= hi);
            // No two keys are the same bytes (the reader refuses duplicates).
            for (uint64_t j = 0; j < i; j++) {
                cbor_item k2, v2;
                FZ_CHECK(cbor_map_at(it, j, &k2, &v2));
                FZ_CHECK(!(k2.len == a.len && memcmp(k2.head, a.head, a.len) == 0));
            }
            if (cbor_int(&a, &v)) {
                cbor_item got;
                FZ_CHECK(cbor_map_get_int(it, v, &got) && got.head == b.head);
            }
            walk(&a, depth + 1);
            walk(&b, depth + 1);
        }
        FZ_CHECK(!cbor_map_at(it, it->v, &a, &b));
        break;
    case CBOR_BYTES:
    case CBOR_TEXT:
        FZ_CHECK(it->p >= lo && it->p + it->v == hi);
        break;
    default:
        FZ_CHECK(it->len >= 1 && it->len <= 9);
        break;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);   // an exact-size buffer, so a read past it is ASan's to see
    if (size) memcpy(copy, data, size);
    cbor_item it, again;
    size_t used = 99, used2 = 99;
    int rc = cbor_parse(copy, size, &it, &used);
    FZ_CHECK(rc <= 0 && rc >= CBOR_E_ARG);
    int rc2 = cbor_parse(copy, size, &again, &used2);
    FZ_CHECK(rc2 == rc && used2 == used && memcmp(&it, &again, sizeof it) == 0);
    if (rc == CBOR_OK) {
        FZ_CHECK(it.head == copy && it.len == used && used >= 1 && used <= size);
        walk(&it, 0);
        FZ_CHECK((cbor_parse_all(copy, size, &again) == CBOR_OK) == (used == size));
    } else {
        static const cbor_item zero;
        FZ_CHECK(used == 0 && memcmp(&it, &zero, sizeof it) == 0);
        FZ_CHECK(cbor_strerror(rc)[0] != 0);
    }
    free(copy);
    return 0;
}
