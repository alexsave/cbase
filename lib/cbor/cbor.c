// cbor.c - the strict CBOR reader (cbor.h).
#include "cbor.h"

#include <string.h>

typedef struct {
    const uint8_t *p, *end;
    int            items;   // items read so far in this document
} reader;

// Is s[0..n) well-formed UTF-8 (RFC 3629: no overlong form, no surrogate, nothing past U+10FFFF)?
static bool utf8_ok(const uint8_t *s, uint64_t n) {
    for (uint64_t i = 0; i < n;) {
        uint8_t c = s[i];
        uint64_t k = c < 0x80 ? 1 : (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : (c >= 0xF0 && c <= 0xF4) ? 4 : 0;
        if (k == 0 || k > n - i) return false;
        for (uint64_t j = 1; j < k; j++)
            if ((s[i + j] & 0xC0) != 0x80) return false;
        uint8_t c1 = k > 1 ? s[i + 1] : 0;
        if ((c == 0xE0 && c1 < 0xA0) || (c == 0xED && c1 > 0x9F) || (c == 0xF0 && c1 < 0x90) || (c == 0xF4 && c1 > 0x8F)) return false;
        i += k;
    }
    return true;
}

// The argument of a head whose additional information is ai (0 to 27), read big endian from r, held to the
// shortest form: a value that would have fit a shorter head is refused.
static int read_arg(reader *r, uint8_t ai, uint64_t *arg) {
    if (ai < 24) {
        *arg = ai;
        return CBOR_OK;
    }
    size_t w = ai == 24 ? 1 : ai == 25 ? 2 : ai == 26 ? 4 : 8;
    if ((size_t)(r->end - r->p) < w) return CBOR_E_TRUNCATED;
    uint64_t v = 0;
    for (size_t i = 0; i < w; i++) v = (v << 8) | r->p[i];
    r->p += w;
    // The smallest value each width may carry: one below it fits the width before.
    static const uint64_t FLOOR[] = { 24, 0x100, 0x10000, 0x100000000ull };
    if (v < FLOOR[ai - 24]) return CBOR_E_NOT_SHORTEST;
    *arg = v;
    return CBOR_OK;
}

static int item(reader *r, int depth, cbor_item *out);

// The `count` items of an array, or the 2 * `count` of a map (keys at the even places), after the container's head.
static int children(reader *r, int depth, uint64_t count, bool map) {
    // The keys read so far, as encoded bytes: the shortest-form rule makes equal bytes the one test of equal keys.
    const uint8_t *key_at[CBOR_CONTAINER_MAX];
    size_t         key_len[CBOR_CONTAINER_MAX];
    for (uint64_t i = 0; i < count; i++) {
        cbor_item k;
        int rc = item(r, depth, &k);
        if (rc != CBOR_OK) return rc;
        if (!map) continue;
        for (uint64_t j = 0; j < i; j++)
            if (key_len[j] == k.len && memcmp(key_at[j], k.head, k.len) == 0) return CBOR_E_DUPLICATE;
        key_at[i] = k.head;
        key_len[i] = k.len;
        cbor_item v;
        if ((rc = item(r, depth, &v)) != CBOR_OK) return rc;
    }
    return CBOR_OK;
}

// One item at r->p, and everything inside it; `depth` is the number of containers it is inside.
static int item(reader *r, int depth, cbor_item *out) {
    memset(out, 0, sizeof *out);
    if (++r->items > CBOR_ITEMS_MAX) return CBOR_E_LIMIT;
    if (r->p >= r->end) return CBOR_E_TRUNCATED;
    const uint8_t *head = r->p++;
    uint8_t major = *head >> 5, ai = *head & 31;
    if (major == 7) {
        // Only false (20), true (21) and null (22). 25 to 27 are the floats; 24 and the rest the other simple
        // values; 31 the break, which only an indefinite container (refused) may hold.
        if (ai >= 25 && ai <= 27) return CBOR_E_FLOAT;
        if (ai >= 28 && ai <= 30) return CBOR_E_RESERVED;
        if (ai < 20 || ai > 22) return CBOR_E_SIMPLE;
        out->type = ai == 20 ? CBOR_FALSE : ai == 21 ? CBOR_TRUE : CBOR_NULL;
        out->head = head;
        out->len = 1;
        return CBOR_OK;
    }
    if (major == 6) return CBOR_E_TAG;
    if (ai == 31) return CBOR_E_INDEFINITE;
    if (ai >= 28) return CBOR_E_RESERVED;
    uint64_t arg;
    int rc = read_arg(r, ai, &arg);
    if (rc != CBOR_OK) return rc;
    out->head = head;
    out->v = arg;
    switch (major) {
    case 0: out->type = CBOR_UINT; break;
    case 1: out->type = CBOR_NEGINT; break;
    case 2:
    case 3:
        if (arg > (uint64_t)(r->end - r->p)) return CBOR_E_TRUNCATED;
        if (major == 3 && !utf8_ok(r->p, arg)) return CBOR_E_UTF8;
        out->type = major == 2 ? CBOR_BYTES : CBOR_TEXT;
        out->p = r->p;
        r->p += arg;
        break;
    default:   // 4 and 5
        if (depth >= CBOR_DEPTH_MAX) return CBOR_E_DEPTH;
        if (arg > CBOR_CONTAINER_MAX) return CBOR_E_LIMIT;
        out->type = major == 4 ? CBOR_ARRAY : CBOR_MAP;
        out->p = r->p;
        if ((rc = children(r, depth + 1, arg, major == 5)) != CBOR_OK) return rc;
        break;
    }
    out->len = (size_t)(r->p - head);
    return CBOR_OK;
}

int cbor_parse(const uint8_t *buf, size_t n, cbor_item *out, size_t *used) {
    if (used) *used = 0;
    if (!out) return CBOR_E_ARG;
    memset(out, 0, sizeof *out);
    if (!buf && n) return CBOR_E_ARG;
    static const uint8_t NONE[1];
    reader r = { buf ? buf : NONE, (buf ? buf : NONE) + n, 0 };
    int rc = item(&r, 0, out);
    if (rc != CBOR_OK) {
        memset(out, 0, sizeof *out);
        return rc;
    }
    if (used) *used = out->len;
    return CBOR_OK;
}

int cbor_parse_all(const uint8_t *buf, size_t n, cbor_item *out) {
    size_t used;
    int rc = cbor_parse(buf, n, out, &used);
    if (rc == CBOR_OK && used != n) {
        memset(out, 0, sizeof *out);
        return CBOR_E_TRAILING;
    }
    return rc;
}

// ---- reading an accepted item ---------------------------------------------------------------------

// The item at p inside `in` (an accepted container), which is read again to find its length: every byte of it was
// accepted when the document was, so this cannot fail on a document cbor_parse passed.
static bool next_in(const cbor_item *in, const uint8_t **p, cbor_item *out) {
    reader r = { *p, in->head + in->len, 0 };
    if (item(&r, 0, out) != CBOR_OK) return false;
    *p = r.p;
    return true;
}

bool cbor_array_at(const cbor_item *arr, uint64_t i, cbor_item *out) {
    if (!arr || arr->type != CBOR_ARRAY || i >= arr->v) return false;
    const uint8_t *p = arr->p;
    for (uint64_t k = 0; k <= i; k++)
        if (!next_in(arr, &p, out)) return false;
    return true;
}

bool cbor_map_at(const cbor_item *map, uint64_t i, cbor_item *key, cbor_item *val) {
    if (!map || map->type != CBOR_MAP || i >= map->v) return false;
    const uint8_t *p = map->p;
    for (uint64_t k = 0; k <= i; k++)
        if (!next_in(map, &p, key) || !next_in(map, &p, val)) return false;
    return true;
}

bool cbor_int(const cbor_item *it, int64_t *out) {
    if (!it) return false;
    if (it->type == CBOR_UINT && it->v <= (uint64_t)INT64_MAX) {
        *out = (int64_t)it->v;
        return true;
    }
    if (it->type == CBOR_NEGINT && it->v <= (uint64_t)INT64_MAX) {   // -1 - v down to INT64_MIN
        *out = -1 - (int64_t)it->v;
        return true;
    }
    return false;
}

bool cbor_text_is(const cbor_item *it, const char *s) {
    size_t n = strlen(s);
    return it && it->type == CBOR_TEXT && it->v == n && memcmp(it->p, s, n) == 0;
}

bool cbor_map_get_int(const cbor_item *map, int64_t key, cbor_item *out) {
    cbor_item k, v;
    for (uint64_t i = 0; map && map->type == CBOR_MAP && i < map->v; i++) {
        int64_t kv;
        if (!cbor_map_at(map, i, &k, &v)) return false;
        if (cbor_int(&k, &kv) && kv == key) {
            *out = v;
            return true;
        }
    }
    return false;
}

bool cbor_map_get_text(const cbor_item *map, const char *key, cbor_item *out) {
    cbor_item k, v;
    for (uint64_t i = 0; map && map->type == CBOR_MAP && i < map->v; i++) {
        if (!cbor_map_at(map, i, &k, &v)) return false;
        if (cbor_text_is(&k, key)) {
            *out = v;
            return true;
        }
    }
    return false;
}

const char *cbor_strerror(int rc) {
    switch (rc) {
    case CBOR_OK: return "ok";
    case CBOR_E_TRUNCATED: return "truncated";
    case CBOR_E_INDEFINITE: return "indefinite length";
    case CBOR_E_RESERVED: return "reserved additional information";
    case CBOR_E_NOT_SHORTEST: return "not the shortest form";
    case CBOR_E_TAG: return "a tag";
    case CBOR_E_FLOAT: return "a float";
    case CBOR_E_SIMPLE: return "a simple value";
    case CBOR_E_UTF8: return "text that is not UTF-8";
    case CBOR_E_DUPLICATE: return "a duplicate map key";
    case CBOR_E_DEPTH: return "nested too deep";
    case CBOR_E_LIMIT: return "too many items";
    case CBOR_E_TRAILING: return "bytes after the item";
    case CBOR_E_ARG: return "a bad argument";
    default: return "unknown";
    }
}
