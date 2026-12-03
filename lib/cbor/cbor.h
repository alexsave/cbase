// cbor.h - a small strict CBOR reader (RFC 8949) for the documents WebAuthn hands a relying party: the
// attestation object, a COSE_Key, an authenticator's extension outputs. It reads; it never writes.
//
// STRICT means every doubt is a refusal, never a repair. A document is refused for:
//   - an indefinite length (additional information 31) of any kind, or a reserved one (28 to 30);
//   - a head that is not the shortest form of its value (a 1-byte argument below 24, a 2-byte one below 256, ...),
//     so two keys are the same key exactly when their bytes are the same, and a duplicate cannot hide;
//   - a tag (major type 6): no WebAuthn structure this reader serves carries one;
//   - a float or a simple value other than false, true and null (major type 7), and the break code anywhere;
//   - text that is not well-formed UTF-8 (no overlong form, no surrogate, nothing past U+10FFFF);
//   - a map that holds the same key twice (compared as encoded bytes, which the shortest-form rule makes exact);
//   - nesting deeper than CBOR_DEPTH_MAX, more than CBOR_ITEMS_MAX items in one document, more than
//     CBOR_CONTAINER_MAX elements in one array or pairs in one map;
//   - a length that runs past the end of the buffer.
// Every item a caller reads is inside a document cbor_parse accepted, so the navigation below never meets bytes it
// has not checked.
//
// Pure over buffers: no allocation, no I/O, no clock. Thread-safe (no state).
#ifndef SHARED_CBOR_H
#define SHARED_CBOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CBOR_DEPTH_MAX     16     // containers inside containers: an attestation object is 3 deep
#define CBOR_ITEMS_MAX     4096   // items in one document, every key and value counted
#define CBOR_CONTAINER_MAX 64     // elements of one array, pairs of one map

// What cbor_parse answers: 0, or one of these (each a distinct refusal, so a test can name the one it meant).
enum {
    CBOR_OK = 0,
    CBOR_E_TRUNCATED = -1,     // a head or a length runs past the end
    CBOR_E_INDEFINITE = -2,    // additional information 31
    CBOR_E_RESERVED = -3,      // additional information 28 to 30
    CBOR_E_NOT_SHORTEST = -4,  // a head longer than its value needs
    CBOR_E_TAG = -5,           // major type 6
    CBOR_E_FLOAT = -6,         // a half, single or double float
    CBOR_E_SIMPLE = -7,        // a simple value other than false, true, null; or a break
    CBOR_E_UTF8 = -8,          // text that is not well-formed UTF-8
    CBOR_E_DUPLICATE = -9,     // a map with a key twice
    CBOR_E_DEPTH = -10,        // nesting past CBOR_DEPTH_MAX
    CBOR_E_LIMIT = -11,        // past CBOR_ITEMS_MAX or CBOR_CONTAINER_MAX
    CBOR_E_TRAILING = -12,     // cbor_parse_all: bytes after the one item
    CBOR_E_ARG = -13,          // a NULL buffer with a length, or a NULL out
};

typedef enum {
    CBOR_UINT,     // v is the value
    CBOR_NEGINT,   // the value is -1 - v
    CBOR_BYTES,    // v is the length, p the content
    CBOR_TEXT,     // v is the length, p the content (well-formed UTF-8, not NUL-terminated)
    CBOR_ARRAY,    // v is the count, p the first element's head
    CBOR_MAP,      // v is the pair count, p the first key's head
    CBOR_FALSE,
    CBOR_TRUE,
    CBOR_NULL,
} cbor_type;

// One item of an accepted document. `head` .. head + len is the item's whole encoding (its contents included), so
// an item can be compared, hashed or handed on as bytes.
typedef struct {
    cbor_type      type;
    uint64_t       v;
    const uint8_t *p;
    const uint8_t *head;
    size_t         len;
} cbor_item;

// Reads the one item at buf (n bytes) and everything inside it, holding every rule above. CBOR_OK with *out the
// item and *used its length in bytes (bytes may follow it: authenticator data puts a map after a COSE_Key); or a
// CBOR_E_* code, with *out zeroed and *used 0. used may be NULL.
int cbor_parse(const uint8_t *buf, size_t n, cbor_item *out, size_t *used);

// cbor_parse, and the item must be all n bytes: CBOR_E_TRAILING otherwise.
int cbor_parse_all(const uint8_t *buf, size_t n, cbor_item *out);

// ---- reading an accepted item ---------------------------------------------------------------------

// The i-th element of an array (0-based). false when `arr` is no array or i is past its end.
bool cbor_array_at(const cbor_item *arr, uint64_t i, cbor_item *out);

// The i-th pair of a map (0-based), its key and its value. false when `map` is no map or i is past its end.
bool cbor_map_at(const cbor_item *map, uint64_t i, cbor_item *key, cbor_item *val);

// The value of the map's member whose key is the integer `key` (a CBOR_UINT or CBOR_NEGINT of that value).
// false when there is none, or `map` is no map.
bool cbor_map_get_int(const cbor_item *map, int64_t key, cbor_item *out);

// The value of the map's member whose key is the text `key` (NUL-terminated, compared byte for byte).
bool cbor_map_get_text(const cbor_item *map, const char *key, cbor_item *out);

// The item as a signed 64-bit integer: true for a CBOR_UINT up to INT64_MAX or a CBOR_NEGINT down to INT64_MIN.
bool cbor_int(const cbor_item *it, int64_t *out);

// Is `it` text equal to the NUL-terminated `s`, byte for byte?
bool cbor_text_is(const cbor_item *it, const char *s);

// A short English name of a cbor_parse code, for a log line ("indefinite length", ...).
const char *cbor_strerror(int rc);

#endif
