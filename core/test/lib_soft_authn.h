// lib_soft_authn.h - a software WebAuthn authenticator and client for the tests (unit_webauthn.c,
// unit_oauth_passkey.c): it holds real keys (OpenSSL: P-256 for ES256, Ed25519 for EdDSA) and writes the bytes a
// browser and an authenticator would (clientDataJSON, authenticator data, an attestation object, an assertion's
// signature), each with its own small encoder here, so the server's readers (lib/cbor, core_json.c, auth/webauthn.c)
// are tested against bytes they did not make. Every field can be set wrong on purpose.
#ifndef CB_LIB_SOFT_AUTHN_H
#define CB_LIB_SOFT_AUTHN_H

#include <openssl/evp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// A credential: its key and algorithm (-7 ES256, -8 EdDSA), its id, the counter it signs with.
typedef struct {
    EVP_PKEY *key;
    int       alg;
    uint8_t   id[64];
    size_t    id_len;
    uint32_t  count;
} sa_cred;

// A new key for alg and an id of id_len bytes, both a function of `seed` alone (the key from lib/rng.h's stream, never
// OpenSSL's RNG). false when OpenSSL fails.
bool sa_new(sa_cred *c, int alg, uint8_t seed, size_t id_len);
void sa_free(sa_cred *c);

// The credential's public key as a COSE_Key (RFC 9053): its length into out (cap bytes), 0 when it does not fit.
size_t sa_cose_key(const sa_cred *c, uint8_t *out, size_t cap);

// clientDataJSON as a browser writes it: {"type":..,"challenge":..,"origin":..,"crossOrigin":false} and then `extra`
// (raw text inserted before the closing brace, "" for none, e.g. ",\"topOrigin\":\"https://x\""). The length.
size_t sa_client_data(char *out, size_t cap, const char *type, const char *challenge_b64url, const char *origin, const char *extra);

// Authenticator data (L3 6.1): SHA-256 of rp_id, the flags, the counter; with attested set, the AAGUID (zero), the
// credential id and the COSE_Key; with ext set, that CBOR map after. The length, 0 when it does not fit.
typedef struct {
    const char    *rp_id;
    uint8_t        flags;
    uint32_t       count;
    bool           attested;
    const uint8_t *cred_id;
    size_t         cred_id_len;
    const uint8_t *cose;
    size_t         cose_len;
    const uint8_t *ext;
    size_t         ext_len;
} sa_auth_data;
size_t sa_auth_data_write(uint8_t *out, size_t cap, const sa_auth_data *a);

// An attestation object {"fmt": fmt, "attStmt": {}, "authData": ad}, keys in CTAP2's canonical order. The length.
size_t sa_att_obj(uint8_t *out, size_t cap, const char *fmt, const uint8_t *ad, size_t ad_len);

// true when ES256 signatures are deterministic too (RFC 6979 nonces, OpenSSL 3.2+); EdDSA always is. CI's OpenSSL
// 3.0 is not, so a test of equal signatures asks first.
bool sa_deterministic_ecdsa(void);

// The assertion's signature over ad || SHA-256(client data): DER for ES256, 64 bytes for EdDSA. The length, 0 on failure.
size_t sa_sign(const sa_cred *c, const uint8_t *ad, size_t ad_len, const char *cdj, size_t cdj_len, uint8_t *sig, size_t cap);

// CBOR's head for major type `major` and argument v, in the shortest form, appended at out[*at] (the test's own encoder).
void sa_cbor_head(uint8_t *out, size_t *at, int major, uint64_t v);

#endif
