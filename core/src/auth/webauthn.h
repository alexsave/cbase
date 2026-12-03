// webauthn.h - the relying party's checks of WebAuthn Level 3 (https://www.w3.org/TR/webauthn-3/), sections 7.1
// (registering a new credential) and 7.2 (verifying an authentication assertion), for the passkeys of the OAuth
// login page (docs/OAUTH.md, "Passkeys"). Pure over buffers: no store, no clock, no randomness; the caller (oauth/
// oauth_authorize.c) owns the challenges and the credential records and calls these in the order the spec's steps run.
//
// WHAT IS FIXED HERE, AND WHY (docs/OAUTH.md section 4 says it to an operator):
//   - The relying party is the issuer's host (its RP ID) and the issuer's origin (scheme, host and a port that is not
//     the default). clientDataJSON's origin must be that origin byte for byte; crossOrigin true and any topOrigin are
//     refused, because the login page is never framed (its CSP says frame-ancestors 'none').
//   - User presence and user verification are required, every time: a passkey here replaces a password, so it must
//     be a second factor in itself. BE and BS are read and kept, never required.
//   - ES256 (COSE -7, ECDSA P-256 with SHA-256) and EdDSA (COSE -8, Ed25519) only; RS256 and every other algorithm
//     is refused.
//   - Attestation is "none" when asked for, and whatever format an authenticator answers, no attestation statement
//     is verified: the format's name is kept and nothing is trusted on its strength (no AAGUID allow list, no trust
//     anchors; L3 7.1 steps 21 to 24 are the steps left out).
//
// Each check that refuses answers a cb_wa_err naming the step, which the caller logs (and the tests read); the person
// sees one error line whatever it was.
#ifndef CB_WEBAUTHN_H
#define CB_WEBAUTHN_H

#include "core_json.h"
#include "store/store.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CB_WA_CHALLENGE_LEN 32     // the bytes of a challenge (decision 6: 32 from the platform's CSPRNG)
#define CB_WA_ALG_ES256     (-7)
#define CB_WA_ALG_EDDSA     (-8)

// The authenticator data's flags (L3 6.1).
#define CB_WA_FLAG_UP 0x01   // user present
#define CB_WA_FLAG_UV 0x04   // user verified
#define CB_WA_FLAG_BE 0x08   // backup eligible
#define CB_WA_FLAG_BS 0x10   // backed up
#define CB_WA_FLAG_AT 0x40   // attested credential data included
#define CB_WA_FLAG_ED 0x80   // extension data included

// The largest attestation object and authenticator data read: an ES256 credential with the longest id is 1170 bytes
// of authenticator data, and a packed attestation with a certificate chain fits well inside this.
#define CB_WA_ATT_OBJ_MAX   4096
#define CB_WA_AUTH_DATA_MAX 2048
#define CB_WA_SIG_MAX       128    // a DER ECDSA P-256 signature is at most 72 bytes, Ed25519's 64

typedef enum {
    CB_WA_OK = 0,
    CB_WA_E_CLIENT_DATA,       // clientDataJSON is no client data (core_json.h cb_js_webauthn_client_data)
    CB_WA_E_TYPE,              // C.type is not the ceremony's
    CB_WA_E_CHALLENGE,         // C.challenge is not 32 bytes of canonical base64url, or names no live challenge of this ceremony
    CB_WA_E_ORIGIN,            // C.origin is not the relying party's
    CB_WA_E_CROSS_ORIGIN,      // C.crossOrigin is true
    CB_WA_E_TOP_ORIGIN,        // C.topOrigin is present
    CB_WA_E_ATT_OBJ,           // the attestation object is no CBOR map of fmt, authData and attStmt
    CB_WA_E_AUTH_DATA,         // the authenticator data does not parse
    CB_WA_E_RP_ID,             // rpIdHash is not SHA-256 of the RP ID
    CB_WA_E_UP,                // the UP flag is clear
    CB_WA_E_UV,                // the UV flag is clear
    CB_WA_E_BACKUP,            // BS set with BE clear, or BE other than the credential's
    CB_WA_E_NO_CREDENTIAL,     // registration: no attested credential data
    CB_WA_E_CRED_ID,           // a credential id of no length or more than 1023 bytes
    CB_WA_E_KEY,               // the COSE_Key is malformed, or not a point or key of its curve
    CB_WA_E_ALG,               // an algorithm this server does not accept
    CB_WA_E_SIGNATURE,         // the signature does not verify
    CB_WA_E_SIGN_COUNT,        // the counter did not move forward (a possible clone)
    CB_WA_E_UNKNOWN_CREDENTIAL,// no passkey has that credential id
    CB_WA_E_USER_HANDLE,       // userHandle absent or not the credential's account
} cb_wa_err;

// The name of a refusal for a log line ("origin", "sign count", ...).
const char *cb_wa_err_name(cb_wa_err e);

// ---- the parts ------------------------------------------------------------------------------------

// Authenticator data (L3 6.1), read in place: pointers into the bytes given.
typedef struct {
    const uint8_t *rp_id_hash;   // 32 bytes
    uint8_t        flags;
    uint32_t       sign_count;
    // With CB_WA_FLAG_AT: the attested credential data (L3 6.5.1).
    const uint8_t *aaguid;       // 16 bytes
    const uint8_t *cred_id;
    size_t         cred_id_len;
    const uint8_t *cose_key;     // one CBOR item (lib/cbor), as the authenticator wrote it
    size_t         cose_key_len;
    // With CB_WA_FLAG_ED: the extension outputs, one CBOR map.
    const uint8_t *ext;
    size_t         ext_len;
} cb_wa_auth_data;

// Reads n bytes of authenticator data. CB_WA_OK, or CB_WA_E_AUTH_DATA for: fewer than 37 bytes; AT set and the
// attested credential data cut short, a credential id of 0 or more than 1023 bytes (CB_WA_E_CRED_ID), a key that is
// not one strict CBOR item; ED set and no strict CBOR map after it; ED clear and anything after; AT clear and anything
// but the extensions. *out is zeroed on a refusal.
cb_wa_err cb_wa_auth_data_parse(const uint8_t *p, size_t n, cb_wa_auth_data *out);

// A credential public key (L3 6.5.1.1, RFC 9053): an EC2 key on P-256 for ES256 (kty 2, alg -7, crv 1, 32-byte x and
// y), or an OKP key for EdDSA (kty 1, alg -8, crv 6 Ed25519, a 32-byte x). CB_WA_OK and its alg; CB_WA_E_ALG for an
// alg (or a key type) this server does not accept, RS256 among them; CB_WA_E_KEY for a key that is malformed or no
// point of its curve.
cb_wa_err cb_wa_cose_key_check(const uint8_t *key, size_t n, int *alg);

// Does `sig` verify under the COSE_Key `key` (of algorithm alg) over authData || SHA-256(clientDataJSON) (L3 7.2 step
// 24)? ES256 takes a DER signature (ASN.1 Ecdsa-Sig-Value, as WebAuthn sends it), EdDSA the raw 64 bytes.
bool cb_wa_signature_ok(const uint8_t *key, size_t key_len, int alg, const uint8_t *auth_data, size_t auth_data_len,
                        const uint8_t *client_data, size_t client_data_len, const uint8_t *sig, size_t sig_len);

// ---- the two ceremonies ---------------------------------------------------------------------------

// The relying party (decision 2): the RP ID (the issuer's host) and the one origin a ceremony may come from.
typedef struct {
    const char *rp_id;
    const char *origin;
} cb_wa_rp;

// The client data's checks that need no store (L3 7.1 steps 5 to 11, 7.2 steps 9 to 15): parsed strictly, of type
// `type` ("webauthn.create" or "webauthn.get"), from the relying party's origin, not cross-origin, no topOrigin; and
// the challenge it names, decoded, into challenge (its own text must be the canonical base64url of 32 bytes). The
// caller then takes that challenge from the store (steps 8 and 12: "equals the challenge issued").
cb_wa_err cb_wa_client_data_check(const cb_wa_rp *rp, const char *type, const uint8_t *client_data, size_t n,
                                  uint8_t challenge[CB_WA_CHALLENGE_LEN]);

// Registration, after the client data's checks and the challenge's (L3 7.1 steps 12 to 25): the attestation object
// read (fmt, authData, attStmt), the RP ID hash, UP, UV, BE and BS, the credential's id and key and the key's
// algorithm. On CB_WA_OK, *out is the passkey to store but for user_id, created_at and last_used_at, which the caller
// sets (steps 26 and 27, the store's: an id already registered is refused at the put).
cb_wa_err cb_wa_register(const cb_wa_rp *rp, const uint8_t *att_obj, size_t att_obj_len, cb_passkey_row *out);

// Authentication, after the client data's checks, the challenge's, and the credential record found by the
// credential id (L3 7.2 steps 16 to 25): the RP ID hash, UP, UV, BE against the record's, BS, the signature, and
// the counter (step 25: when either the stored counter or the new one is not zero, the new one must be greater).
// On CB_WA_OK, *new_count and *backup_state are what the record moves to.
cb_wa_err cb_wa_assert(const cb_wa_rp *rp, const cb_passkey_row *cred, const uint8_t *auth_data, size_t auth_data_len,
                       const uint8_t *client_data, size_t client_data_len, const uint8_t *sig, size_t sig_len,
                       int64_t *new_count, bool *backup_state);

#endif
