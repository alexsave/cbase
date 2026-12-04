// webauthn.c - the relying party's WebAuthn checks (webauthn.h). Each check names the step of WebAuthn Level 3
// section 7.1 (registration) or 7.2 (authentication) it is.
#include "auth/webauthn.h"

#include "b64/b64.h"
#include "cbor/cbor.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/sha.h>
#include <string.h>

const char *cb_wa_err_name(cb_wa_err e) {
    switch (e) {
    case CB_WA_OK: return "ok";
    case CB_WA_E_CLIENT_DATA: return "client data";
    case CB_WA_E_TYPE: return "type";
    case CB_WA_E_CHALLENGE: return "challenge";
    case CB_WA_E_ORIGIN: return "origin";
    case CB_WA_E_CROSS_ORIGIN: return "cross origin";
    case CB_WA_E_TOP_ORIGIN: return "top origin";
    case CB_WA_E_ATT_OBJ: return "attestation object";
    case CB_WA_E_AUTH_DATA: return "authenticator data";
    case CB_WA_E_RP_ID: return "rp id";
    case CB_WA_E_UP: return "user presence";
    case CB_WA_E_UV: return "user verification";
    case CB_WA_E_BACKUP: return "backup flags";
    case CB_WA_E_NO_CREDENTIAL: return "no credential";
    case CB_WA_E_CRED_ID: return "credential id";
    case CB_WA_E_KEY: return "key";
    case CB_WA_E_ALG: return "algorithm";
    case CB_WA_E_SIGNATURE: return "signature";
    case CB_WA_E_SIGN_COUNT: return "sign count";
    case CB_WA_E_UNKNOWN_CREDENTIAL: return "unknown credential";
    case CB_WA_E_USER_HANDLE: return "user handle";
    }
    return "unknown";
}

// ---- authenticator data (L3 6.1) ------------------------------------------------------------------

cb_wa_err cb_wa_auth_data_parse(const uint8_t *p, size_t n, cb_wa_auth_data *out) {
    memset(out, 0, sizeof *out);
    // rpIdHash (32), flags (1), signCount (4, big endian)
    if (!p || n < 37 || n > CB_WA_AUTH_DATA_MAX) return CB_WA_E_AUTH_DATA;
    cb_wa_auth_data d = { .rp_id_hash = p, .flags = p[32] };
    d.sign_count = (uint32_t)p[33] << 24 | (uint32_t)p[34] << 16 | (uint32_t)p[35] << 8 | p[36];
    size_t at = 37;
    cbor_item it;
    size_t used;
    if (d.flags & CB_WA_FLAG_AT) {
        // The attested credential data (L3 6.5.1): aaguid (16), credentialIdLength (2, big endian), credentialId,
        // credentialPublicKey (one CBOR item, whose own length is the only way to find its end).
        if (n - at < 18) return CB_WA_E_AUTH_DATA;
        d.aaguid = p + at;
        size_t len = (size_t)p[at + 16] << 8 | p[at + 17];
        at += 18;
        if (len == 0 || len > CB_PASSKEY_ID_MAX) return CB_WA_E_CRED_ID;
        if (n - at < len) return CB_WA_E_AUTH_DATA;
        d.cred_id = p + at;
        d.cred_id_len = len;
        at += len;
        if (cbor_parse(p + at, n - at, &it, &used) != CBOR_OK || it.type != CBOR_MAP) return CB_WA_E_AUTH_DATA;
        d.cose_key = p + at;
        d.cose_key_len = used;
        at += used;
    }
    if (d.flags & CB_WA_FLAG_ED) {
        if (cbor_parse(p + at, n - at, &it, &used) != CBOR_OK || it.type != CBOR_MAP) return CB_WA_E_AUTH_DATA;
        d.ext = p + at;
        d.ext_len = used;
        at += used;
    }
    if (at != n) return CB_WA_E_AUTH_DATA;   // nothing the flags do not account for
    *out = d;
    return CB_WA_OK;
}

// ---- keys -----------------------------------------------------------------------------------------

// The key's integer member `label`, or false.
static bool key_int(const cbor_item *m, int64_t label, int64_t *v) {
    cbor_item it;
    return cbor_map_get_int(m, label, &it) && cbor_int(&it, v);
}

// The key's byte-string member `label` of exactly `len` bytes, or NULL.
static const uint8_t *key_bytes(const cbor_item *m, int64_t label, size_t len) {
    cbor_item it;
    if (!cbor_map_get_int(m, label, &it) || it.type != CBOR_BYTES || it.v != len) return NULL;
    return it.p;
}

// The OpenSSL key of a COSE_Key: P-256 from 0x04 || x || y, or Ed25519 from x. NULL for anything else, a point off
// the curve included (the import checks it). *alg gets the key's alg (0 when it has none).
static EVP_PKEY *cose_pkey(const uint8_t *key, size_t n, int *alg, cb_wa_err *why) {
    cbor_item m;
    int64_t kty, a, crv;
    *alg = 0;
    *why = CB_WA_E_KEY;
    if (cbor_parse_all(key, n, &m) != CBOR_OK || m.type != CBOR_MAP || !key_int(&m, 1, &kty) || !key_int(&m, 3, &a)) return NULL;
    if (a != CB_WA_ALG_ES256 && a != CB_WA_ALG_EDDSA) {
        *why = CB_WA_E_ALG;   // RS256 (-257), PS256, ES384 and every other: refused by name, decision 4
        return NULL;
    }
    *alg = (int)a;
    if (!key_int(&m, -1, &crv)) return NULL;
    EVP_PKEY *pk = NULL;
    if (a == CB_WA_ALG_ES256) {
        const uint8_t *x = key_bytes(&m, -2, 32), *y = key_bytes(&m, -3, 32);
        if (kty != 2 || crv != 1 || !x || !y) return NULL;   // EC2 on P-256 (RFC 9053 7.1)
        uint8_t pub[65] = { 0x04 };
        memcpy(pub + 1, x, 32);
        memcpy(pub + 33, y, 32);
        OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
        OSSL_PARAM *params = NULL;
        EVP_PKEY_CTX *ctx = NULL;
        if (bld && OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) &&
            OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof pub) && (params = OSSL_PARAM_BLD_to_param(bld)) &&
            (ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)) && EVP_PKEY_fromdata_init(ctx) > 0) {
            if (EVP_PKEY_fromdata(ctx, &pk, EVP_PKEY_PUBLIC_KEY, params) <= 0) pk = NULL;
        }
        // The import decodes the point and refuses one that is not on P-256 (an uncompressed point cannot be the
        // identity), so a key that imports is a key of the curve.
        EVP_PKEY_CTX_free(ctx);
        OSSL_PARAM_free(params);
        OSSL_PARAM_BLD_free(bld);
    } else {
        const uint8_t *x = key_bytes(&m, -2, 32);
        if (kty != 1 || crv != 6 || !x) return NULL;   // OKP, Ed25519 (RFC 9053 7.2)
        pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, x, 32);
    }
    if (pk) *why = CB_WA_OK;
    return pk;
}

cb_wa_err cb_wa_cose_key_check(const uint8_t *key, size_t n, int *alg) {
    cb_wa_err why;
    if (n > CB_PASSKEY_KEY_MAX) {
        *alg = 0;
        return CB_WA_E_KEY;
    }
    EVP_PKEY *pk = cose_pkey(key, n, alg, &why);
    EVP_PKEY_free(pk);
    return why;
}

bool cb_wa_signature_ok(const uint8_t *key, size_t key_len, int alg, const uint8_t *auth_data, size_t auth_data_len,
                        const uint8_t *client_data, size_t client_data_len, const uint8_t *sig, size_t sig_len) {
    if (!sig || sig_len == 0 || sig_len > CB_WA_SIG_MAX || auth_data_len > CB_WA_AUTH_DATA_MAX) return false;
    int key_alg;
    cb_wa_err why;
    EVP_PKEY *pk = cose_pkey(key, key_len, &key_alg, &why);
    if (!pk || key_alg != alg) {   // the record's algorithm is the key's own, or nothing verifies
        EVP_PKEY_free(pk);
        return false;
    }
    // The signed bytes: authData || SHA-256(clientDataJSON) (L3 6.3.3 step 11, 7.2 step 23).
    uint8_t msg[CB_WA_AUTH_DATA_MAX + SHA256_DIGEST_LENGTH];
    memcpy(msg, auth_data, auth_data_len);
    SHA256(client_data, client_data_len, msg + auth_data_len);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    // ES256 hashes with SHA-256 and takes DER (OpenSSL refuses a DER that is not the one encoding of its value); EdDSA
    // takes the message whole and a 64-byte signature.
    bool ok = md && (alg != CB_WA_ALG_EDDSA || sig_len == 64) &&
              EVP_DigestVerifyInit(md, NULL, alg == CB_WA_ALG_ES256 ? EVP_sha256() : NULL, NULL, pk) == 1 &&
              EVP_DigestVerify(md, sig, sig_len, msg, auth_data_len + SHA256_DIGEST_LENGTH) == 1;
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pk);
    return ok;
}

// ---- the client data ------------------------------------------------------------------------------

cb_wa_err cb_wa_client_data_check(const cb_wa_rp *rp, const char *type, const uint8_t *client_data, size_t n,
                                  uint8_t challenge[CB_WA_CHALLENGE_LEN]) {
    memset(challenge, 0, CB_WA_CHALLENGE_LEN);
    cb_js_webauthn_client c;
    // 7.1 steps 5 and 6, 7.2 steps 9 and 10: UTF-8 decode and parse (strictly: core_json.h).
    if (!cb_js_webauthn_client_data((const char *)client_data, n, &c)) return CB_WA_E_CLIENT_DATA;
    // 7.1 step 7, 7.2 step 11: the type, exactly.
    if (strcmp(c.type, type) != 0) return CB_WA_E_TYPE;
    // 7.1 step 8, 7.2 step 12, the first half: the challenge is the canonical base64url of 32 bytes (the caller holds
    // it to the one issued, by taking it from the store).
    uint8_t raw[CB_WA_CHALLENGE_LEN + 3];
    char again[64];
    size_t cn = strlen(c.challenge);
    if (b64_decode(c.challenge, cn, raw, sizeof raw) != CB_WA_CHALLENGE_LEN ||
        b64url_encode(raw, CB_WA_CHALLENGE_LEN, again, sizeof again) < 0 || strcmp(again, c.challenge) != 0)
        return CB_WA_E_CHALLENGE;
    // 7.1 step 9, 7.2 step 13: the origin, byte for byte.
    if (strcmp(c.origin, rp->origin) != 0) return CB_WA_E_ORIGIN;
    // 7.1 step 10, 7.2 step 14: the page is never framed, so a cross-origin ceremony is none of this server's.
    if (c.cross_origin) return CB_WA_E_CROSS_ORIGIN;
    // 7.1 step 11, 7.2 step 15: the same for a top origin.
    if (c.has_top_origin) return CB_WA_E_TOP_ORIGIN;
    memcpy(challenge, raw, CB_WA_CHALLENGE_LEN);
    return CB_WA_OK;
}

// ---- the flags both ceremonies check ---------------------------------------------------------------

// rpIdHash, UP, UV, and BS only with BE (7.1 steps 14 to 17, 7.2 steps 16 to 19).
static cb_wa_err flags_check(const cb_wa_rp *rp, const cb_wa_auth_data *d) {
    uint8_t h[SHA256_DIGEST_LENGTH];
    SHA256((const uint8_t *)rp->rp_id, strlen(rp->rp_id), h);
    if (CRYPTO_memcmp(h, d->rp_id_hash, sizeof h) != 0) return CB_WA_E_RP_ID;
    if (!(d->flags & CB_WA_FLAG_UP)) return CB_WA_E_UP;
    if (!(d->flags & CB_WA_FLAG_UV)) return CB_WA_E_UV;   // userVerification "required" (decision 3)
    if ((d->flags & CB_WA_FLAG_BS) && !(d->flags & CB_WA_FLAG_BE)) return CB_WA_E_BACKUP;
    return CB_WA_OK;
}

// ---- registration (L3 7.1) ------------------------------------------------------------------------

cb_wa_err cb_wa_register(const cb_wa_rp *rp, const uint8_t *att_obj, size_t att_obj_len, cb_passkey_row *out) {
    memset(out, 0, sizeof *out);
    // Step 13: CBOR decoding of the attestation object, a map of exactly fmt, authData and attStmt.
    cbor_item m, fmt, ad, st;
    if (!att_obj || att_obj_len > CB_WA_ATT_OBJ_MAX || cbor_parse_all(att_obj, att_obj_len, &m) != CBOR_OK || m.type != CBOR_MAP ||
        m.v != 3 || !cbor_map_get_text(&m, "fmt", &fmt) || fmt.type != CBOR_TEXT || fmt.v < 1 || fmt.v > CB_PASSKEY_FMT_MAX ||
        !cbor_map_get_text(&m, "authData", &ad) || ad.type != CBOR_BYTES || !cbor_map_get_text(&m, "attStmt", &st) ||
        st.type != CBOR_MAP)
        return CB_WA_E_ATT_OBJ;
    cb_wa_auth_data d;
    cb_wa_err e = cb_wa_auth_data_parse(ad.p, (size_t)ad.v, &d);
    if (e != CB_WA_OK) return e;
    // Steps 14 to 17: rpIdHash, UP, UV, BS only with BE. Steps 18 and 19: BE and BS are kept, never required.
    if ((e = flags_check(rp, &d)) != CB_WA_OK) return e;
    if (!(d.flags & CB_WA_FLAG_AT)) return CB_WA_E_NO_CREDENTIAL;
    // Step 20: the key's algorithm is one pubKeyCredParams listed (ES256, EdDSA), and the key is a key of it.
    int alg;
    if ((e = cb_wa_cose_key_check(d.cose_key, d.cose_key_len, &alg)) != CB_WA_OK) return e;
    // Steps 21 to 24: the format is recorded and its statement is not verified (decision 5: attestation "none"; no
    // trust is drawn from it, so no format is refused for being unknown).
    // Step 25: the credential id is 1 to 1023 bytes (cb_wa_auth_data_parse held it). Steps 26 and 27 are the store's.
    memcpy(out->cred_id, d.cred_id, d.cred_id_len);
    out->cred_id_len = d.cred_id_len;
    memcpy(out->public_key, d.cose_key, d.cose_key_len);
    out->public_key_len = d.cose_key_len;
    out->alg = alg;
    out->sign_count = d.sign_count;
    out->backup_eligible = (d.flags & CB_WA_FLAG_BE) != 0;
    out->backup_state = (d.flags & CB_WA_FLAG_BS) != 0;
    memcpy(out->fmt, fmt.p, (size_t)fmt.v);
    out->fmt[fmt.v] = 0;
    return CB_WA_OK;
}

// ---- authentication (L3 7.2) ----------------------------------------------------------------------

cb_wa_err cb_wa_assert(const cb_wa_rp *rp, const cb_passkey_row *cred, const uint8_t *auth_data, size_t auth_data_len,
                       const uint8_t *client_data, size_t client_data_len, const uint8_t *sig, size_t sig_len,
                       int64_t *new_count, bool *backup_state) {
    *new_count = 0;
    *backup_state = false;
    cb_wa_auth_data d;
    cb_wa_err e = cb_wa_auth_data_parse(auth_data, auth_data_len, &d);
    if (e != CB_WA_OK) return e;
    // An assertion carries no attested credential data (L3 6.1: AT is for a registration): a set flag is not read.
    if (d.flags & CB_WA_FLAG_AT) return CB_WA_E_AUTH_DATA;
    // Steps 16 to 19: rpIdHash, UP, UV, BS only with BE.
    if ((e = flags_check(rp, &d)) != CB_WA_OK) return e;
    // Step 20: BE is what it was at registration (a credential's eligibility never changes).
    if (((d.flags & CB_WA_FLAG_BE) != 0) != cred->backup_eligible) return CB_WA_E_BACKUP;
    // Step 24 (23 is inside it): the signature over authData || SHA-256(clientDataJSON) with the record's key.
    if (!cb_wa_signature_ok(cred->public_key, cred->public_key_len, cred->alg, auth_data, auth_data_len, client_data,
                            client_data_len, sig, sig_len))
        return CB_WA_E_SIGNATURE;
    // Step 25: a counter that is in use must move forward; one that did not is a possible clone (decision 7).
    if ((d.sign_count != 0 || cred->sign_count != 0) && (int64_t)d.sign_count <= cred->sign_count) return CB_WA_E_SIGN_COUNT;
    // Steps 21 and 27: the backup state and the counter the record moves to.
    *new_count = d.sign_count;
    *backup_state = (d.flags & CB_WA_FLAG_BS) != 0;
    return CB_WA_OK;
}
