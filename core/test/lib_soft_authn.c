// lib_soft_authn.c - the tests' software authenticator (lib_soft_authn.h).
#include "lib_soft_authn.h"

#include "rng.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>

void sa_cbor_head(uint8_t *out, size_t *at, int major, uint64_t v) {
    uint8_t m = (uint8_t)(major << 5);
    if (v < 24) {
        out[(*at)++] = m | (uint8_t)v;
    } else if (v <= 0xff) {
        out[(*at)++] = m | 24;
        out[(*at)++] = (uint8_t)v;
    } else if (v <= 0xffff) {
        out[(*at)++] = m | 25;
        out[(*at)++] = (uint8_t)(v >> 8);
        out[(*at)++] = (uint8_t)v;
    } else {
        out[(*at)++] = m | 26;
        for (int s = 24; s >= 0; s -= 8) out[(*at)++] = (uint8_t)(v >> s);
    }
}

// An integer (major 0 or 1) in the shortest form.
static void cbor_int(uint8_t *out, size_t *at, int64_t v) {
    if (v >= 0) sa_cbor_head(out, at, 0, (uint64_t)v);
    else sa_cbor_head(out, at, 1, (uint64_t)(-1 - v));
}

static void cbor_bytes(uint8_t *out, size_t *at, const uint8_t *p, size_t n) {
    sa_cbor_head(out, at, 2, n);
    memcpy(out + *at, p, n);
    *at += n;
}

static void cbor_text(uint8_t *out, size_t *at, const char *s) {
    size_t n = strlen(s);
    sa_cbor_head(out, at, 3, n);
    memcpy(out + *at, s, n);
    *at += n;
}

// The P-256 group's order n, big-endian: a scalar d is a private key when 0 < d < n.
static const uint8_t P256_ORDER[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
};

// 32 bytes from the seeded stream (lib/rng.h), so a key is a function of the seed and nothing else.
static void draw32(uint64_t *state, uint8_t out[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t v = rng_splitmix64(state);
        for (int b = 0; b < 8; b++) out[i * 8 + b] = (uint8_t)(v >> (56 - 8 * b));
    }
}

// A P-256 key whose scalar is the stream's next draw below the group order (a draw out of range is dropped and the
// next one taken, still deterministic). The public point is computed by OpenSSL's import.
static EVP_PKEY *p256_from_stream(uint64_t *state) {
    uint8_t d[32];
    for (int tries = 0; tries < 64; tries++) {
        draw32(state, d);
        bool zero = true;
        for (int i = 0; i < 32; i++) if (d[i]) zero = false;
        if (zero || memcmp(d, P256_ORDER, 32) >= 0) continue;
        BIGNUM *bn = BN_bin2bn(d, 32, NULL);
        OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
        EC_GROUP *grp = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
        EC_POINT *pt = grp ? EC_POINT_new(grp) : NULL;
        uint8_t pub[65];
        EVP_PKEY *key = NULL;
        // The import takes the public point as given, so it is computed here: d * G.
        if (bn && bld && pt && EC_POINT_mul(grp, pt, bn, NULL, NULL, NULL) == 1 &&
            EC_POINT_point2oct(grp, pt, POINT_CONVERSION_UNCOMPRESSED, pub, sizeof pub, NULL) == sizeof pub &&
            OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0) == 1 &&
            OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, bn) == 1 &&
            OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof pub) == 1) {
            OSSL_PARAM *params = OSSL_PARAM_BLD_to_param(bld);
            EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
            if (params && ctx && EVP_PKEY_fromdata_init(ctx) == 1) EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params);
            EVP_PKEY_CTX_free(ctx);
            OSSL_PARAM_free(params);
        }
        EC_POINT_free(pt);
        EC_GROUP_free(grp);
        OSSL_PARAM_BLD_free(bld);
        BN_clear_free(bn);
        OPENSSL_cleanse(d, sizeof d);
        return key;
    }
    return NULL;
}

bool sa_new(sa_cred *c, int alg, uint8_t seed, size_t id_len) {
    memset(c, 0, sizeof *c);
    c->alg = alg;
    uint64_t state = rng_seed64(((uint64_t)seed << 8) | (alg == -8 ? 8u : 7u));
    if (alg == -8) {
        uint8_t sk[32];
        draw32(&state, sk);
        c->key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk, sizeof sk);
        OPENSSL_cleanse(sk, sizeof sk);
    } else {
        c->key = p256_from_stream(&state);
    }
    if (id_len > sizeof c->id) id_len = sizeof c->id;
    for (size_t i = 0; i < id_len; i++) c->id[i] = (uint8_t)(seed * 31 + i * 7 + 1);
    c->id_len = id_len;
    return c->key != NULL;
}

void sa_free(sa_cred *c) {
    EVP_PKEY_free(c->key);
    memset(c, 0, sizeof *c);
}

size_t sa_cose_key(const sa_cred *c, uint8_t *out, size_t cap) {
    if (cap < 96) return 0;
    size_t at = 0;
    if (c->alg == -8) {
        uint8_t x[32];
        size_t xn = sizeof x;
        if (EVP_PKEY_get_raw_public_key(c->key, x, &xn) != 1 || xn != 32) return 0;
        sa_cbor_head(out, &at, 5, 4);   // {1: 1 (OKP), 3: -8, -1: 6 (Ed25519), -2: x}
        cbor_int(out, &at, 1);
        cbor_int(out, &at, 1);
        cbor_int(out, &at, 3);
        cbor_int(out, &at, -8);
        cbor_int(out, &at, -1);
        cbor_int(out, &at, 6);
        cbor_int(out, &at, -2);
        cbor_bytes(out, &at, x, 32);
        return at;
    }
    uint8_t pub[65];
    size_t pn = 0;
    if (EVP_PKEY_get_octet_string_param(c->key, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof pub, &pn) != 1 || pn != 65) return 0;
    sa_cbor_head(out, &at, 5, 5);   // {1: 2 (EC2), 3: alg, -1: 1 (P-256), -2: x, -3: y}
    cbor_int(out, &at, 1);
    cbor_int(out, &at, 2);
    cbor_int(out, &at, 3);
    cbor_int(out, &at, c->alg);
    cbor_int(out, &at, -1);
    cbor_int(out, &at, 1);
    cbor_int(out, &at, -2);
    cbor_bytes(out, &at, pub + 1, 32);
    cbor_int(out, &at, -3);
    cbor_bytes(out, &at, pub + 33, 32);
    return at;
}

size_t sa_client_data(char *out, size_t cap, const char *type, const char *challenge_b64url, const char *origin, const char *extra) {
    int n = snprintf(out, cap, "{\"type\":\"%s\",\"challenge\":\"%s\",\"origin\":\"%s\",\"crossOrigin\":false%s}", type,
                     challenge_b64url, origin, extra ? extra : "");
    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

size_t sa_auth_data_write(uint8_t *out, size_t cap, const sa_auth_data *a) {
    size_t need = 37 + (a->attested ? 18 + a->cred_id_len + a->cose_len : 0) + a->ext_len;
    if (need > cap) return 0;
    SHA256((const uint8_t *)a->rp_id, strlen(a->rp_id), out);
    out[32] = a->flags;
    out[33] = (uint8_t)(a->count >> 24);
    out[34] = (uint8_t)(a->count >> 16);
    out[35] = (uint8_t)(a->count >> 8);
    out[36] = (uint8_t)a->count;
    size_t at = 37;
    if (a->attested) {
        memset(out + at, 0, 16);   // the AAGUID: none
        at += 16;
        out[at++] = (uint8_t)(a->cred_id_len >> 8);
        out[at++] = (uint8_t)a->cred_id_len;
        memcpy(out + at, a->cred_id, a->cred_id_len);
        at += a->cred_id_len;
        memcpy(out + at, a->cose, a->cose_len);
        at += a->cose_len;
    }
    if (a->ext_len) {
        memcpy(out + at, a->ext, a->ext_len);
        at += a->ext_len;
    }
    return at;
}

size_t sa_att_obj(uint8_t *out, size_t cap, const char *fmt, const uint8_t *ad, size_t ad_len) {
    if (cap < ad_len + 64) return 0;
    size_t at = 0;
    sa_cbor_head(out, &at, 5, 3);
    cbor_text(out, &at, "fmt");
    cbor_text(out, &at, fmt);
    cbor_text(out, &at, "attStmt");
    sa_cbor_head(out, &at, 5, 0);
    cbor_text(out, &at, "authData");
    cbor_bytes(out, &at, ad, ad_len);
    return at;
}

bool sa_deterministic_ecdsa(void) { return OPENSSL_VERSION_NUMBER >= 0x30200000L; }

size_t sa_sign(const sa_cred *c, const uint8_t *ad, size_t ad_len, const char *cdj, size_t cdj_len, uint8_t *sig, size_t cap) {
    uint8_t msg[4096];
    if (ad_len + 32 > sizeof msg) return 0;
    memcpy(msg, ad, ad_len);
    SHA256((const uint8_t *)cdj, cdj_len, msg + ad_len);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    size_t n = cap;
    bool ok = md && EVP_DigestSignInit(md, &pctx, c->alg == -8 ? NULL : EVP_sha256(), NULL, c->key) == 1;
    if (ok && c->alg != -8 && sa_deterministic_ecdsa()) {
        // RFC 6979 nonces, so the signature is a function of the key and the message (OpenSSL 3.2+).
        unsigned int nonce_type = 1;
        OSSL_PARAM params[2] = { OSSL_PARAM_uint("nonce-type", &nonce_type), OSSL_PARAM_END };
        ok = EVP_PKEY_CTX_set_params(pctx, params) == 1;
    }
    ok = ok && EVP_DigestSign(md, sig, &n, msg, ad_len + 32) == 1;
    EVP_MD_CTX_free(md);
    return ok ? n : 0;
}
