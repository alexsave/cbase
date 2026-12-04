// lib_soft_authn.c - the tests' software authenticator (lib_soft_authn.h).
#include "lib_soft_authn.h"

#include <openssl/core_names.h>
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

bool sa_new(sa_cred *c, int alg, uint8_t seed, size_t id_len) {
    memset(c, 0, sizeof *c);
    c->alg = alg;
    c->key = alg == -8 ? EVP_PKEY_Q_keygen(NULL, NULL, "ED25519") : EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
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

size_t sa_sign(const sa_cred *c, const uint8_t *ad, size_t ad_len, const char *cdj, size_t cdj_len, uint8_t *sig, size_t cap) {
    uint8_t msg[4096];
    if (ad_len + 32 > sizeof msg) return 0;
    memcpy(msg, ad, ad_len);
    SHA256((const uint8_t *)cdj, cdj_len, msg + ad_len);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    size_t n = cap;
    bool ok = md && EVP_DigestSignInit(md, NULL, c->alg == -8 ? NULL : EVP_sha256(), NULL, c->key) == 1 &&
              EVP_DigestSign(md, sig, &n, msg, ad_len + 32) == 1;
    EVP_MD_CTX_free(md);
    return ok ? n : 0;
}
