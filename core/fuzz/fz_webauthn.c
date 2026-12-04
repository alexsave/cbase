// fz_webauthn.c - the WebAuthn readers of auth/webauthn.h and core_json.h on any bytes: what a browser posts to the
// OAuth login page's passkey steps.
//
// Input: [mode][bytes]. mode % 5 picks the reader:
//   0  cb_wa_auth_data_parse (authenticator data): on CB_WA_OK every part lies inside the input, the parts account
//      for every byte (37, then the attested credential data when AT is set, then the extensions when ED is),
//      the credential id is 1 to 1023 bytes, the key one CBOR map and the extensions another; a refusal leaves the
//      result zero;
//   1  cb_wa_cose_key_check: CB_WA_OK only with an algorithm this server takes (-7, -8);
//   2  cb_wa_register (an attestation object): on CB_WA_OK the row holds store.h's rule once the caller's fields
//      are set, its key passes cb_wa_cose_key_check with the row's algorithm, and its id is the authenticator data's;
//   3  cb_js_webauthn_client_data and cb_wa_client_data_check (clientDataJSON): every string read is NUL-ended
//      inside its field, and a check that passes saw the exact type and origin;
//   4  cb_wa_assert and cb_wa_signature_ok on a fixed credential and assertion with a fuzzed signature: [4][sel][bytes],
//      sel bit 0 the algorithm (ES256, EdDSA), bit 1 whether the bytes are the signature itself or an edit script
//      (pairs of position and xor) applied to the genuine one, so near-valid DER and near-valid EdDSA are reached.
//      A signature accepted is the genuine one, or for ES256 its other half of the pair (the same r and the order's
//      complement of s: ECDSA's one malleability), in DER of exactly the input's length; for EdDSA exactly the genuine
//      64 bytes (S below the group order makes it unique). cb_wa_assert agrees with cb_wa_signature_ok, and a refusal is CB_WA_E_SIGNATURE and moves no counter.
#include "fz.h"

#include "auth/webauthn.h"
#include "cbor/cbor.h"
#include "lib_soft_authn.h"

static const cb_wa_rp RP = { "api.example", "https://api.example" };

// One credential per algorithm with an assertion it signed (the tests' software authenticator, whose keys come from a
// seed): made once, at the first mode 4 input.
typedef struct {
    cb_passkey_row row;
    uint8_t        ad[64], sig[80];
    char           cdj[512];
    size_t         ad_len, cdj_len, sig_len;
} signed_assertion;
static signed_assertion g_sa[2];
static bool g_sa_ready;

static void make_assertions(void) {
    for (int k = 0; k < 2; k++) {
        signed_assertion *x = &g_sa[k];
        sa_cred c;
        FZ_CHECK(sa_new(&c, k ? -8 : -7, 70, 16));
        memset(x, 0, sizeof *x);
        x->row.public_key_len = sa_cose_key(&c, x->row.public_key, sizeof x->row.public_key);
        x->row.alg = c.alg;
        x->row.cred_id_len = c.id_len;
        memcpy(x->row.cred_id, c.id, c.id_len);
        x->cdj_len = sa_client_data(x->cdj, sizeof x->cdj, "webauthn.get", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", RP.origin, "");
        sa_auth_data a = { .rp_id = RP.rp_id, .flags = CB_WA_FLAG_UP | CB_WA_FLAG_UV, .count = 1 };
        x->ad_len = sa_auth_data_write(x->ad, sizeof x->ad, &a);
        x->sig_len = sa_sign(&c, x->ad, x->ad_len, x->cdj, x->cdj_len, x->sig, sizeof x->sig);
        FZ_CHECK(x->row.public_key_len > 0 && x->cdj_len > 0 && x->ad_len == 37 && x->sig_len > 0);
        sa_free(&c);
        // The genuine signature verifies, and the whole assertion passes.
        int64_t nc = 0;
        bool bs = false;
        FZ_CHECK(cb_wa_signature_ok(x->row.public_key, x->row.public_key_len, x->row.alg, x->ad, x->ad_len, (const uint8_t *)x->cdj,
                                    x->cdj_len, x->sig, x->sig_len));
        FZ_CHECK(cb_wa_assert(&RP, &x->row, x->ad, x->ad_len, (const uint8_t *)x->cdj, x->cdj_len, x->sig, x->sig_len, &nc, &bs) ==
                 CB_WA_OK);
        FZ_CHECK(nc == 1);
    }
    g_sa_ready = true;
}

// The r of a DER Ecdsa-Sig-Value, strictly: SEQUENCE { INTEGER r, INTEGER s } filling n bytes, short lengths only.
// *r and *rn point into d (the sign byte skipped); false when it is not that shape.
static bool der_r(const uint8_t *d, size_t n, const uint8_t **r, size_t *rn) {
    if (n < 8 || d[0] != 0x30 || d[1] != n - 2 || d[2] != 0x02 || d[3] == 0 || 4u + d[3] + 2 > n) return false;
    size_t rl = d[3], at = 4 + rl;
    if (d[at] != 0x02 || at + 2 + d[at + 1] != n) return false;
    *r = d + 4;
    *rn = rl;
    if (rl > 1 && **r == 0) { (*r)++; (*rn)--; }
    return true;
}

static void fuzz_signature(const uint8_t *p, size_t n) {
    if (!g_sa_ready) make_assertions();
    if (n < 1) return;
    int k = p[0] & 1;
    const signed_assertion *x = &g_sa[k];
    uint8_t sig[256];
    size_t sn;
    if (p[0] & 2) {
        memcpy(sig, x->sig, x->sig_len);
        sn = x->sig_len;
        for (size_t i = 1; i + 1 < n; i += 2) sig[p[i] % sn] ^= p[i + 1];
    } else {
        sn = n - 1 > sizeof sig ? sizeof sig : n - 1;
        memcpy(sig, p + 1, sn);
    }
    // Exact-size copies: a read past the signature is ASan's to see.
    uint8_t *e = malloc(sn ? sn : 1);
    memcpy(e, sig, sn);
    bool ok = cb_wa_signature_ok(x->row.public_key, x->row.public_key_len, x->row.alg, x->ad, x->ad_len, (const uint8_t *)x->cdj,
                                 x->cdj_len, e, sn);
    int64_t nc = 0;
    bool bs = true;
    cb_wa_err err = cb_wa_assert(&RP, &x->row, x->ad, x->ad_len, (const uint8_t *)x->cdj, x->cdj_len, e, sn, &nc, &bs);
    FZ_CHECK((err == CB_WA_OK) == ok);
    if (ok) {
        if (k) {
            FZ_CHECK(sn == x->sig_len && memcmp(e, x->sig, sn) == 0);
        } else {
            const uint8_t *r, *gr;
            size_t rn, grn;
            FZ_CHECK(der_r(e, sn, &r, &rn) && der_r(x->sig, x->sig_len, &gr, &grn));
            FZ_CHECK(rn == grn && memcmp(r, gr, rn) == 0);
        }
        FZ_CHECK(nc == 1 && !bs);
    } else {
        FZ_CHECK(err == CB_WA_E_SIGNATURE && nc == 0 && !bs);
    }
    free(e);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    uint8_t mode = data[0] % 5;
    size_t n = size - 1;
    uint8_t *p = malloc(n ? n : 1);   // exact size: a read past it is ASan's to see
    if (n) memcpy(p, data + 1, n);
    if (mode == 0) {
        cb_wa_auth_data d;
        cb_wa_err e = cb_wa_auth_data_parse(p, n, &d);
        if (e == CB_WA_OK) {
            FZ_CHECK(d.rp_id_hash == p && n >= 37);
            size_t at = 37;
            if (d.flags & CB_WA_FLAG_AT) {
                FZ_CHECK(d.aaguid == p + 37 && d.cred_id == p + 55 && d.cred_id_len >= 1 && d.cred_id_len <= CB_PASSKEY_ID_MAX);
                FZ_CHECK(d.cose_key == d.cred_id + d.cred_id_len);
                cbor_item k;
                FZ_CHECK(cbor_parse_all(d.cose_key, d.cose_key_len, &k) == CBOR_OK && k.type == CBOR_MAP);
                at = 55 + d.cred_id_len + d.cose_key_len;
            } else {
                FZ_CHECK(d.cred_id == NULL && d.cose_key == NULL);
            }
            if (d.flags & CB_WA_FLAG_ED) {
                cbor_item x;
                FZ_CHECK(d.ext == p + at && cbor_parse_all(d.ext, d.ext_len, &x) == CBOR_OK && x.type == CBOR_MAP);
                at += d.ext_len;
            } else {
                FZ_CHECK(d.ext == NULL);
            }
            FZ_CHECK(at == n);
        } else {
            FZ_CHECK(e == CB_WA_E_AUTH_DATA || e == CB_WA_E_CRED_ID);
            FZ_CHECK(d.rp_id_hash == NULL && d.cred_id == NULL && d.ext == NULL && d.flags == 0);
        }
    } else if (mode == 1) {
        int alg = 99;
        cb_wa_err e = cb_wa_cose_key_check(p, n, &alg);
        FZ_CHECK(e == CB_WA_OK || e == CB_WA_E_KEY || e == CB_WA_E_ALG);
        if (e == CB_WA_OK) FZ_CHECK(alg == CB_WA_ALG_ES256 || alg == CB_WA_ALG_EDDSA);
    } else if (mode == 2) {
        cb_passkey_row *row = malloc(sizeof *row);
        cb_wa_err e = cb_wa_register(&RP, p, n, row);
        if (e == CB_WA_OK) {
            snprintf(row->user_id, sizeof row->user_id, "a0000000-0000-4000-8000-000000000001");
            row->created_at = 1;
            FZ_CHECK(cb_passkey_row_ok(row));
            int alg = 0;
            FZ_CHECK(cb_wa_cose_key_check(row->public_key, row->public_key_len, &alg) == CB_WA_OK && alg == row->alg);
        } else {
            FZ_CHECK(row->cred_id_len == 0 && row->public_key_len == 0);
        }
        free(row);
    } else if (mode == 4) {
        fuzz_signature(p, n);
    } else {
        cb_js_webauthn_client c;
        if (cb_js_webauthn_client_data((const char *)p, n, &c)) {
            FZ_CHECK(memchr(c.type, 0, sizeof c.type) && memchr(c.challenge, 0, sizeof c.challenge) && memchr(c.origin, 0, sizeof c.origin));
        } else {
            FZ_CHECK(c.type[0] == 0 && c.origin[0] == 0 && !c.cross_origin && !c.has_top_origin);
        }
        uint8_t ch[CB_WA_CHALLENGE_LEN];
        if (cb_wa_client_data_check(&RP, "webauthn.get", p, n, ch) == CB_WA_OK) {
            FZ_CHECK(cb_js_webauthn_client_data((const char *)p, n, &c));
            FZ_CHECK(strcmp(c.type, "webauthn.get") == 0 && strcmp(c.origin, RP.origin) == 0 && !c.cross_origin && !c.has_top_origin);
        }
    }
    free(p);
    return 0;
}
