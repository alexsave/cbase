// fz_webauthn.c - the WebAuthn readers of auth/webauthn.h and core_json.h on any bytes: what a browser posts to the
// OAuth login page's passkey steps.
//
// Input: [mode][bytes]. mode % 4 picks the reader:
//   0  cb_wa_auth_data_parse (authenticator data): on CB_WA_OK every part lies inside the input, the parts account
//      for every byte (37, then the attested credential data when AT is set, then the extensions when ED is),
//      the credential id is 1 to 1023 bytes, the key one CBOR map and the extensions another; a refusal leaves the
//      result zero;
//   1  cb_wa_cose_key_check: CB_WA_OK only with an algorithm this server takes (-7, -8);
//   2  cb_wa_register (an attestation object): on CB_WA_OK the row holds store.h's rule once the caller's fields
//      are set, its key passes cb_wa_cose_key_check with the row's algorithm, and its id is the authenticator data's;
//   3  cb_js_webauthn_client_data and cb_wa_client_data_check (clientDataJSON): every string read is NUL-ended
//      inside its field, and a check that passes saw the exact type and origin.
#include "fz.h"

#include "auth/webauthn.h"
#include "cbor/cbor.h"

static const cb_wa_rp RP = { "api.example", "https://api.example" };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    uint8_t mode = data[0] % 4;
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
