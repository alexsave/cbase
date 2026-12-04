// unit_webauthn.c - the relying party's WebAuthn checks (auth/webauthn.h) against a software authenticator
// (lib_soft_authn.h) that writes its bytes with its own encoders: a registration and an assertion that pass, with
// ES256 and with EdDSA, and every refusal by the step that names it (one assertion each), the client data's reader
// (core_json.h cb_js_webauthn_client_data) and the authenticator data's.
#include "t.h"

#include "auth/webauthn.h"
#include "b64/b64.h"
#include "lib_soft_authn.h"

#include <openssl/sha.h>
#include <string.h>

#define RP_ID  "api.example"
#define ORIGIN "https://api.example"
static const cb_wa_rp RP = { RP_ID, ORIGIN };
#define UP_UV (CB_WA_FLAG_UP | CB_WA_FLAG_UV)

static uint8_t g_challenge[32];
static char    g_challenge_b64[64];

static void set_challenge(uint8_t seed) {
    for (int i = 0; i < 32; i++) g_challenge[i] = (uint8_t)(seed + i * 13);
    b64url_encode(g_challenge, 32, g_challenge_b64, sizeof g_challenge_b64);
}

// ---- the client data ------------------------------------------------------------------------------

static cb_wa_err client_check(const char *type_wanted, const char *json) {
    uint8_t ch[32];
    return cb_wa_client_data_check(&RP, type_wanted, (const uint8_t *)json, strlen(json), ch);
}

static void client_data_passes_and_names_its_challenge(void) {
    set_challenge(1);
    char cdj[512];
    size_t n = sa_client_data(cdj, sizeof cdj, "webauthn.get", g_challenge_b64, ORIGIN, "");
    uint8_t ch[32];
    T_EQ_INT(cb_wa_client_data_check(&RP, "webauthn.get", (const uint8_t *)cdj, n, ch), CB_WA_OK);
    T_CHECK(memcmp(ch, g_challenge, 32) == 0);
    // A browser's extra member is no reason to refuse (L3 5.8.1.2: never compare against a template).
    sa_client_data(cdj, sizeof cdj, "webauthn.create", g_challenge_b64, ORIGIN,
                   ",\"other_keys_can_be_added_here\":\"do not compare clientDataJSON against a template\"");
    T_EQ_INT(client_check("webauthn.create", cdj), CB_WA_OK);
}

static void client_data_refusals(void) {
    set_challenge(2);
    char cdj[512];
    sa_client_data(cdj, sizeof cdj, "webauthn.get", g_challenge_b64, ORIGIN, "");
    T_EQ_INT(client_check("webauthn.create", cdj), CB_WA_E_TYPE);   // a get's data offered to a registration
    sa_client_data(cdj, sizeof cdj, "webauthn.Get", g_challenge_b64, ORIGIN, "");
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_TYPE);      // the type exactly
    sa_client_data(cdj, sizeof cdj, "webauthn.get", g_challenge_b64, "https://evil.example", "");
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_ORIGIN);
    sa_client_data(cdj, sizeof cdj, "webauthn.get", g_challenge_b64, "https://api.example:443", "");
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_ORIGIN);    // byte for byte: the default port written out
    sa_client_data(cdj, sizeof cdj, "webauthn.get", g_challenge_b64, "http://api.example", "");
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_ORIGIN);
    snprintf(cdj, sizeof cdj, "{\"type\":\"webauthn.get\",\"challenge\":\"%s\",\"origin\":\"%s\",\"crossOrigin\":true}", g_challenge_b64, ORIGIN);
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_CROSS_ORIGIN);
    sa_client_data(cdj, sizeof cdj, "webauthn.get", g_challenge_b64, ORIGIN, ",\"topOrigin\":\"https://api.example\"");
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_TOP_ORIGIN);
    // The challenge: canonical base64url of exactly 32 bytes.
    sa_client_data(cdj, sizeof cdj, "webauthn.get", "AAAA", ORIGIN, "");
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_CHALLENGE);
    char padded[80];
    snprintf(padded, sizeof padded, "%s=", g_challenge_b64);
    sa_client_data(cdj, sizeof cdj, "webauthn.get", padded, ORIGIN, "");
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_CHALLENGE);
    char plus[80];
    cb_strlcpy(plus, g_challenge_b64, sizeof plus);
    for (char *p = plus; *p; p++) if (*p == '-') *p = '+'; else if (*p == '_') *p = '/';
    if (strcmp(plus, g_challenge_b64) != 0) {
        sa_client_data(cdj, sizeof cdj, "webauthn.get", plus, ORIGIN, "");
        T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_CHALLENGE);   // the other alphabet
    }
    // The reader: a duplicate member (also one spelled with an escape), a wrong type, a missing one, not JSON.
    snprintf(cdj, sizeof cdj, "{\"type\":\"webauthn.get\",\"challenge\":\"%s\",\"origin\":\"%s\",\"origin\":\"%s\"}", g_challenge_b64, ORIGIN, ORIGIN);
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_CLIENT_DATA);
    snprintf(cdj, sizeof cdj, "{\"type\":\"webauthn.get\",\"challenge\":\"%s\",\"origin\":\"%s\",\"\\u0074ype\":\"webauthn.get\"}", g_challenge_b64, ORIGIN);
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_CLIENT_DATA);
    snprintf(cdj, sizeof cdj, "{\"type\":\"webauthn.get\",\"challenge\":\"%s\",\"origin\":\"%s\",\"crossOrigin\":\"no\"}", g_challenge_b64, ORIGIN);
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_CLIENT_DATA);
    snprintf(cdj, sizeof cdj, "{\"type\":\"webauthn.get\",\"challenge\":\"%s\"}", g_challenge_b64);
    T_EQ_INT(client_check("webauthn.get", cdj), CB_WA_E_CLIENT_DATA);
    T_EQ_INT(client_check("webauthn.get", "[1,2]"), CB_WA_E_CLIENT_DATA);
    T_EQ_INT(client_check("webauthn.get", "{\"type\":\"webauthn.get\""), CB_WA_E_CLIENT_DATA);
    T_EQ_INT(client_check("webauthn.get", "{\"type\":\"\xc0\x80\"}"), CB_WA_E_CLIENT_DATA);
}

// ---- registration ---------------------------------------------------------------------------------

typedef struct {
    uint8_t ad[1400], att[1600], cose[128];
    size_t  ad_len, att_len, cose_len;
} reg_bytes;

static void make_reg(reg_bytes *r, const sa_cred *c, const char *rp_id, uint8_t flags, const char *fmt) {
    r->cose_len = sa_cose_key(c, r->cose, sizeof r->cose);
    sa_auth_data a = { .rp_id = rp_id, .flags = (uint8_t)(flags | CB_WA_FLAG_AT), .count = c->count, .attested = true,
                       .cred_id = c->id, .cred_id_len = c->id_len, .cose = r->cose, .cose_len = r->cose_len };
    r->ad_len = sa_auth_data_write(r->ad, sizeof r->ad, &a);
    r->att_len = sa_att_obj(r->att, sizeof r->att, fmt, r->ad, r->ad_len);
}

static cb_wa_err reg(const reg_bytes *r, cb_passkey_row *out) { return cb_wa_register(&RP, r->att, r->att_len, out); }

static void registration_passes(void) {
    sa_cred c;
    T_CHECK(sa_new(&c, -7, 1, 32));
    reg_bytes r;
    make_reg(&r, &c, RP_ID, UP_UV | CB_WA_FLAG_BE | CB_WA_FLAG_BS, "none");
    cb_passkey_row row;
    T_EQ_INT(reg(&r, &row), CB_WA_OK);
    T_EQ_INT((int)row.cred_id_len, 32);
    T_CHECK(memcmp(row.cred_id, c.id, 32) == 0);
    T_EQ_INT((int)row.public_key_len, (int)r.cose_len);
    T_CHECK(memcmp(row.public_key, r.cose, r.cose_len) == 0);
    T_EQ_INT(row.alg, -7);
    T_CHECK(row.backup_eligible && row.backup_state);
    T_EQ_STR(row.fmt, "none");
    // Any format is taken and recorded, its statement not verified (decision 5).
    make_reg(&r, &c, RP_ID, UP_UV, "packed");
    T_EQ_INT(reg(&r, &row), CB_WA_OK);
    T_EQ_STR(row.fmt, "packed");
    T_CHECK(!row.backup_eligible && !row.backup_state);
    sa_free(&c);
    T_CHECK(sa_new(&c, -8, 2, 16));
    make_reg(&r, &c, RP_ID, UP_UV, "none");
    T_EQ_INT(reg(&r, &row), CB_WA_OK);
    T_EQ_INT(row.alg, -8);
    sa_free(&c);
}

static void registration_refusals(void) {
    sa_cred c;
    T_CHECK(sa_new(&c, -7, 3, 20));
    reg_bytes r;
    cb_passkey_row row;
    make_reg(&r, &c, "other.example", UP_UV, "none");
    T_EQ_INT(reg(&r, &row), CB_WA_E_RP_ID);
    make_reg(&r, &c, RP_ID, CB_WA_FLAG_UV, "none");
    T_EQ_INT(reg(&r, &row), CB_WA_E_UP);
    make_reg(&r, &c, RP_ID, CB_WA_FLAG_UP, "none");
    T_EQ_INT(reg(&r, &row), CB_WA_E_UV);
    make_reg(&r, &c, RP_ID, UP_UV | CB_WA_FLAG_BS, "none");
    T_EQ_INT(reg(&r, &row), CB_WA_E_BACKUP);   // backed up but not eligible
    // No attested credential data.
    sa_auth_data a = { .rp_id = RP_ID, .flags = UP_UV };
    r.ad_len = sa_auth_data_write(r.ad, sizeof r.ad, &a);
    r.att_len = sa_att_obj(r.att, sizeof r.att, "none", r.ad, r.ad_len);
    T_EQ_INT(reg(&r, &row), CB_WA_E_NO_CREDENTIAL);
    // An algorithm this server does not take: RS256 (-257) and an unknown one, written as the key's alg.
    make_reg(&r, &c, RP_ID, UP_UV, "none");
    size_t alg_at = 37 + 18 + c.id_len + 4;   // {1: 2, 3: alg ...: the alg's byte after "a5 01 02 03"
    T_EQ_INT(r.ad[alg_at], 0x26);             // -7
    reg_bytes rs = r;
    // -257 is 0x39 0x01 0x00: three bytes where -7 took one, so the key is rebuilt.
    {
        uint8_t key[128];
        size_t at = 0;
        sa_cbor_head(key, &at, 5, 3);
        key[at++] = 0x01; key[at++] = 0x03;               // kty: RSA
        key[at++] = 0x03; key[at++] = 0x39; key[at++] = 0x01; key[at++] = 0x00;   // alg: -257
        key[at++] = 0x20; key[at++] = 0x42; key[at++] = 0x01; key[at++] = 0x00;   // n: h'0100'
        sa_auth_data ra = { .rp_id = RP_ID, .flags = UP_UV | CB_WA_FLAG_AT, .attested = true, .cred_id = c.id, .cred_id_len = c.id_len,
                            .cose = key, .cose_len = at };
        rs.ad_len = sa_auth_data_write(rs.ad, sizeof rs.ad, &ra);
        rs.att_len = sa_att_obj(rs.att, sizeof rs.att, "none", rs.ad, rs.ad_len);
        T_EQ_INT(reg(&rs, &row), CB_WA_E_ALG);
    }
    rs = r;
    rs.ad[alg_at] = 0x25;   // -6: an algorithm nobody listed, in the same one byte

    rs.att_len = sa_att_obj(rs.att, sizeof rs.att, "none", rs.ad, rs.ad_len);
    T_EQ_INT(reg(&rs, &row), CB_WA_E_ALG);
    // A key that is no point of P-256: y changed.
    rs = r;
    rs.ad[rs.ad_len - 1] ^= 0x01;
    rs.att_len = sa_att_obj(rs.att, sizeof rs.att, "none", rs.ad, rs.ad_len);
    T_EQ_INT(reg(&rs, &row), CB_WA_E_KEY);
    // The attestation object itself: a fourth member, authData of another type, not CBOR at all.
    rs = r;
    rs.att[0] = 0xa4;   // a fourth member, "x": 0, after authData
    rs.att[rs.att_len++] = 0x61;
    rs.att[rs.att_len++] = 'x';
    rs.att[rs.att_len++] = 0x00;
    T_EQ_INT(reg(&rs, &row), CB_WA_E_ATT_OBJ);
    T_EQ_INT(cb_wa_register(&RP, (const uint8_t *)"\x9f\xff", 2, &row), CB_WA_E_ATT_OBJ);
    T_EQ_INT(cb_wa_register(&RP, r.att, r.att_len - 1, &row), CB_WA_E_ATT_OBJ);   // cut short
    sa_free(&c);
}

// ---- authentication -------------------------------------------------------------------------------

typedef struct {
    sa_cred        c;
    cb_passkey_row row;   // what registration stored
    char           cdj[512];
    size_t         cdj_len;
    uint8_t        ad[256], sig[128];
    size_t         ad_len, sig_len;
} assertion;

static void registered(assertion *x, int alg, uint8_t seed) {
    memset(x, 0, sizeof *x);
    T_CHECK(sa_new(&x->c, alg, seed, 24));
    reg_bytes r;
    make_reg(&r, &x->c, RP_ID, UP_UV, "none");
    T_EQ_INT(reg(&r, &x->row), CB_WA_OK);
}

// An assertion of x's credential with `flags` and `count`, over client data of `type`, then signed.
static void assert_with(assertion *x, uint8_t flags, uint32_t count, const char *type) {
    set_challenge(9);
    x->cdj_len = sa_client_data(x->cdj, sizeof x->cdj, type, g_challenge_b64, ORIGIN, "");
    sa_auth_data a = { .rp_id = RP_ID, .flags = flags, .count = count };
    x->ad_len = sa_auth_data_write(x->ad, sizeof x->ad, &a);
    x->sig_len = sa_sign(&x->c, x->ad, x->ad_len, x->cdj, x->cdj_len, x->sig, sizeof x->sig);
    T_CHECK(x->sig_len > 0);
}

static cb_wa_err check(const assertion *x, int64_t *count) {
    bool bs;
    return cb_wa_assert(&RP, &x->row, x->ad, x->ad_len, (const uint8_t *)x->cdj, x->cdj_len, x->sig, x->sig_len, count, &bs);
}

static void assertion_passes(void) {
    for (int alg = -8; alg <= -7; alg++) {
        assertion x;
        registered(&x, alg, (uint8_t)(10 - alg));
        int64_t n = -1;
        assert_with(&x, UP_UV, 0, "webauthn.get");
        T_EQ_INT(check(&x, &n), CB_WA_OK);   // a counter not in use (both zero) passes
        T_EQ_INT((int)n, 0);
        x.row.sign_count = 4;
        assert_with(&x, UP_UV, 5, "webauthn.get");
        T_EQ_INT(check(&x, &n), CB_WA_OK);
        T_EQ_INT((int)n, 5);
        sa_free(&x.c);
    }
}

static void assertion_refusals(void) {
    assertion x;
    registered(&x, -7, 40);
    int64_t n;
    // The relying party, the flags.
    assert_with(&x, UP_UV, 1, "webauthn.get");
    {
        cb_wa_rp other = { "other.example", ORIGIN };
        bool bs;
        T_EQ_INT(cb_wa_assert(&other, &x.row, x.ad, x.ad_len, (const uint8_t *)x.cdj, x.cdj_len, x.sig, x.sig_len, &n, &bs), CB_WA_E_RP_ID);
    }
    assert_with(&x, CB_WA_FLAG_UP, 1, "webauthn.get");
    T_EQ_INT(check(&x, &n), CB_WA_E_UV);
    assert_with(&x, CB_WA_FLAG_UV, 1, "webauthn.get");
    T_EQ_INT(check(&x, &n), CB_WA_E_UP);
    assert_with(&x, UP_UV | CB_WA_FLAG_BS, 1, "webauthn.get");
    T_EQ_INT(check(&x, &n), CB_WA_E_BACKUP);
    assert_with(&x, UP_UV | CB_WA_FLAG_BE, 1, "webauthn.get");
    T_EQ_INT(check(&x, &n), CB_WA_E_BACKUP);   // eligible now, not at registration
    // An assertion carries no attested credential data: the AT flag set (with the data it announces, and signed) is
    // refused by the reader, not read past.
    {
        uint8_t cose[128];
        size_t cn = sa_cose_key(&x.c, cose, sizeof cose);
        set_challenge(9);
        x.cdj_len = sa_client_data(x.cdj, sizeof x.cdj, "webauthn.get", g_challenge_b64, ORIGIN, "");
        sa_auth_data a = { .rp_id = RP_ID, .flags = UP_UV | CB_WA_FLAG_AT, .count = 1, .attested = true, .cred_id = x.c.id,
                           .cred_id_len = x.c.id_len, .cose = cose, .cose_len = cn };
        x.ad_len = sa_auth_data_write(x.ad, sizeof x.ad, &a);
        x.sig_len = sa_sign(&x.c, x.ad, x.ad_len, x.cdj, x.cdj_len, x.sig, sizeof x.sig);
        T_CHECK(x.sig_len > 0);
        T_EQ_INT(check(&x, &n), CB_WA_E_AUTH_DATA);
    }
    // The signature: a byte of the signed data changed, of the signature, of the client data.
    assert_with(&x, UP_UV, 1, "webauthn.get");
    x.ad[36] ^= 0x02;   // the counter, 1 -> 3: still a counter that moves forward
    T_EQ_INT(check(&x, &n), CB_WA_E_SIGNATURE);
    assert_with(&x, UP_UV, 1, "webauthn.get");
    x.sig[x.sig_len - 1] ^= 0x01;
    T_EQ_INT(check(&x, &n), CB_WA_E_SIGNATURE);
    assert_with(&x, UP_UV, 1, "webauthn.get");
    x.cdj[x.cdj_len - 3] = 'e';   // "false" -> "falee": the hash the signature covers changes
    T_EQ_INT(check(&x, &n), CB_WA_E_SIGNATURE);
    // Another credential's key.
    assert_with(&x, UP_UV, 1, "webauthn.get");
    {
        assertion y;
        registered(&y, -7, 41);
        cb_passkey_row mine = x.row;
        x.row = y.row;
        T_EQ_INT(check(&x, &n), CB_WA_E_SIGNATURE);
        x.row = mine;
        sa_free(&y.c);
    }
    // The record's algorithm is the key's own: an ES256 key read as EdDSA verifies nothing.
    assert_with(&x, UP_UV, 1, "webauthn.get");
    x.row.alg = -8;
    T_EQ_INT(check(&x, &n), CB_WA_E_SIGNATURE);
    x.row.alg = -7;
    // The counter: equal, behind, and zero after a counter in use.
    x.row.sign_count = 7;
    assert_with(&x, UP_UV, 7, "webauthn.get");
    T_EQ_INT(check(&x, &n), CB_WA_E_SIGN_COUNT);
    assert_with(&x, UP_UV, 6, "webauthn.get");
    T_EQ_INT(check(&x, &n), CB_WA_E_SIGN_COUNT);
    assert_with(&x, UP_UV, 0, "webauthn.get");
    T_EQ_INT(check(&x, &n), CB_WA_E_SIGN_COUNT);
    // Malformed authenticator data.
    assert_with(&x, UP_UV, 8, "webauthn.get");
    bool bs;
    T_EQ_INT(cb_wa_assert(&RP, &x.row, x.ad, 36, (const uint8_t *)x.cdj, x.cdj_len, x.sig, x.sig_len, &n, &bs), CB_WA_E_AUTH_DATA);
    sa_free(&x.c);
}

// ---- the authenticator data's reader --------------------------------------------------------------

static void auth_data_reader(void) {
    sa_cred c;
    T_CHECK(sa_new(&c, -7, 50, 16));
    uint8_t cose[128], ad[512], ext[8] = { 0xa1, 0x63, 'f', 'o', 'o', 0xf5 };   // {"foo": true}
    size_t cn = sa_cose_key(&c, cose, sizeof cose);
    sa_auth_data a = { .rp_id = RP_ID, .flags = UP_UV | CB_WA_FLAG_AT | CB_WA_FLAG_ED, .count = 3, .attested = true, .cred_id = c.id,
                       .cred_id_len = 16, .cose = cose, .cose_len = cn, .ext = ext, .ext_len = 6 };
    size_t n = sa_auth_data_write(ad, sizeof ad, &a);
    cb_wa_auth_data d;
    T_EQ_INT(cb_wa_auth_data_parse(ad, n, &d), CB_WA_OK);
    T_EQ_INT((int)d.sign_count, 3);
    T_EQ_INT((int)d.cred_id_len, 16);
    T_EQ_INT((int)d.cose_key_len, (int)cn);
    T_EQ_INT((int)d.ext_len, 6);
    T_EQ_INT(cb_wa_auth_data_parse(ad, n - 1, &d), CB_WA_E_AUTH_DATA);   // the extensions cut short
    T_CHECK(d.rp_id_hash == NULL);                                         // a refusal leaves it zero
    uint8_t more[520];
    memcpy(more, ad, n);
    more[n] = 0x00;
    T_EQ_INT(cb_wa_auth_data_parse(more, n + 1, &d), CB_WA_E_AUTH_DATA);   // a byte the flags do not account for
    a.flags = UP_UV | CB_WA_FLAG_AT;
    a.ext_len = 0;
    n = sa_auth_data_write(ad, sizeof ad, &a);
    T_EQ_INT(cb_wa_auth_data_parse(ad, n, &d), CB_WA_OK);
    ad[32] |= CB_WA_FLAG_ED;
    T_EQ_INT(cb_wa_auth_data_parse(ad, n, &d), CB_WA_E_AUTH_DATA);         // ED set, no extensions
    ad[32] &= (uint8_t)~CB_WA_FLAG_ED;
    ad[53] = 0;
    ad[54] = 0;
    T_EQ_INT(cb_wa_auth_data_parse(ad, n, &d), CB_WA_E_CRED_ID);           // a credential id of 0 bytes
    ad[53] = 0x04;
    ad[54] = 0x00;
    T_EQ_INT(cb_wa_auth_data_parse(ad, n, &d), CB_WA_E_CRED_ID);           // 1024 bytes
    ad[53] = 0x00;
    ad[54] = 0xff;
    T_EQ_INT(cb_wa_auth_data_parse(ad, n, &d), CB_WA_E_AUTH_DATA);         // longer than what is there
    ad[54] = 16;
    ad[55 + 16] = 0x9f;                                                    // the key: an indefinite array
    T_EQ_INT(cb_wa_auth_data_parse(ad, n, &d), CB_WA_E_AUTH_DATA);
    ad[55 + 16] = 0x80;                                                    // the key: an array, not a map
    T_EQ_INT(cb_wa_auth_data_parse(ad, n, &d), CB_WA_E_AUTH_DATA);
    T_EQ_INT(cb_wa_auth_data_parse(ad, 36, &d), CB_WA_E_AUTH_DATA);
    T_EQ_INT(cb_wa_auth_data_parse(NULL, 0, &d), CB_WA_E_AUTH_DATA);
    // A COSE_Key with a duplicate label, and a float in it: the strict reader refuses both.
    uint8_t dup[] = { 0xa3, 0x01, 0x02, 0x03, 0x26, 0x01, 0x02 };
    int alg;
    T_EQ_INT(cb_wa_cose_key_check(dup, sizeof dup, &alg), CB_WA_E_KEY);
    uint8_t flt[] = { 0xa2, 0x01, 0x02, 0x03, 0xf9, 0x3c, 0x00 };
    T_EQ_INT(cb_wa_cose_key_check(flt, sizeof flt, &alg), CB_WA_E_KEY);
    T_EQ_INT(cb_wa_cose_key_check(cose, cn, &alg), CB_WA_OK);
    T_EQ_INT(alg, -7);
    T_EQ_STR(cb_wa_err_name(CB_WA_E_SIGN_COUNT), "sign count");
    sa_free(&c);
}

// The software authenticator draws its keys from the seed alone (lib/rng.h), not OpenSSL's RNG: two runs with one seed
// make the same public key, and the same signature (Ed25519 always, ES256 where OpenSSL has RFC 6979 nonces).
static void soft_authenticator_is_a_function_of_its_seed(void) {
    for (int k = 0; k < 2; k++) {
        int alg = k ? -8 : -7;
        sa_cred a, b, other;
        T_CHECK(sa_new(&a, alg, 21, 16));
        T_CHECK(sa_new(&b, alg, 21, 16));
        T_CHECK(sa_new(&other, alg, 22, 16));
        uint8_t ka[128], kb[128], ko[128];
        size_t na = sa_cose_key(&a, ka, sizeof ka), nb = sa_cose_key(&b, kb, sizeof kb), no = sa_cose_key(&other, ko, sizeof ko);
        T_CHECK(na > 0 && na == nb);
        T_CHECK(memcmp(ka, kb, na) == 0);
        T_CHECK(no != na || memcmp(ka, ko, na) != 0);   // another seed, another key
        uint8_t ad[37] = { 1 }, s1[80], s2[80];
        size_t n1 = sa_sign(&a, ad, sizeof ad, "{}", 2, s1, sizeof s1), n2 = sa_sign(&b, ad, sizeof ad, "{}", 2, s2, sizeof s2);
        T_CHECK(n1 > 0 && n2 > 0);
        if (alg == -8 || sa_deterministic_ecdsa()) T_CHECK(n1 == n2 && memcmp(s1, s2, n1) == 0);
        sa_free(&a);
        sa_free(&b);
        sa_free(&other);
    }
}

int main(void) {
    T_RUN(soft_authenticator_is_a_function_of_its_seed);
    T_RUN(client_data_passes_and_names_its_challenge);
    T_RUN(client_data_refusals);
    T_RUN(registration_passes);
    T_RUN(registration_refusals);
    T_RUN(assertion_passes);
    T_RUN(assertion_refusals);
    T_RUN(auth_data_reader);
    return T_DONE();
}
