// unit_auth_signup.c - invites, the account cap, recovery codes and the operator's reset in the account library
// (auth/auth.h cb_auth_signup_with, cb_auth_recover, cb_auth_reset_finish, cb_auth_new_codes, cb_auth_operator_reset,
// cb_auth_invites_make, cb_auth_features_check), over the real SQL store, which keeps them (store.h, schema 14).
// The login page's steps over them are unit_oauth_flow.c's, the /v1/auth routes unit_auth_http.c's, the store's
// own rules (one write, races) providers/local/test/unit_schema14.c's.
#include "t.h"
#include "lib_proc.h"
#include "lib_platform_store.h"
#include "cbase/provider.h"

#include "auth/auth.h"
#include "auth/bcrypt.h"
#include "auth/codes.h"
#include "lib_auth_fakestore.h"
#include "util/clock.h"
#include "util/err.h"
#include "util/log.h"

#include <stdio.h>
#include <string.h>

static cb_config cfg;
static cb_ctx    ctx;
static int64_t   g_now;
static int64_t   fake_now(void) { return g_now; }

#define DOMAIN "accounts.example"
#define PW     "a-first-password"

static void setup(bool invites, bool codes, int64_t cap) {
    memset(&cfg, 0, sizeof cfg);
    strcpy(cfg.jwt_secret, "a-unit-test-secret-with-enough-bytes");
    strcpy(cfg.allowed_origins, "*");
    strcpy(cfg.public_url, "https://api.example/");
    cfg.jwt_ttl_s = 3600;
    cfg.signup_invites = invites;
    cfg.recovery_codes = codes;
    cfg.max_accounts = cap;
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = &cfg;
    ctx.prov = &cb_provider_local;
    char dir[400], db[512];
    T_EQ_INT(tp_tempdir(dir, sizeof dir), 0);
    snprintf(db, sizeof db, "%s/auth-signup.sqlite", dir);
    T_EQ_INT(t_open_sqlite(db, &ctx.store), CB_OK);
    T_EQ_INT(cb_auth_new(&ctx, &ctx.auth), CB_OK);
    char err[300] = "";
    T_EQ_INT(cb_auth_features_check(&ctx, err, sizeof err), CB_OK);
    g_now = 1800000000000LL;
    cb_auth_now = fake_now;
}

static void teardown(void) {
    cb_auth_now = cb_now_ms;
    cb_auth_free(ctx.auth);
    cb_store_close(ctx.store);
    memset(&ctx, 0, sizeof ctx);
}

static int signup(const char *name, const char *invite, cb_recovery_set *codes, cb_user_row *row) {
    char email[200];
    snprintf(email, sizeof email, "%s@" DOMAIN, name);
    cb_signup_opts o = { .invite = invite, .codes = codes, .row = row };
    return cb_auth_signup_with(ctx.auth, email, PW, name, &o, NULL);
}

static int64_t codes_of(const char *user_id) {
    int64_t n = -1;
    T_EQ_INT(CB_STORE_CALL(ctx.store, recovery_codes_count, user_id, &n), CB_OK);
    return n;
}

// ---- the codes themselves ------------------------------------------------------------------------

// A code is 20 characters of Crockford's base32 (100 bits) in groups of five; typed back it is read in any case, with
// or without its dashes and spaces, O as 0 and I or L as 1; anything else is no code. Its hash depends on the kind
// and the account, so an invite is no recovery code and one account's code is no other's.
static void codes_read_as_typed(void) {
    char c[CB_CODE_TEXT], d[CB_CODE_TEXT], norm[CB_CODE_CHARS + 1], n2[CB_CODE_CHARS + 1];
    cb_code_new(c);
    cb_code_new(d);
    T_EQ_INT(strlen(c), 23);
    T_CHECK(c[5] == '-' && c[11] == '-' && c[17] == '-');
    T_CHECK(strcmp(c, d) != 0);
    T_EQ_INT(cb_code_norm(c, norm), 0);
    T_EQ_INT(strlen(norm), CB_CODE_CHARS);
    char loose[64];
    size_t k = 0;
    for (const char *p = c; *p; p++) {
        if (*p == '-') { loose[k++] = ' '; continue; }
        loose[k++] = (char)(*p >= 'A' && *p <= 'Z' ? *p + 32 : *p);
    }
    loose[k] = 0;
    T_EQ_INT(cb_code_norm(loose, n2), 0);
    T_EQ_STR(n2, norm);
    T_EQ_INT(cb_code_norm("oOiIlL-00000-00000-00000", n2), -1);       // 21 characters
    T_EQ_INT(cb_code_norm("oOiIl-00000-00000-00000", n2), 0);
    T_EQ_STR(n2, "00111000000000000000");
    T_EQ_INT(cb_code_norm("UUUUU-00000-00000-00000", n2), -1);       // U is not in the alphabet
    T_EQ_INT(cb_code_norm("00000-00000-00000-0000", n2), -1);        // 19
    T_EQ_INT(cb_code_norm("00000-00000-00000-0000!", n2), -1);
    T_EQ_INT(cb_code_norm("", n2), -1);
    uint8_t h1[CB_CODE_HASH], h2[CB_CODE_HASH], h3[CB_CODE_HASH];
    cb_code_hash(CB_CODE_RECOVERY, "user-a", norm, h1);
    cb_code_hash(CB_CODE_RECOVERY, "user-b", norm, h2);
    cb_code_hash(CB_CODE_INVITE, "", norm, h3);
    T_CHECK(memcmp(h1, h2, sizeof h1) != 0 && memcmp(h1, h3, sizeof h1) != 0);
    cb_code_hash(CB_CODE_RECOVERY, "user-a", n2, h2);
    T_CHECK(memcmp(h1, h2, sizeof h1) != 0);
}

// ---- invites and the cap -------------------------------------------------------------------------

static void invites_gate_signup(void) {
    setup(true, false, 0);
    char inv[3][CB_CODE_TEXT];
    T_EQ_INT(cb_auth_invites_make(ctx.store, 0, g_now, inv), CB_E_INVALID);
    T_EQ_INT(cb_auth_invites_make(ctx.store, CB_INVITES_MAX + 1, g_now, inv), CB_E_INVALID);
    T_EQ_INT(cb_auth_invites_make(ctx.store, 3, g_now, inv), CB_OK);
    cb_user_row row;
    // None, one that is not a code, one that is a code but no invite: one answer, and nothing made.
    T_EQ_INT(signup("anna", NULL, NULL, &row), CB_AUTH_E_INVITE);
    T_EQ_INT(signup("anna", "", NULL, &row), CB_AUTH_E_INVITE);
    T_EQ_INT(signup("anna", "not a code", NULL, &row), CB_AUTH_E_INVITE);
    T_EQ_INT(signup("anna", "00000-00000-00000-00000", NULL, &row), CB_AUTH_E_INVITE);
    // The name's and the password's rules come first: they read nothing.
    T_EQ_INT(signup("%bad", inv[0], NULL, &row), CB_AUTH_E_BAD_USERNAME);
    T_EQ_INT(signup("anna", inv[0], NULL, &row), CB_OK);
    T_EQ_STR(row.username, "anna");
    // Used: the invite's answer, at a new name and at the taken one alike.
    T_EQ_INT(signup("bert", inv[0], NULL, &row), CB_AUTH_E_INVITE);
    T_EQ_INT(signup("anna", inv[0], NULL, &row), CB_AUTH_E_INVITE);
    // A good invite at the taken name: the name's answer, the invite kept for the next.
    T_EQ_INT(signup("anna", inv[1], NULL, &row), CB_AUTH_E_EXISTS);
    T_EQ_INT(signup("bert", inv[1], NULL, &row), CB_OK);
    // A session when one is asked for (the API's sign-up).
    cb_session s;
    cb_signup_opts o = { .invite = inv[2] };
    g_now += CB_INVITE_TTL_MS;   // its last millisecond is past: expires_at is not > now
    T_EQ_INT(cb_auth_signup_with(ctx.auth, "cara@" DOMAIN, PW, "cara", &o, &s), CB_AUTH_E_INVITE);
    teardown();

    // Off, the invite is not read: the sign-up of before.
    setup(false, false, 0);
    T_EQ_INT(signup("anna", NULL, NULL, &row), CB_OK);
    T_EQ_INT(signup("bert", "not a code", NULL, &row), CB_OK);
    teardown();
}

static void the_cap_counts_every_account(void) {
    setup(false, false, 2);
    cb_user_row row;
    T_EQ_INT(signup("anna", NULL, NULL, &row), CB_OK);
    T_EQ_INT(signup("bert", NULL, NULL, &row), CB_OK);
    T_EQ_INT(signup("cara", NULL, NULL, &row), CB_AUTH_E_FULL);
    // The plain sign-up (cb_auth_signup) is held to it too.
    cb_session s;
    T_EQ_INT(cb_auth_signup(ctx.auth, "dora@" DOMAIN, PW, "dora", &s), CB_AUTH_E_FULL);
    // An account deleted frees its place.
    T_EQ_INT(cb_auth_user_row(ctx.auth, row.id, &row), CB_OK);
    T_EQ_INT(CB_STORE_CALL(ctx.store, user_delete, row.id), CB_OK);
    T_EQ_INT(signup("cara", NULL, NULL, &row), CB_OK);
    teardown();
}

// A store that keeps none of them (the in-RAM fake, as DynamoDB's) is refused at boot with a sentence whenever one
// is on, and passes when all are off.
static void a_store_without_them_is_refused_at_boot(void) {
    memset(&cfg, 0, sizeof cfg);
    strcpy(cfg.jwt_secret, "a-unit-test-secret-with-enough-bytes");
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = &cfg;
    ctx.store = auth_fakestore_new();
    char err[300] = "";
    T_EQ_INT(cb_auth_features_check(&ctx, err, sizeof err), CB_OK);
    T_EQ_STR(err, "");
    const struct { bool inv, codes; int64_t cap; const char *named; } on[] = {
        { true, false, 0, "CBASE_SIGNUP_INVITES=1" }, { false, true, 0, "CBASE_RECOVERY_CODES=1" }, { false, false, 5, "CBASE_MAX_ACCOUNTS" },
    };
    for (size_t i = 0; i < sizeof on / sizeof on[0]; i++) {
        cfg.signup_invites = on[i].inv;
        cfg.recovery_codes = on[i].codes;
        cfg.max_accounts = on[i].cap;
        err[0] = 0;
        T_EQ_INT(cb_auth_features_check(&ctx, err, sizeof err), CB_E_INVALID);
        T_CHECK(strstr(err, on[i].named) != NULL);
        T_CHECK(strstr(err, "keeps no invites, account cap or recovery codes") != NULL);
    }
    char inv[1][CB_CODE_TEXT];
    T_EQ_INT(cb_auth_invites_make(ctx.store, 1, 0, inv), CB_E_NOTIMPL);
    auth_fakestore_free(ctx.store);
    memset(&ctx, 0, sizeof ctx);
}

// ---- recovery codes -------------------------------------------------------------------------------

static void recovery_codes_sign_in_once(void) {
    setup(false, true, 0);
    cb_recovery_set set;
    cb_user_row row;
    T_EQ_INT(signup("anna", NULL, &set, &row), CB_OK);
    T_EQ_INT(set.n, CB_RECOVERY_CODES);
    for (int i = 0; i < set.n; i++)
        for (int j = i + 1; j < set.n; j++) T_CHECK(strcmp(set.code[i], set.code[j]) != 0);
    T_EQ_INT(codes_of(row.id), CB_RECOVERY_CODES);
    // Two sessions, to see them end.
    cb_session s1, s2, x;
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, PW, &s1), CB_OK);
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, PW, &s2), CB_OK);
    // A wrong code, a code at a name with none, a weak new password: refused, nothing spent.
    int retry = 0;
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", "00000-00000-00000-00000", "a-second-password", &row, NULL,
                             &retry), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "nobody@" DOMAIN, "nobody", set.code[0], "a-second-password", &row, NULL, &retry),
             CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", set.code[0], "short", &row, NULL, &retry),
             CB_AUTH_E_WEAK_PASSWORD);
    T_EQ_INT(codes_of(row.id), CB_RECOVERY_CODES);
    // Right, typed in lower case: a session, the password set, the code spent, every older session over.
    char lower[CB_CODE_TEXT];
    for (size_t i = 0; i < sizeof lower; i++) lower[i] = (char)(set.code[0][i] >= 'A' && set.code[0][i] <= 'Z' ? set.code[0][i] + 32 : set.code[0][i]);
    cb_session s3;
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", lower, "a-second-password", &row, &s3, &retry), CB_OK);
    T_EQ_INT(codes_of(row.id), CB_RECOVERY_CODES - 1);
    cb_user u;
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s1.access_token, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s2.refresh_token, &x), CB_AUTH_E_REFRESH_USED);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s3.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, PW, &x), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, "a-second-password", &x), CB_OK);
    // Spent: once only.
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", set.code[0], "a-third-password", &row, NULL, &retry),
             CB_AUTH_E_BAD_LOGIN);
    // Off: no route to it.
    teardown();
    setup(false, false, 0);
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", set.code[1], "a-third-password", &row, NULL, &retry),
             CB_E_STATE);
    T_EQ_INT(signup("anna", NULL, &set, &row), CB_OK);
    T_EQ_INT(set.n, 0);   // none made with the setting off
    teardown();
}

// Five wrong codes at a name in an hour stop its codes for an hour, a right one included; a name with no account is
// counted and locked the same, so the lock says nothing of the name.
static void wrong_codes_lock_the_name(void) {
    setup(false, true, 0);
    cb_recovery_set set;
    cb_user_row row;
    T_EQ_INT(signup("anna", NULL, &set, &row), CB_OK);
    int retry = 0;
    for (int i = 0; i < CB_AUTH_RECOVER_FAILS; i++) {
        T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", "00000-00000-00000-00000", "a-second-password", &row,
                                 NULL, &retry), CB_AUTH_E_BAD_LOGIN);
        T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "ghost@" DOMAIN, "ghost", "00000-00000-00000-00000", "a-second-password", &row,
                                 NULL, &retry), CB_AUTH_E_BAD_LOGIN);
        g_now += 1000;
    }
    retry = 0;
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", set.code[0], "a-second-password", &row, NULL, &retry),
             CB_AUTH_E_TOO_MANY);
    T_CHECK(retry > 3500 && retry <= 3600);
    int retry2 = 0;
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "ghost@" DOMAIN, "ghost", set.code[0], "a-second-password", &row, NULL, &retry2),
             CB_AUTH_E_TOO_MANY);
    T_EQ_INT(retry2, retry);
    // The password is counted apart: it still signs in.
    cb_session s;
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, PW, &s), CB_OK);
    // An hour on, the code works, and the count is cleared.
    g_now += CB_AUTH_RECOVER_LOCK_MS;
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", set.code[0], "a-second-password", &row, NULL, &retry), CB_OK);
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", "00000-00000-00000-00000", "a-third-password", &row, NULL,
                             &retry), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", set.code[1], "a-third-password", &row, NULL, &retry), CB_OK);
    teardown();
}

// A signed-in person makes a new set after their current password; the old set is void at once.
static void a_new_set_voids_the_old(void) {
    setup(false, true, 0);
    cb_recovery_set old, fresh;
    cb_user_row row;
    T_EQ_INT(signup("anna", NULL, &old, &row), CB_OK);
    cb_session s;
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, PW, &s), CB_OK);
    cb_user u;
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &u), CB_OK);
    int retry = 0;
    T_EQ_INT(cb_auth_new_codes(ctx.auth, &u, "a-wrong-password", &fresh, &retry), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(fresh.n, 0);
    T_EQ_INT(cb_auth_new_codes(ctx.auth, &u, NULL, &fresh, &retry), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_new_codes(ctx.auth, &u, PW, &fresh, &retry), CB_OK);
    T_EQ_INT(fresh.n, CB_RECOVERY_CODES);
    T_EQ_INT(codes_of(row.id), CB_RECOVERY_CODES);
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", old.code[0], "a-second-password", &row, NULL, &retry),
             CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", fresh.code[9], "a-second-password", &row, NULL, &retry),
             CB_OK);
    // Guessing the current password here counts toward the password's lock, as a change's does.
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, "a-second-password", &s), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &u), CB_OK);
    for (int i = 0; i <= CB_AUTH_FAIL_FREE; i++) T_EQ_INT(cb_auth_new_codes(ctx.auth, &u, "a-guess-guess", &fresh, &retry), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_new_codes(ctx.auth, &u, "a-second-password", &fresh, &retry), CB_AUTH_E_TOO_MANY);
    teardown();
    // Off: refused.
    setup(false, false, 0);
    T_EQ_INT(signup("anna", NULL, NULL, &row), CB_OK);
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, PW, &s), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_new_codes(ctx.auth, &u, PW, &fresh, &retry), CB_E_STATE);
    teardown();
}

// ---- the operator's reset -------------------------------------------------------------------------

static void the_operator_resets_an_account(void) {
    setup(false, true, 0);
    cb_recovery_set set;
    cb_user_row row;
    T_EQ_INT(signup("anna", NULL, &set, &row), CB_OK);
    cb_session s, x;
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, PW, &s), CB_OK);
    // A passkey, to see it go.
    cb_passkey_row pk;
    memset(&pk, 0, sizeof pk);
    memset(pk.cred_id, 7, 40);
    pk.cred_id_len = 40;
    snprintf(pk.user_id, sizeof pk.user_id, "%s", row.id);
    memset(pk.public_key, 9, 77);
    pk.public_key_len = 77;
    pk.alg = -7;
    snprintf(pk.fmt, sizeof pk.fmt, "none");
    pk.created_at = g_now;
    T_EQ_INT(CB_STORE_CALL(ctx.store, passkey_put, &pk), CB_OK);
    int64_t n = 0;
    T_EQ_INT(CB_STORE_CALL(ctx.store, passkey_count, row.id, &n), CB_OK);
    T_EQ_INT(n, 1);
    char one[CB_CODE_TEXT];
    T_EQ_INT(cb_auth_operator_reset(ctx.auth, "00000000-0000-4000-8000-000000000000", one), CB_E_NOT_FOUND);
    T_EQ_INT(cb_auth_operator_reset(ctx.auth, row.id, one), CB_OK);
    T_EQ_INT(strlen(one), 23);
    // Every session over, every passkey and code gone, the old password no more.
    cb_user u;
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s.refresh_token, &x), CB_AUTH_E_REFRESH_USED);
    T_EQ_INT(CB_STORE_CALL(ctx.store, passkey_count, row.id, &n), CB_OK);
    T_EQ_INT(n, 0);
    T_EQ_INT(codes_of(row.id), 0);
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, PW, &x), CB_AUTH_E_BAD_LOGIN);
    // The one-time password is right, and signs nobody in: a new password first.
    int retry = 0;
    T_EQ_INT(cb_auth_signin_r(ctx.auth, "anna@" DOMAIN, one, &x, &retry), CB_AUTH_E_MUST_RESET);
    cb_user_row chk;
    T_EQ_INT(cb_auth_check_password_r(ctx.auth, "anna@" DOMAIN, one, &chk, &retry), CB_AUTH_E_MUST_RESET);
    T_EQ_STR(chk.id, row.id);
    // The API's way: the one-time password and the new one in one call. A wrong one-time password, the same new
    // password as the one-time one, a weak one: refused.
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_RESET, "anna@" DOMAIN, "anna", "00000-00000-00000-00000", "a-second-password", &row, &x,
                             &retry), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_RESET, "anna@" DOMAIN, "anna", one, one, &row, &x, &retry), CB_AUTH_E_SAME_PASSWORD);
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_RESET, "anna@" DOMAIN, "anna", one, "short", &row, &x, &retry), CB_AUTH_E_WEAK_PASSWORD);
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_RESET, "anna@" DOMAIN, "anna", one, "a-second-password", &row, &x, &retry), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, x.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, one, &x), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, "a-second-password", &x), CB_OK);
    // The mark is gone: the reset way is no way to change a password.
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_RESET, "anna@" DOMAIN, "anna", "a-second-password", "a-third-password", &row, &x, &retry),
             CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_reset_finish(ctx.auth, row.id, "a-third-password", &row), CB_AUTH_E_BAD_LOGIN);
    // The page's way: reset_finish, after the page checked the one-time password itself.
    T_EQ_INT(cb_auth_operator_reset(ctx.auth, row.id, one), CB_OK);
    T_EQ_INT(cb_auth_reset_finish(ctx.auth, row.id, "short", &row), CB_AUTH_E_WEAK_PASSWORD);
    T_EQ_INT(cb_auth_reset_finish(ctx.auth, row.id, one, &row), CB_AUTH_E_SAME_PASSWORD);
    T_EQ_INT(cb_auth_reset_finish(ctx.auth, row.id, "a-fourth-password", &row), CB_OK);
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, "a-fourth-password", &x), CB_OK);
    // Guessing the one-time password is counted as a sign-in is.
    T_EQ_INT(cb_auth_operator_reset(ctx.auth, row.id, one), CB_OK);
    for (int i = 0; i <= CB_AUTH_FAIL_FREE; i++) T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, "a-guess-guess", &x), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_RESET, "anna@" DOMAIN, "anna", one, "a-fifth-password", &row, &x, &retry), CB_AUTH_E_TOO_MANY);
    teardown();
}

// Neither a code nor a password reaches the log.
// Under cb_auth_hold_sessions (cbase serve) a checked session is answered from memory: a recovery, the operator's
// reset and the new password after it end the held ones at once too, not only the rows in the store.
static void held_sessions_end_too(void) {
    setup(false, true, 0);
    cb_auth_hold_sessions(ctx.auth);
    cb_recovery_set set;
    cb_user_row row;
    T_EQ_INT(signup("anna", NULL, &set, &row), CB_OK);
    cb_session s, t, x;
    cb_user u;
    int retry = 0;
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, PW, &s), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &u), CB_OK);   // held now
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", set.code[3], "a-second-password", &row, NULL, &retry),
             CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &u), CB_E_AUTH);
    // The operator's reset.
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@" DOMAIN, "a-second-password", &t), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, t.access_token, &u), CB_OK);
    char one[CB_CODE_TEXT];
    T_EQ_INT(cb_auth_operator_reset(ctx.auth, row.id, one), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, t.access_token, &u), CB_E_AUTH);
    // The new password after it, by the one-time one: the session it begins is the only one.
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_RESET, "anna@" DOMAIN, "anna", one, "a-third-password", &row, &x, &retry), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, x.access_token, &u), CB_OK);
    teardown();
}

static void the_log_holds_no_code(void) {
    setup(true, true, 0);
    uint64_t seq = cb_log_last_seq();
    char inv[1][CB_CODE_TEXT];
    T_EQ_INT(cb_auth_invites_make(ctx.store, 1, g_now, inv), CB_OK);
    cb_recovery_set set;
    cb_user_row row;
    T_EQ_INT(signup("anna", inv[0], &set, &row), CB_OK);
    int retry = 0;
    T_EQ_INT(cb_auth_recover(ctx.auth, CB_RECOVER_CODE, "anna@" DOMAIN, "anna", set.code[0], "a-second-password", &row, NULL, &retry), CB_OK);
    char one[CB_CODE_TEXT];
    T_EQ_INT(cb_auth_operator_reset(ctx.auth, row.id, one), CB_OK);
    T_EQ_INT(cb_auth_reset_finish(ctx.auth, row.id, "a-third-password", &row), CB_OK);
    static cb_log_entry e[256];
    size_t got = cb_log_read(seq, CB_LOG_DEBUG, e, 256);
    T_CHECK(got >= 3);
    const char *secrets[] = { inv[0], set.code[0], set.code[1], one, PW, "a-second-password", "a-third-password" };
    for (size_t i = 0; i < got; i++)
        for (size_t k = 0; k < sizeof secrets / sizeof secrets[0]; k++)
            if (strstr(e[i].msg, secrets[k])) { fprintf(stderr, "LEAK in log: %s\n", e[i].msg); T_CHECK(0); }
    teardown();
}

int main(void) {
    cb_log_init(CB_LOG_DEBUG, 2048);
    T_RUN(codes_read_as_typed);
    T_RUN(invites_gate_signup);
    T_RUN(the_cap_counts_every_account);
    T_RUN(a_store_without_them_is_refused_at_boot);
    T_RUN(recovery_codes_sign_in_once);
    T_RUN(wrong_codes_lock_the_name);
    T_RUN(a_new_set_voids_the_old);
    T_RUN(the_operator_resets_an_account);
    T_RUN(held_sessions_end_too);
    T_RUN(the_log_holds_no_code);
    return T_DONE();
}
