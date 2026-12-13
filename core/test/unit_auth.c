// unit_auth.c - accounts and sessions (auth/auth.h) against an in-RAM store
// (lib_auth_fakestore.c). The routes over them are unit_v1.c's.
#include "t.h"
#include <stdio.h>
#include "cbase/provider.h"

#include "auth/auth.h"
#include "auth/bcrypt.h"
#include "lib_auth_fakestore.h"
#include "util/clock.h"
#include "util/err.h"

#include <openssl/sha.h>
#include <stdlib.h>

#include "hex/hex.h"

static cb_config cfg;
static cb_ctx ctx;

static void setup(void) {
    memset(&cfg, 0, sizeof cfg);
    strcpy(cfg.jwt_secret, "a-unit-test-secret-with-enough-bytes");
    strcpy(cfg.allowed_origins, "*");
    strcpy(cfg.public_url, "https://api.example/");
    cfg.jwt_ttl_s = 3600;
    memset(&ctx, 0, sizeof ctx);
    ctx.cfg = &cfg;
    ctx.prov = &cb_provider_local;
    ctx.store = auth_fakestore_new();
    T_EQ_INT(cb_auth_new(&ctx, &ctx.auth), CB_OK);
}

static void setup_maybe_held(void);

static void teardown(void) {
    cb_auth_free(ctx.auth);
    auth_fakestore_free(ctx.store);
    memset(&ctx, 0, sizeof ctx);
}

// ---- the library ----------------------------------------------------------------

static void signup_then_signin(void) {
    setup();
    cb_session s;
    int64_t t0 = cb_now_ms();
    T_EQ_INT(cb_auth_signup(ctx.auth, "Anna@Foolish.Cards", "secret-11", "ANNA", &s), CB_OK);
    T_EQ_STR(s.user.email, "anna@foolish.cards");
    T_EQ_STR(s.user.username, "ANNA");
    T_CHECK(cb_uuid_valid(s.user.id, strlen(s.user.id)));
    T_CHECK(cb_uuid_valid(s.user.session_id, strlen(s.user.session_id)));
    T_EQ_INT(s.expires_in, 3600);
    T_CHECK(s.expires_at >= t0 / 1000 + 3600 && s.expires_at <= cb_now_ms() / 1000 + 3600);
    T_EQ_INT(strlen(s.refresh_token), 43);
    T_CHECK(s.user_created_at >= t0 && s.last_sign_in_at >= t0);

    cb_user u;
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &u), CB_OK);
    T_EQ_STR(u.id, s.user.id);
    T_EQ_STR(u.username, "ANNA");
    T_EQ_STR(u.session_id, s.user.session_id);

    // The stored hash is bcrypt at GoTrue's cost, and not the password.
    cb_user_row row;
    T_EQ_INT(cb_auth_user_row(ctx.auth, u.id, &row), CB_OK);
    T_CHECK(strncmp(row.password_hash, "$2b$10$", 7) == 0);
    T_EQ_INT(cb_bcrypt_verify("secret-11", row.password_hash), 1);

    cb_session s2;
    T_EQ_INT(cb_auth_signin(ctx.auth, "ANNA@foolish.cards", "secret-11", &s2), CB_OK);
    T_EQ_STR(s2.user.id, s.user.id);
    T_CHECK(strcmp(s2.user.session_id, s.user.session_id) != 0);   // a new session
    T_CHECK(strcmp(s2.refresh_token, s.refresh_token) != 0);
    T_EQ_INT(cb_auth_signin(ctx.auth, "anna@foolish.cards", "secret-22", &s2), CB_AUTH_E_BAD_LOGIN);
    // An unknown email still spends a bcrypt verify, so a miss is not
    // measurably faster than a wrong password (cost 10 is ~60 ms here).
    int64_t m0 = cb_mono_ms();
    T_EQ_INT(cb_auth_signin(ctx.auth, "nobody@foolish.cards", "secret-11", &s2), CB_AUTH_E_BAD_LOGIN);
    T_CHECK(cb_mono_ms() - m0 >= 10);
    T_EQ_INT(cb_auth_signin(ctx.auth, "not an email", "secret-11", &s2), CB_AUTH_E_BAD_LOGIN);
    teardown();
}

static void signup_refusals(void) {
    setup();
    cb_session s;
    T_EQ_INT(cb_auth_signup(ctx.auth, "a@foolish.cards", "secret-11", "ANNA", &s), CB_OK);
    T_EQ_INT(cb_auth_signup(ctx.auth, "A@FOOLISH.CARDS", "secret-22", "ANNA2", &s), CB_AUTH_E_EXISTS);
    T_EQ_INT(cb_auth_signup(ctx.auth, "b@foolish.cards", "12345", "B", &s), CB_AUTH_E_WEAK_PASSWORD);
    // Eight characters, not eight bytes: "\xc3\xa9" is one, so seven of them (14 bytes) is short.
    T_EQ_INT(cb_auth_signup(ctx.auth, "b@foolish.cards", "\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9", "B", &s),
             CB_AUTH_E_WEAK_PASSWORD);
    T_EQ_INT(cb_auth_signup(ctx.auth, "b@foolish.cards", "seven77", "B", &s), CB_AUTH_E_WEAK_PASSWORD);
    // The most common passwords, in any case, and the username itself.
    const char *common[] = { "password", "PASSWORD1", "12345678", "Qwerty123", "iloveyou", "1q2w3e4r", "trustno1" };
    for (size_t i = 0; i < sizeof common / sizeof common[0]; i++)
        T_EQ_INT(cb_auth_signup(ctx.auth, "b@foolish.cards", common[i], "B", &s), CB_AUTH_E_WEAK_PASSWORD);
    T_EQ_INT(cb_auth_signup(ctx.auth, "b@foolish.cards", "bobby-the-great", "BOBBY-THE-GREAT", &s), CB_AUTH_E_WEAK_PASSWORD);
    char long_pw[80];
    memset(long_pw, 'p', 73);
    long_pw[73] = 0;
    T_EQ_INT(cb_auth_signup(ctx.auth, "b@foolish.cards", long_pw, "B", &s), CB_AUTH_E_LONG_PASSWORD);
    T_EQ_INT(cb_auth_signup(ctx.auth, "b@foolish.cards", "secret-11", "%BOT", &s), CB_AUTH_E_BAD_USERNAME);
    T_EQ_INT(cb_auth_signup(ctx.auth, "b@foolish.cards", "secret-11", "MID%DLE", &s), CB_AUTH_E_BAD_USERNAME);
    T_EQ_INT(cb_auth_signup(ctx.auth, "b@foolish.cards", "secret-11", "", &s), CB_AUTH_E_BAD_USERNAME);
    T_EQ_INT(cb_auth_signup(ctx.auth, "b@foolish.cards", "secret-11", NULL, &s), CB_AUTH_E_BAD_USERNAME);
    const char *bad[] = { "", "nobody", "@foolish.cards", "b@", "b@cards", "b@.cards", "b@x.", "b c@x.y", "a@b@x.y" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        T_EQ_INT(cb_auth_signup(ctx.auth, bad[i], "secret-11", "B", &s), CB_AUTH_E_BAD_EMAIL);
    // None of those created anything.
    T_EQ_INT(cb_auth_signup(ctx.auth, "b@foolish.cards", "secret-11", "B", &s), CB_OK);
    teardown();
}

static int64_t g_fake_now;
static int64_t fake_now(void) { return g_fake_now; }

static void refresh_rotates_and_reuse_revokes(void) {
    setup();
    g_fake_now = cb_now_ms();
    cb_auth_now = fake_now;
    cb_session s0, s1, s2, x;
    T_EQ_INT(cb_auth_signup(ctx.auth, "r@foolish.cards", "secret-11", "R", &s0), CB_OK);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s0.refresh_token, &s1), CB_OK);
    T_CHECK(strcmp(s1.refresh_token, s0.refresh_token) != 0);
    T_EQ_STR(s1.user.session_id, s0.user.session_id);   // same session, new pair
    T_EQ_STR(s1.user.id, s0.user.id);
    cb_user u;
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s1.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s1.refresh_token, &s2), CB_OK);
    int revoked = 0;
    T_EQ_INT(auth_fakestore_session_tokens(ctx.store, s0.user.session_id, &revoked), 3);
    T_EQ_INT(revoked, 2);   // s0's and s1's consumed, s2's live

    // An unrelated session, to prove reuse revokes only its own.
    cb_session other, o1;
    T_EQ_INT(cb_auth_signin(ctx.auth, "r@foolish.cards", "secret-11", &other), CB_OK);

    // s1 again within the grace: a retry of a lost response gets a sibling
    // pair in the same session, and nothing is revoked beyond s1 itself.
    g_fake_now += CB_AUTH_REUSE_GRACE_MS;
    cb_session g;
    T_EQ_INT(cb_auth_refresh(ctx.auth, s1.refresh_token, &g), CB_OK);
    T_EQ_STR(g.user.session_id, s0.user.session_id);
    T_CHECK(strcmp(g.refresh_token, s2.refresh_token) != 0);
    T_EQ_INT(auth_fakestore_session_tokens(ctx.store, s0.user.session_id, &revoked), 4);
    T_EQ_INT(revoked, 2);
    // The window is anchored at the FIRST use: a retry inside it did not
    // stretch it, so 1 ms later s1 is reuse, and the session dies, so even
    // the newest token fails.
    g_fake_now += 1;
    int sessions = auth_fakestore_session_rows(ctx.store);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s1.refresh_token, &x), CB_AUTH_E_REFRESH_USED);
    // Ended by one write to the session, not one per token (findings M2, M3):
    // the live tokens are still unspent rows, and refuse all the same.
    T_EQ_INT(auth_fakestore_session_tokens(ctx.store, s0.user.session_id, &revoked), 4);
    T_EQ_INT(revoked, 2);
    T_EQ_INT(auth_fakestore_session_rows(ctx.store), sessions);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s2.refresh_token, &x), CB_AUTH_E_REFRESH_USED);
    T_EQ_INT(cb_auth_refresh(ctx.auth, g.refresh_token, &x), CB_AUTH_E_REFRESH_USED);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s0.refresh_token, &x), CB_AUTH_E_REFRESH_USED);
    T_EQ_INT(cb_auth_refresh(ctx.auth, other.refresh_token, &o1), CB_OK);

    // Unknown and malformed tokens.
    char fake[44];
    memset(fake, 'A', 43);
    fake[43] = 0;
    T_EQ_INT(cb_auth_refresh(ctx.auth, fake, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(cb_auth_refresh(ctx.auth, "short", &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(cb_auth_refresh(ctx.auth, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    cb_auth_now = cb_now_ms;
    teardown();
}

static void logout_password_delete(void) {
    setup_maybe_held();
    cb_session s, s2, x;
    cb_user u;
    T_EQ_INT(cb_auth_signup(ctx.auth, "l@foolish.cards", "secret-11", "L", &s), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &u), CB_OK);
    // A second device: local logout ends only this session, global both.
    cb_session d2, d2b, d2c;
    T_EQ_INT(cb_auth_signin(ctx.auth, "l@foolish.cards", "secret-11", &d2), CB_OK);
    T_EQ_INT(cb_auth_refresh(ctx.auth, d2.refresh_token, &d2b), CB_OK);
    T_EQ_INT(cb_auth_logout(ctx.auth, &u, CB_LOGOUT_LOCAL), CB_OK);
    // The ended session's access token stops verifying at once, not at its expiry; the other session's goes on.
    cb_user chk;
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &chk), CB_E_AUTH);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, d2.access_token, &chk), CB_OK);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s.refresh_token, &x), CB_AUTH_E_REFRESH_USED);
    T_EQ_INT(cb_auth_refresh(ctx.auth, d2b.refresh_token, &d2c), CB_OK);
    // d2b was rotated a moment ago, but the session's end decides first: a
    // retry of it after the global logout is refused, not a sibling.
    T_EQ_INT(cb_auth_logout(ctx.auth, &u, CB_LOGOUT_GLOBAL), CB_OK);
    T_EQ_INT(cb_auth_refresh(ctx.auth, d2c.refresh_token, &x), CB_AUTH_E_REFRESH_USED);
    T_EQ_INT(cb_auth_refresh(ctx.auth, d2b.refresh_token, &x), CB_AUTH_E_REFRESH_USED);
    // Every session's access token is over with the global sign-out.
    T_EQ_INT(cb_auth_verify_token(ctx.auth, d2.access_token, &chk), CB_E_AUTH);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, d2c.access_token, &chk), CB_E_AUTH);

    T_EQ_INT(cb_auth_change_password(ctx.auth, &u, "secret-11", "secret-11"), CB_AUTH_E_SAME_PASSWORD);
    T_EQ_INT(cb_auth_change_password(ctx.auth, &u, "secret-11", "short"), CB_AUTH_E_WEAK_PASSWORD);
    T_EQ_INT(cb_auth_change_password(ctx.auth, &u, "secret-11", "Password1"), CB_AUTH_E_WEAK_PASSWORD);
    T_EQ_INT(cb_auth_change_password(ctx.auth, &u, "secret-11", "secret-22"), CB_OK);
    T_EQ_INT(cb_auth_signin(ctx.auth, "l@foolish.cards", "secret-11", &x), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_signin(ctx.auth, "l@foolish.cards", "secret-22", &s2), CB_OK);

    T_EQ_INT(cb_auth_delete_user(ctx.auth, u.id), CB_OK);
    T_EQ_INT(cb_auth_signin(ctx.auth, "l@foolish.cards", "secret-22", &x), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s2.refresh_token, &x), CB_AUTH_E_BAD_REFRESH);
    cb_user_row row;
    T_EQ_INT(cb_auth_user_row(ctx.auth, u.id, &row), CB_E_NOT_FOUND);
    T_EQ_INT(cb_auth_delete_user(ctx.auth, u.id), CB_E_NOT_FOUND);
    // The email is free again.
    T_EQ_INT(cb_auth_signup(ctx.auth, "l@foolish.cards", "secret-33", "L", &x), CB_OK);
    teardown();
}

// A password change (finding M1): the current password is required (and
// counted as a sign-in is, so a stolen access token cannot guess it), and
// every OTHER session ends in the same write; the caller's goes on.
static void password_change_needs_the_current_one_and_ends_the_rest(void) {
    setup_maybe_held();
    g_fake_now = 1700000000000LL;
    cb_auth_now = fake_now;
    cb_session mine, thief, x;
    cb_user u;
    T_EQ_INT(cb_auth_signup(ctx.auth, "p@foolish.cards", "first-pass-1", "P", &mine), CB_OK);
    T_EQ_INT(cb_auth_signin(ctx.auth, "p@foolish.cards", "first-pass-1", &thief), CB_OK);
    // Holding only the thief's access token, without the password: refused.
    T_EQ_INT(cb_auth_verify_token(ctx.auth, thief.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_change_password(ctx.auth, &u, "a-guess-123", "thief-pass-1"), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_change_password(ctx.auth, &u, NULL, "thief-pass-1"), CB_AUTH_E_BAD_LOGIN);
    // The owner changes it from their own session.
    g_fake_now += 1000;
    T_EQ_INT(cb_auth_verify_token(ctx.auth, mine.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_change_password(ctx.auth, &u, "first-pass-1", "second-pass-2"), CB_OK);
    // The change ended every other session at once: the thief's access token is over, the caller's goes on.
    cb_user chk2;
    T_EQ_INT(cb_auth_verify_token(ctx.auth, thief.access_token, &chk2), CB_E_AUTH);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, mine.access_token, &chk2), CB_OK);
    // The other session is over; the caller's refreshes on.
    T_EQ_INT(cb_auth_refresh(ctx.auth, thief.refresh_token, &x), CB_AUTH_E_REFRESH_USED);
    cb_session mine2;
    T_EQ_INT(cb_auth_refresh(ctx.auth, mine.refresh_token, &mine2), CB_OK);
    T_EQ_STR(mine2.user.session_id, mine.user.session_id);
    // A session begun after the change is not touched by it.
    g_fake_now += 1000;
    cb_session later, later2;
    T_EQ_INT(cb_auth_signin(ctx.auth, "p@foolish.cards", "second-pass-2", &later), CB_OK);
    T_EQ_INT(cb_auth_refresh(ctx.auth, later.refresh_token, &later2), CB_OK);
    // Guessing the current password counts toward the lock, as sign-ins do.
    T_EQ_INT(cb_auth_verify_token(ctx.auth, later2.access_token, &u), CB_OK);
    for (int i = 0; i <= CB_AUTH_FAIL_FREE; i++)
        T_EQ_INT(cb_auth_change_password(ctx.auth, &u, "a-guess-123", "third-pass-3"), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_change_password(ctx.auth, &u, "second-pass-2", "third-pass-3"), CB_AUTH_E_TOO_MANY);
    T_EQ_INT(cb_auth_signin(ctx.auth, "p@foolish.cards", "second-pass-2", &x), CB_AUTH_E_TOO_MANY);
    cb_auth_now = cb_now_ms;
    teardown();
}

// Sessions end, and the rows they leave behind are bounded (finding M2): a
// live token lives as long as its session, a spent one a week, and a session
// ends CB_AUTH_SESSION_MS after it began however often it is refreshed.
static void sessions_and_tokens_expire(void) {
    setup();
    g_fake_now = 1700000000000LL;
    cb_auth_now = fake_now;
    cb_session s0, s1, x;
    T_EQ_INT(cb_auth_signup(ctx.auth, "e@foolish.cards", "expire-pass-1", "E", &s0), CB_OK);
    const int64_t began = g_fake_now;
    int64_t lo, hi;
    auth_fakestore_token_expires(ctx.store, s0.user.session_id, &lo, &hi);
    T_EQ_INT(lo, began + CB_AUTH_SESSION_MS);
    g_fake_now += 1000;
    T_EQ_INT(cb_auth_refresh(ctx.auth, s0.refresh_token, &s1), CB_OK);
    auth_fakestore_token_expires(ctx.store, s0.user.session_id, &lo, &hi);
    T_EQ_INT(lo, g_fake_now + CB_AUTH_SPENT_TOKEN_MS);   // the spent one: a week
    T_EQ_INT(hi, began + CB_AUTH_SESSION_MS);            // the live one: the session's end
    // A spent token past its week is unknown, not reuse: nothing more is revoked.
    g_fake_now += CB_AUTH_SPENT_TOKEN_MS;
    T_EQ_INT(cb_auth_refresh(ctx.auth, s0.refresh_token, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s1.refresh_token, &s1), CB_OK);
    // Refreshed every day, the session still ends when its lifetime does.
    while (g_fake_now + 24 * 3600 * 1000LL < began + CB_AUTH_SESSION_MS) {
        g_fake_now += 24 * 3600 * 1000LL;
        T_EQ_INT(cb_auth_refresh(ctx.auth, s1.refresh_token, &s1), CB_OK);
    }
    g_fake_now = began + CB_AUTH_SESSION_MS;
    int rc = cb_auth_refresh(ctx.auth, s1.refresh_token, &x);
    T_CHECK(rc == CB_AUTH_E_BAD_REFRESH || rc == CB_AUTH_E_REFRESH_USED);
    cb_auth_now = cb_now_ms;
    teardown();
}

// A session begun before sessions were stored has token rows and no session
// row: it refreshes (nobody is signed out by the change), gets its row on
// the way, and can then be ended like any other.
static void a_session_from_before_sessions(void) {
    setup();
    cb_session s0, s1, x;
    T_EQ_INT(cb_auth_signup(ctx.auth, "o@foolish.cards", "older-pass-1", "O", &s0), CB_OK);
    // A token as the old code wrote it: no expiry, a session nobody stored.
    cb_refresh_row r;
    memset(&r, 0, sizeof r);
    unsigned char d[32];
    SHA256((const unsigned char *)"OLDTOKEN0000000000000000000000000000000000x", 43, d);
    hex_encode(d, 32, r.token_hash, sizeof r.token_hash);
    cb_strlcpy(r.user_id, s0.user.id, sizeof r.user_id);
    cb_strlcpy(r.session_id, "99999999-9999-4999-8999-999999999999", sizeof r.session_id);
    r.created_at = cb_now_ms() - 1000;
    T_EQ_INT(CB_STORE_CALL(ctx.store, refresh_put, &r), CB_OK);
    int rows = auth_fakestore_session_rows(ctx.store);
    T_EQ_INT(cb_auth_refresh(ctx.auth, "OLDTOKEN0000000000000000000000000000000000x", &s1), CB_OK);
    T_EQ_STR(s1.user.session_id, "99999999-9999-4999-8999-999999999999");
    T_EQ_INT(auth_fakestore_session_rows(ctx.store), rows + 1);
    cb_user u;
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s1.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_logout(ctx.auth, &u, CB_LOGOUT_LOCAL), CB_OK);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s1.refresh_token, &x), CB_AUTH_E_REFRESH_USED);
    // The other session (the sign-up's) is untouched by that local logout.
    T_EQ_INT(cb_auth_refresh(ctx.auth, s0.refresh_token, &x), CB_OK);
    // An old token whose session would have ended by now (it carries no end
    // of its own): refused, and no session is made for it.
    SHA256((const unsigned char *)"OLDTOKEN1111111111111111111111111111111111x", 43, d);
    hex_encode(d, 32, r.token_hash, sizeof r.token_hash);
    cb_strlcpy(r.session_id, "88888888-8888-4888-8888-888888888888", sizeof r.session_id);
    r.created_at = cb_now_ms() - CB_AUTH_SESSION_MS - 1;
    T_EQ_INT(CB_STORE_CALL(ctx.store, refresh_put, &r), CB_OK);
    rows = auth_fakestore_session_rows(ctx.store);
    T_EQ_INT(cb_auth_refresh(ctx.auth, "OLDTOKEN1111111111111111111111111111111111x", &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(auth_fakestore_session_rows(ctx.store), rows);
    teardown();
}

static void verify_bearer_and_expiry(void) {
    setup();
    cb_session s;
    T_EQ_INT(cb_auth_signup(ctx.auth, "v@foolish.cards", "secret-11", "V", &s), CB_OK);
    char raw[4096];
    snprintf(raw, sizeof raw, "GET /x HTTP/1.1\r\nAuthorization: Bearer %s\r\n\r\n", s.access_token);
    cb_http_req req;
    T_CHECK(cb_http_parse(raw, strlen(raw), 1024, &req) > 0);
    cb_user u;
    T_EQ_INT(cb_auth_verify_bearer(ctx.auth, &req, &u), CB_OK);
    T_EQ_STR(u.id, s.user.id);
    char raw2[] = "GET /x HTTP/1.1\r\n\r\n";
    T_CHECK(cb_http_parse(raw2, strlen(raw2), 1024, &req) > 0);
    T_EQ_INT(cb_auth_verify_bearer(ctx.auth, &req, &u), CB_E_AUTH);

    // Expired an hour ago, signed with the right secret.
    cb_jwt_claims c;
    memset(&c, 0, sizeof c);
    memcpy(c.sub, s.user.id, sizeof c.sub);
    memcpy(c.session_id, s.user.session_id, sizeof c.session_id);
    c.iat = cb_now_ms() / 1000 - 7200;
    c.exp = c.iat + 3600;
    char tok[CB_JWT_MAX];
    T_CHECK(cb_jwt_mint(cfg.jwt_secret, &c, tok, sizeof tok) > 0);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, tok, &u), CB_E_AUTH);
    // The same claims signed by another secret.
    c.exp = c.iat + 100000;
    T_CHECK(cb_jwt_mint("not-the-secret", &c, tok, sizeof tok) > 0);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, tok, &u), CB_E_AUTH);
    teardown();
}

// Guessing one account's password (auth.h CB_AUTH_FAIL_*): five free
// failures in the window, then a lock that doubles; a locked account refuses
// even the right password, with no bcrypt and no write; a name with no
// account is counted in memory by the same rule; a success clears the count.
static void signin_lockout(void) {
    setup();
    cb_session s, x;
    g_fake_now = 1700000000000LL;
    cb_auth_now = fake_now;
    T_EQ_INT(cb_auth_signup(ctx.auth, "g@foolish.cards", "right-pass-1", "G", &s), CB_OK);
    for (int i = 0; i < CB_AUTH_FAIL_FREE; i++) {
        g_fake_now += 1000;
        T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "wrong-pass-1", &x), CB_AUTH_E_BAD_LOGIN);
    }
    T_EQ_INT(auth_fakestore_fail_writes(ctx.store), CB_AUTH_FAIL_FREE);
    // Not locked yet: the right password still works, and clears the count.
    g_fake_now += 1000;
    T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "right-pass-1", &x), CB_OK);
    for (int i = 0; i < CB_AUTH_FAIL_FREE; i++) {
        g_fake_now += 1000;
        T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "wrong-pass-1", &x), CB_AUTH_E_BAD_LOGIN);
    }
    // The sixth failure locks for 30 s.
    g_fake_now += 1000;
    T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "wrong-pass-1", &x), CB_AUTH_E_BAD_LOGIN);
    int writes = auth_fakestore_fail_writes(ctx.store);
    g_fake_now += 1000;
    int64_t m0 = cb_mono_ms();
    T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "right-pass-1", &x), CB_AUTH_E_TOO_MANY);
    T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "wrong-pass-1", &x), CB_AUTH_E_TOO_MANY);
    T_CHECK(cb_mono_ms() - m0 < 10);                                  // no bcrypt while locked
    T_EQ_INT(auth_fakestore_fail_writes(ctx.store), writes);           // and no write
    // 30 s after the failure that locked it: open again.
    g_fake_now += CB_AUTH_LOCK_BASE_MS - 1000;
    // Each lock doubles (60 s, 120 s, ...) and never passes CB_AUTH_LOCK_MAX_MS.
    int64_t lock = 2 * CB_AUTH_LOCK_BASE_MS;
    for (int i = 0; i < 8; i++, lock = lock * 2 > CB_AUTH_LOCK_MAX_MS ? CB_AUTH_LOCK_MAX_MS : lock * 2) {
        T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "wrong-pass-1", &x), CB_AUTH_E_BAD_LOGIN);
        g_fake_now += lock - 1;
        T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "right-pass-1", &x), CB_AUTH_E_TOO_MANY);
        g_fake_now += 1;
    }
    T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "right-pass-1", &x), CB_OK);
    // Cleared: five free failures again.
    for (int i = 0; i < CB_AUTH_FAIL_FREE; i++) T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "wrong", &x), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "right-pass-1", &x), CB_OK);
    // The window: a quiet one starts the count again.
    for (int i = 0; i < CB_AUTH_FAIL_FREE; i++) T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "wrong", &x), CB_AUTH_E_BAD_LOGIN);
    g_fake_now += CB_AUTH_FAIL_WINDOW_MS + 1;
    T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "wrong", &x), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_signin(ctx.auth, "g@foolish.cards", "right-pass-1", &x), CB_OK);
    // A name with no account is counted in memory, not in the store: nothing is written for it.
    writes = auth_fakestore_fail_writes(ctx.store);
    for (int i = 0; i < CB_AUTH_FAIL_FREE; i++)
        T_EQ_INT(cb_auth_signin(ctx.auth, "ghost@foolish.cards", "wrong", &x), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(auth_fakestore_fail_writes(ctx.store), writes);
    cb_auth_now = cb_now_ms;
    teardown();
}

// One script of wrong passwords against a name, at the fake clock. It records every answer and every
// Retry-After, so the same script can run against a name with an account and one without.
#define LADDER_MAX 64
typedef struct { int n; int rc[LADDER_MAX]; int retry[LADDER_MAX]; } ladder;

static void ladder_try(cb_auth *a, const char *email, const char *pw, ladder *l) {
    cb_session x;
    int retry = -1;
    l->rc[l->n] = cb_auth_signin_r(a, email, pw, &x, &retry);
    l->retry[l->n] = retry;
    l->n++;
}

// Five free failures, then locks of 30 s, 60 s, ... up to CB_AUTH_LOCK_MAX_MS. Each step: the right
// password is refused at once while the lock holds; the lock ends 1 s later than a try that is
// still refused; the try at its end is allowed, fails and locks for twice as long. The ladder ends
// on a quiet window, and a try with the right password. Answers 6 + 3 * j .. are step j's.
#define LADDER_STEPS 8
static void ladder_run(cb_auth *a, const char *email, const char *right_pw, ladder *l) {
    memset(l, 0, sizeof *l);
    g_fake_now = 1700000000000LL;
    for (int i = 0; i < CB_AUTH_FAIL_FREE + 1; i++) { g_fake_now += 1000; ladder_try(a, email, "wrong-pass-1", l); }
    int64_t lock = CB_AUTH_LOCK_BASE_MS;
    int64_t end = g_fake_now + lock;                        // the sixth failure locked
    for (int j = 0; j < LADDER_STEPS; j++) {
        g_fake_now = end - lock + 1000;
        ladder_try(a, email, right_pw, l);                  // locked: even the right password is refused
        g_fake_now = end - 1000;                            // 1 s of the lock is left
        ladder_try(a, email, "wrong-pass-1", l);
        g_fake_now = end;                                   // the lock ends: one try is allowed
        ladder_try(a, email, "wrong-pass-1", l);            // it fails and locks for twice as long, to the cap
        lock = lock * 2 > CB_AUTH_LOCK_MAX_MS ? CB_AUTH_LOCK_MAX_MS : lock * 2;
        end = g_fake_now + lock;
    }
    g_fake_now += CB_AUTH_FAIL_WINDOW_MS + CB_AUTH_LOCK_MAX_MS;   // quiet: the count starts again
    ladder_try(a, email, "wrong-pass-1", l);
    ladder_try(a, email, right_pw, l);                      // real name: OK and the count clears; ghost: bad login
}

// A name with no account is locked by the same rule as one with an account, and the refusal is the
// same: the same codes, the same Retry-After, in the same order (nothing tells which names exist).
static void signin_lockout_same_for_unknown_names(void) {
    setup();
    cb_session s;
    cb_auth_now = fake_now;
    g_fake_now = 1700000000000LL;
    T_EQ_INT(cb_auth_signup(ctx.auth, "real@foolish.cards", "right-pass-1", "REAL", &s), CB_OK);
    ladder real, ghost;
    ladder_run(ctx.auth, "real@foolish.cards", "right-pass-1", &real);
    ladder_run(ctx.auth, "ghost@foolish.cards", "right-pass-1", &ghost);
    T_EQ_INT(real.n, ghost.n);
    for (int i = 0; i < real.n - 1; i++) {   // all but the last: there the real name signs in
        T_EQ_INT(real.rc[i], ghost.rc[i]);
        T_EQ_INT(real.retry[i], ghost.retry[i]);
    }
    T_EQ_INT(real.rc[real.n - 1], CB_OK);
    T_EQ_INT(ghost.rc[ghost.n - 1], CB_AUTH_E_BAD_LOGIN);
    // The shape: six wrong passwords are answered as wrong, then the lock.
    for (int i = 0; i < CB_AUTH_FAIL_FREE + 1; i++) T_EQ_INT(ghost.rc[i], CB_AUTH_E_BAD_LOGIN);
    int base = CB_AUTH_FAIL_FREE + 1;
    for (int j = 0; j < LADDER_STEPS; j++) {
        int64_t lock = CB_AUTH_LOCK_BASE_MS << j;
        if (lock > CB_AUTH_LOCK_MAX_MS) lock = CB_AUTH_LOCK_MAX_MS;                 // the cap
        T_EQ_INT(ghost.rc[base + 3 * j], CB_AUTH_E_TOO_MANY);
        T_EQ_INT(ghost.retry[base + 3 * j], (int)(lock / 1000) - 1);                // doubled, then capped
        T_EQ_INT(ghost.rc[base + 3 * j + 1], CB_AUTH_E_TOO_MANY);
        T_EQ_INT(ghost.retry[base + 3 * j + 1], 1);
        T_EQ_INT(ghost.rc[base + 3 * j + 2], CB_AUTH_E_BAD_LOGIN);
        T_EQ_INT(ghost.retry[base + 3 * j + 2], -1);   // a plain wrong password writes no Retry-After
    }
    T_EQ_INT(ghost.retry[base + 3 * 7], (int)(CB_AUTH_LOCK_MAX_MS / 1000) - 1);   // still the cap at the last step
    // A refusal by lock costs no bcrypt, for a name with no account too.
    g_fake_now = 1800000000000LL;
    ladder scratch;
    memset(&scratch, 0, sizeof scratch);
    for (int i = 0; i < CB_AUTH_FAIL_FREE + 1; i++) { g_fake_now += 1000; ladder_try(ctx.auth, "ghost2@foolish.cards", "x", &scratch); }
    int64_t m0 = cb_mono_ms();
    cb_session x;
    T_EQ_INT(cb_auth_signin(ctx.auth, "ghost2@foolish.cards", "x", &x), CB_AUTH_E_TOO_MANY);
    T_CHECK(cb_mono_ms() - m0 < 10);
    cb_auth_now = cb_now_ms;
    teardown();
}

// A success clears the count of a name with an account (the ladder's last step above); a name with no
// account has no success. The count of a quiet name starts again after the window.
static void signin_unknown_name_window(void) {
    setup();
    cb_session x;
    cb_auth_now = fake_now;
    g_fake_now = 1700000000000LL;
    for (int i = 0; i < CB_AUTH_FAIL_FREE; i++) { g_fake_now += 1000; T_EQ_INT(cb_auth_signin(ctx.auth, "q@foolish.cards", "x", &x), CB_AUTH_E_BAD_LOGIN); }
    g_fake_now += CB_AUTH_FAIL_WINDOW_MS + 1;
    for (int i = 0; i < CB_AUTH_FAIL_FREE; i++) { g_fake_now += 1000; T_EQ_INT(cb_auth_signin(ctx.auth, "q@foolish.cards", "x", &x), CB_AUTH_E_BAD_LOGIN); }
    cb_auth_now = cb_now_ms;
    teardown();
}

// Two names that share a long prefix are two slots: the lock of one is not the other's.
static void signin_unknown_names_do_not_share_a_slot(void) {
    setup();
    cb_session x;
    cb_auth_now = fake_now;
    g_fake_now = 1700000000000LL;
    for (int i = 0; i < CB_AUTH_FAIL_FREE + 1; i++) cb_auth_test_unknown_fail(ctx.auth, "shared-prefix-aaaa@foolish.cards", g_fake_now);
    T_EQ_INT(cb_auth_signin(ctx.auth, "shared-prefix-aaaa@foolish.cards", "x", &x), CB_AUTH_E_TOO_MANY);
    T_EQ_INT(cb_auth_signin(ctx.auth, "shared-prefix-bbbb@foolish.cards", "x", &x), CB_AUTH_E_BAD_LOGIN);
    cb_auth_now = cb_now_ms;
    teardown();
}

// The table of names with no account is bounded: any number of names uses CB_AUTH_UNKNOWN_SLOTS slots,
// and the name heard from longest ago goes out first.
static void signin_unknown_table_is_bounded(void) {
    setup();
    cb_session x;
    cb_auth_now = fake_now;
    g_fake_now = 1700000000000LL;
    char em[64];
    T_EQ_INT(cb_auth_test_unknown_used(ctx.auth), 0);
    for (int i = 0; i < 4 * CB_AUTH_UNKNOWN_SLOTS; i++) {
        snprintf(em, sizeof em, "n%d@foolish.cards", i);
        cb_auth_test_unknown_fail(ctx.auth, em, g_fake_now + i);
    }
    T_EQ_INT(cb_auth_test_unknown_used(ctx.auth), CB_AUTH_UNKNOWN_SLOTS);
    // Newer names take the slots of the oldest. A name locked by six failures is newer than the "m" names
    // below, so it stays locked while one more name comes in.
    g_fake_now += 10 * CB_AUTH_UNKNOWN_SLOTS;
    for (int i = 0; i < CB_AUTH_UNKNOWN_SLOTS - 1; i++) {
        snprintf(em, sizeof em, "m%d@foolish.cards", i);
        cb_auth_test_unknown_fail(ctx.auth, em, g_fake_now);
    }
    for (int i = 0; i < CB_AUTH_FAIL_FREE + 1; i++) cb_auth_test_unknown_fail(ctx.auth, "keep@foolish.cards", g_fake_now + 1);
    T_EQ_INT(cb_auth_test_unknown_used(ctx.auth), CB_AUTH_UNKNOWN_SLOTS);
    g_fake_now += 1000;
    T_EQ_INT(cb_auth_signin(ctx.auth, "keep@foolish.cards", "x", &x), CB_AUTH_E_TOO_MANY);
    cb_auth_test_unknown_fail(ctx.auth, "one-more@foolish.cards", g_fake_now + 2);
    T_EQ_INT(cb_auth_test_unknown_used(ctx.auth), CB_AUTH_UNKNOWN_SLOTS);
    T_EQ_INT(cb_auth_signin(ctx.auth, "keep@foolish.cards", "x", &x), CB_AUTH_E_TOO_MANY);
    cb_auth_now = cb_now_ms;
    teardown();
}

// THE AUDIENCE RULE (auth.h): the first-party entries take only a token with an empty audience,
// the OAuth entries only one with an audience, with the same live-session checks behind both.
static int oauth_token_for(const cb_session *s, const char *aud, const char *scope, int64_t exp_off, const char *secret,
                           char *tok, size_t cap) {
    cb_jwt_claims c;
    memset(&c, 0, sizeof c);
    memcpy(c.sub, s->user.id, sizeof c.sub);
    memcpy(c.session_id, s->user.session_id, sizeof c.session_id);
    memcpy(c.email, s->user.email, sizeof c.email);
    memcpy(c.username, s->user.username, sizeof c.username);
    snprintf(c.aud, sizeof c.aud, "%s", aud);
    snprintf(c.scope, sizeof c.scope, "%s", scope);
    c.iat = cb_now_ms() / 1000;
    c.exp = c.iat + exp_off;
    return cb_jwt_mint(secret, &c, tok, cap);
}

static void bearer_req(cb_http_req *req, char *raw, size_t cap, const char *tok) {
    snprintf(raw, cap, "GET /x HTTP/1.1\r\nAuthorization: Bearer %s\r\n\r\n", tok);
    T_CHECK(cb_http_parse(raw, strlen(raw), 1024, req) > 0);
}

static void audience_rule(void) {
    setup();
    cb_session s;
    T_EQ_INT(cb_auth_signup(ctx.auth, "o@foolish.cards", "secret-11", "OAUTH", &s), CB_OK);
    char ot[CB_JWT_MAX];
    T_CHECK(oauth_token_for(&s, "https://mcp.example/mcp", "read write", 3600, cfg.jwt_secret, ot, sizeof ot) > 0);
    cb_user u;
    // The first-party token: the first-party entry, never the OAuth one.
    memset(&u, 0x55, sizeof u);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &u), CB_OK);
    T_EQ_STR(u.aud, "");
    T_EQ_STR(u.scope, "");
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s.access_token, &u), CB_E_AUTH);
    // The OAuth token: the OAuth entry, never the first-party one.
    T_EQ_INT(cb_auth_verify_token(ctx.auth, ot, &u), CB_E_AUTH);
    memset(&u, 0x55, sizeof u);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, ot, &u), CB_OK);
    T_EQ_STR(u.id, s.user.id);
    T_EQ_STR(u.session_id, s.user.session_id);
    T_EQ_STR(u.email, "o@foolish.cards");
    T_EQ_STR(u.username, "OAUTH");
    T_EQ_STR(u.aud, "https://mcp.example/mcp");
    T_EQ_STR(u.scope, "read write");
    T_CHECK(u.expires_at > cb_now_ms() / 1000);
    // Through the Authorization header.
    char raw[4096];
    cb_http_req req;
    bearer_req(&req, raw, sizeof raw, ot);
    T_EQ_INT(cb_auth_verify_bearer(ctx.auth, &req, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_verify_oauth_bearer(ctx.auth, &req, &u), CB_OK);
    T_EQ_STR(u.aud, "https://mcp.example/mcp");
    bearer_req(&req, raw, sizeof raw, s.access_token);
    T_EQ_INT(cb_auth_verify_bearer(ctx.auth, &req, &u), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_bearer(ctx.auth, &req, &u), CB_E_AUTH);
    char none[] = "GET /x HTTP/1.1\r\n\r\n", none2[] = "GET /x HTTP/1.1\r\n\r\n";   // the parse edits its buffer
    T_CHECK(cb_http_parse(none, strlen(none), 1024, &req) > 0);
    T_EQ_INT(cb_auth_verify_oauth_bearer(ctx.auth, &req, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, NULL, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_verify_oauth_token(NULL, ot, &u), CB_E_AUTH);

    // A socket's request (http.h auth_user: a first-party user made at connect) is the first-party
    // entry's, and the OAuth entry refuses it; a user with an audience is refused by the first-party one.
    cb_user sock;
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &sock), CB_OK);
    T_CHECK(cb_http_parse(none2, strlen(none2), 1024, &req) > 0);
    req.auth_user = &sock;
    T_EQ_INT(cb_auth_verify_bearer(ctx.auth, &req, &u), CB_OK);
    T_EQ_STR(u.id, s.user.id);
    T_EQ_INT(cb_auth_verify_oauth_bearer(ctx.auth, &req, &u), CB_E_AUTH);
    cb_user withaud = sock;
    strcpy(withaud.aud, "https://mcp.example/mcp");
    req.auth_user = &withaud;
    T_EQ_INT(cb_auth_verify_bearer(ctx.auth, &req, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_verify_oauth_bearer(ctx.auth, &req, &u), CB_OK);

    // The OAuth entry has the same checks: a bad signature, an expired token, then the session
    // ending (logout) and the account going.
    char bad[CB_JWT_MAX];
    T_CHECK(oauth_token_for(&s, "https://mcp.example/mcp", "", 3600, "not-the-secret", bad, sizeof bad) > 0);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, bad, &u), CB_E_AUTH);
    T_CHECK(oauth_token_for(&s, "https://mcp.example/mcp", "", -3600, cfg.jwt_secret, bad, sizeof bad) > 0);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, bad, &u), CB_E_AUTH);
    T_CHECK(oauth_token_for(&s, "https://mcp.example/mcp", "", 3600, cfg.jwt_secret, bad, sizeof bad) > 0);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, bad, &u), CB_OK);   // empty scope is fine
    T_EQ_STR(u.scope, "");
    cb_user who;
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &who), CB_OK);
    T_EQ_INT(cb_auth_logout(ctx.auth, &who, CB_LOGOUT_LOCAL), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, ot, &u), CB_E_AUTH);
    cb_session s2;
    T_EQ_INT(cb_auth_signin(ctx.auth, "o@foolish.cards", "secret-11", &s2), CB_OK);
    T_CHECK(oauth_token_for(&s2, "https://mcp.example/mcp", "read", 3600, cfg.jwt_secret, ot, sizeof ot) > 0);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, ot, &u), CB_OK);
    T_EQ_INT(cb_auth_delete_user(ctx.auth, s2.user.id), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, ot, &u), CB_E_AUTH);
    teardown();
}

// cb_auth_check_password (auth.h): signin's password check on its own, for a login page. It is the
// code signin runs, so the lockout, the dummy bcrypt, the counting and the clearing are the same,
// and it writes no last_sign_in_at and no session.
static void check_password_alone(void) {
    setup();
    cb_session s;
    g_fake_now = 1700000000000LL;
    cb_auth_now = fake_now;
    T_EQ_INT(cb_auth_signup(ctx.auth, "c@foolish.cards", "right-pass-1", "C", &s), CB_OK);
    cb_user_row before, row, after;
    T_EQ_INT(cb_auth_user_row(ctx.auth, s.user.id, &before), CB_OK);
    const int sessions = auth_fakestore_session_rows(ctx.store);

    // Success: the account's row, no session, last_sign_in_at untouched even though the clock moved.
    g_fake_now += 60000;
    memset(&row, 0, sizeof row);
    T_EQ_INT(cb_auth_check_password(ctx.auth, "C@Foolish.Cards", "right-pass-1", &row), CB_OK);
    T_EQ_STR(row.id, s.user.id);
    T_EQ_STR(row.email, "c@foolish.cards");
    T_EQ_STR(row.username, "C");
    T_EQ_INT(auth_fakestore_session_rows(ctx.store), sessions);
    T_EQ_INT(cb_auth_user_row(ctx.auth, s.user.id, &after), CB_OK);
    T_EQ_INT(after.last_sign_in_at, before.last_sign_in_at);
    // cb_auth_signin writes it (the difference between the two).
    cb_session x;
    T_EQ_INT(cb_auth_signin(ctx.auth, "c@foolish.cards", "right-pass-1", &x), CB_OK);
    T_EQ_INT(cb_auth_user_row(ctx.auth, s.user.id, &after), CB_OK);
    T_EQ_INT(after.last_sign_in_at, g_fake_now);
    T_EQ_INT(auth_fakestore_session_rows(ctx.store), sessions + 1);

    // A wrong password, and bad shapes: BAD_LOGIN, the row left alone, the failure counted.
    memset(&row, 0, sizeof row);
    int writes = auth_fakestore_fail_writes(ctx.store);
    T_EQ_INT(cb_auth_check_password(ctx.auth, "c@foolish.cards", "wrong-pass-1", &row), CB_AUTH_E_BAD_LOGIN);
    T_EQ_STR(row.id, "");
    T_EQ_INT(auth_fakestore_fail_writes(ctx.store), writes + 1);
    T_EQ_INT(cb_auth_check_password(ctx.auth, "not an email", "right-pass-1", &row), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_check_password(ctx.auth, "c@foolish.cards", NULL, &row), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(auth_fakestore_fail_writes(ctx.store), writes + 1);
    // A success clears the count: five more failures are free again, the sixth locks.
    T_EQ_INT(cb_auth_check_password(ctx.auth, "c@foolish.cards", "right-pass-1", &row), CB_OK);
    for (int i = 0; i < CB_AUTH_FAIL_FREE; i++) {
        g_fake_now += 1000;
        T_EQ_INT(cb_auth_check_password(ctx.auth, "c@foolish.cards", "wrong-pass-1", &row), CB_AUTH_E_BAD_LOGIN);
    }
    g_fake_now += 1000;
    T_EQ_INT(cb_auth_check_password(ctx.auth, "c@foolish.cards", "right-pass-1", &row), CB_OK);   // five failures: not locked
    for (int i = 0; i < CB_AUTH_FAIL_FREE; i++) {
        g_fake_now += 1000;
        T_EQ_INT(cb_auth_check_password(ctx.auth, "c@foolish.cards", "wrong-pass-1", &row), CB_AUTH_E_BAD_LOGIN);
    }
    // The sixth failure locks: then the right password is refused with no bcrypt and no write.
    g_fake_now += 1000;
    T_EQ_INT(cb_auth_check_password(ctx.auth, "c@foolish.cards", "wrong-pass-1", &row), CB_AUTH_E_BAD_LOGIN);
    writes = auth_fakestore_fail_writes(ctx.store);
    g_fake_now += 1000;
    memset(&row, 0, sizeof row);
    int64_t m0 = cb_mono_ms();
    T_EQ_INT(cb_auth_check_password(ctx.auth, "c@foolish.cards", "right-pass-1", &row), CB_AUTH_E_TOO_MANY);
    T_EQ_INT(cb_auth_check_password(ctx.auth, "c@foolish.cards", "wrong-pass-1", &row), CB_AUTH_E_TOO_MANY);
    T_CHECK(cb_mono_ms() - m0 < 10);
    T_EQ_INT(auth_fakestore_fail_writes(ctx.store), writes);
    T_EQ_STR(row.id, "");
    T_EQ_INT(cb_auth_signin(ctx.auth, "c@foolish.cards", "right-pass-1", &x), CB_AUTH_E_TOO_MANY);   // the lock is signin's too
    // 30 s later it opens, and a success clears the count.
    g_fake_now += CB_AUTH_LOCK_BASE_MS;
    T_EQ_INT(cb_auth_signin(ctx.auth, "c@foolish.cards", "right-pass-1", &x), CB_OK);   // the lock check_password set, read by signin
    for (int i = 0; i < CB_AUTH_FAIL_FREE; i++)
        T_EQ_INT(cb_auth_check_password(ctx.auth, "c@foolish.cards", "wrong-pass-1", &row), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_check_password(ctx.auth, "c@foolish.cards", "right-pass-1", &row), CB_OK);

    // An unknown name costs a bcrypt (the dummy hash), is counted in memory (not in the store) and
    // writes nothing; past the free failures it is locked, as a name with an account is.
    writes = auth_fakestore_fail_writes(ctx.store);
    m0 = cb_mono_ms();
    T_EQ_INT(cb_auth_check_password(ctx.auth, "nobody@foolish.cards", "right-pass-1", &row), CB_AUTH_E_BAD_LOGIN);
    T_CHECK(cb_mono_ms() - m0 >= 10);
    for (int i = 0; i < CB_AUTH_FAIL_FREE; i++)   // the right password above was the first failure
        T_EQ_INT(cb_auth_check_password(ctx.auth, "nobody@foolish.cards", "x", &row), CB_AUTH_E_BAD_LOGIN);
    T_EQ_INT(cb_auth_check_password(ctx.auth, "nobody@foolish.cards", "x", &row), CB_AUTH_E_TOO_MANY);
    T_EQ_INT(auth_fakestore_fail_writes(ctx.store), writes);
    cb_auth_now = cb_now_ms;
    teardown();
}

// ---- the live sessions held in memory (cb_auth_hold_sessions, cbase serve) -----------------

// The fake store's operations with session_get counted, and a write slipped in right after it reads.
static cb_store_ops g_held_ops;
static const cb_store_ops *g_real_ops;
static int g_session_reads;
static cb_user g_revoke_after_read;
static bool g_revoke_armed;
static int counted_session_get(cb_store *st, const char *id, int64_t now, cb_session_row *out) {
    g_session_reads++;
    int rc = g_real_ops->session_get(st, id, now, out);
    if (g_revoke_armed) {   // a logout lands between this check's read and its answer
        g_revoke_armed = false;
        cb_auth_logout(ctx.auth, &g_revoke_after_read, CB_LOGOUT_LOCAL);
    }
    return rc;
}

static bool g_held;
static void setup_maybe_held(void) {
    setup();
    if (!g_held) return;
    cb_auth_hold_sessions(ctx.auth);
    g_real_ops = ctx.store->ops;
    g_held_ops = *g_real_ops;
    g_held_ops.session_get = counted_session_get;
    ctx.store->ops = &g_held_ops;
    g_session_reads = 0;
}

static void a_held_session_reads_nothing_and_ends_at_once(void) {
    g_held = true;
    setup_maybe_held();
    cb_session s, d;
    cb_user u, chk;
    T_EQ_INT(cb_auth_signup(ctx.auth, "h@foolish.cards", "secret-11", "H", &s), CB_OK);
    T_EQ_INT(cb_auth_signin(ctx.auth, "h@foolish.cards", "secret-11", &d), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &u), CB_OK);
    int reads = g_session_reads;
    for (int i = 0; i < 10; i++) T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &chk), CB_OK);
    T_EQ_INT(g_session_reads, reads);   // held: no store read
    // A logout ends it at once; the other device's session goes on.
    T_EQ_INT(cb_auth_verify_token(ctx.auth, d.access_token, &chk), CB_OK);
    T_EQ_INT(cb_auth_logout(ctx.auth, &u, CB_LOGOUT_LOCAL), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &chk), CB_E_AUTH);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, d.access_token, &chk), CB_OK);
    // A logout that lands while a check is reading: the check's "live" is not kept.
    cb_session e;
    T_EQ_INT(cb_auth_signin(ctx.auth, "h@foolish.cards", "secret-11", &e), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, e.access_token, &g_revoke_after_read), CB_OK);   // held now
    cb_auth_forget_sessions(ctx.auth);   // so the next check reads again
    g_revoke_armed = true;
    (void)cb_auth_verify_token(ctx.auth, e.access_token, &chk);   // reads live, then the logout lands
    T_EQ_INT(cb_auth_verify_token(ctx.auth, e.access_token, &chk), CB_E_AUTH);
    // A global sign-out ends the other device's too.
    T_EQ_INT(cb_auth_logout(ctx.auth, &u, CB_LOGOUT_GLOBAL), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, d.access_token, &chk), CB_E_AUTH);
    teardown();
    g_held = false;
}

// Ending one session id looks in that id's bucket alone (live_end), so many held sessions of several
// users spread over the buckets: each sign-out takes out exactly its own, and a global one a user's.
#define MANY_USERS 4
#define MANY_SESSIONS 24
static void a_held_sign_out_of_one_session_leaves_every_other_live(void) {
    g_held = true;
    setup_maybe_held();
    static cb_session ss[MANY_USERS][MANY_SESSIONS];
    char email[48];
    for (int u = 0; u < MANY_USERS; u++) {
        snprintf(email, sizeof email, "many%d@foolish.cards", u);
        T_EQ_INT(cb_auth_signup(ctx.auth, email, "secret-11", "M", &ss[u][0]), CB_OK);
        for (int i = 1; i < MANY_SESSIONS; i++) T_EQ_INT(cb_auth_signin(ctx.auth, email, "secret-11", &ss[u][i]), CB_OK);
    }
    cb_user chk;
    for (int u = 0; u < MANY_USERS; u++)   // every one is held live now
        for (int i = 0; i < MANY_SESSIONS; i++) T_EQ_INT(cb_auth_verify_token(ctx.auth, ss[u][i].access_token, &chk), CB_OK);
    int reads = g_session_reads;
    // Sign out each session of user 0 in turn: it goes, the later ones of user 0 and all of the others stay.
    for (int i = 0; i < MANY_SESSIONS; i++) {
        T_EQ_INT(cb_auth_logout(ctx.auth, &ss[0][i].user, CB_LOGOUT_LOCAL), CB_OK);
        T_EQ_INT(cb_auth_verify_token(ctx.auth, ss[0][i].access_token, &chk), CB_E_AUTH);
        for (int j = i + 1; j < MANY_SESSIONS; j++) T_EQ_INT(cb_auth_verify_token(ctx.auth, ss[0][j].access_token, &chk), CB_OK);
        for (int u = 1; u < MANY_USERS; u++)
            for (int j = 0; j < MANY_SESSIONS; j += 7) T_EQ_INT(cb_auth_verify_token(ctx.auth, ss[u][j].access_token, &chk), CB_OK);
    }
    // The held ones answered from memory: the only store reads were the signed-out ones' re-checks.
    T_EQ_INT(g_session_reads, reads + MANY_SESSIONS);
    // A global sign-out (no id) ends all of user 1's sessions and no one else's.
    T_EQ_INT(cb_auth_logout(ctx.auth, &ss[1][5].user, CB_LOGOUT_GLOBAL), CB_OK);
    for (int i = 0; i < MANY_SESSIONS; i++) T_EQ_INT(cb_auth_verify_token(ctx.auth, ss[1][i].access_token, &chk), CB_E_AUTH);
    for (int u = 2; u < MANY_USERS; u++)
        for (int i = 0; i < MANY_SESSIONS; i++) T_EQ_INT(cb_auth_verify_token(ctx.auth, ss[u][i].access_token, &chk), CB_OK);
    teardown();
    g_held = false;
}

// ---- OAuth sessions (auth.h cb_auth_oauth_*) --------------------------------------------------

#define RES "https://api.example/mcp"
#define CLIENT "c_AAAAAAAAAAAAAAAAAAAAAA"
#define OTHER_CLIENT "c_BBBBBBBBBBBBBBBBBBBBBB"

// A user's row to begin an OAuth session for: signed up first, then read back.
static cb_user_row oauth_user(const char *email, const char *name, cb_session *first_party) {
    T_EQ_INT(cb_auth_signup(ctx.auth, email, "secret-11", name, first_party), CB_OK);
    cb_user_row row;
    T_EQ_INT(cb_auth_user_row(ctx.auth, first_party->user.id, &row), CB_OK);
    return row;
}

static void oauth_begin_issues_a_version_2_token(void) {
    setup();
    g_fake_now = 1700000000000LL;
    cb_auth_now = fake_now;
    cb_session fp, s;
    cb_user_row row = oauth_user("ob@foolish.cards", "OB", &fp);
    g_fake_now += 5000;
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp read", &s), CB_OK);
    T_EQ_INT(strlen(s.refresh_token), 46);
    T_CHECK(strncmp(s.refresh_token, "o1.", 3) == 0);
    T_EQ_STR(s.user.aud, RES);
    T_EQ_STR(s.user.scope, "mcp read");
    T_CHECK(strcmp(s.user.session_id, fp.user.session_id) != 0);   // a session of its own
    cb_user u;
    memset(&u, 0, sizeof u);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s.access_token, &u), CB_OK);
    T_EQ_STR(u.aud, RES);
    T_EQ_STR(u.scope, "mcp read");
    T_EQ_STR(u.session_id, s.user.session_id);
    T_EQ_STR(u.id, fp.user.id);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s.access_token, &u), CB_E_AUTH);   // never a first-party session
    // The grant row, and the session's end (the 180-day cap).
    cb_oauth_grant_row g;
    T_EQ_INT(CB_STORE_CALL(ctx.store, oauth_grant_get, s.user.session_id, g_fake_now, &g), CB_OK);
    T_EQ_STR(g.client_id, CLIENT);
    T_EQ_STR(g.resource, RES);
    T_EQ_STR(g.scope, "mcp read");
    T_EQ_INT(g.created_at, g_fake_now);
    T_EQ_INT(g.expires_at, g_fake_now + CB_AUTH_SESSION_MS);
    cb_session_row sr;
    T_EQ_INT(CB_STORE_CALL(ctx.store, session_get, s.user.session_id, g_fake_now, &sr), CB_OK);
    T_EQ_INT(sr.expires_at, g.expires_at);
    int64_t lo, hi;
    auth_fakestore_token_expires(ctx.store, s.user.session_id, &lo, &hi);
    T_EQ_INT(hi, g.expires_at);   // the refresh token lives as long as the session
    // The account's last sign-in moved to now.
    cb_user_row after;
    T_EQ_INT(cb_auth_user_row(ctx.auth, fp.user.id, &after), CB_OK);
    T_EQ_INT(after.last_sign_in_at, g_fake_now);
    // An empty scope is a grant with no scopes, and its token still has the audience.
    cb_session e;
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "", &e), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, e.access_token, &u), CB_OK);
    T_EQ_STR(u.scope, "");
    // Refused: no client, no resource, no scope text, a client past its row's size.
    cb_session x;
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, "", RES, "mcp", &x), CB_E_INVALID);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, NULL, RES, "mcp", &x), CB_E_INVALID);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, "", "mcp", &x), CB_E_INVALID);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, NULL, "mcp", &x), CB_E_INVALID);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, NULL, &x), CB_E_INVALID);
    char big[300];
    memset(big, 'c', sizeof big - 1);
    big[sizeof big - 1] = 0;
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, big, RES, "mcp", &x), CB_E_INVALID);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, big, "mcp", &x), CB_E_INVALID);   // 299 bytes: no row holds it
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, big, &x), CB_E_INVALID);
    int sessions = auth_fakestore_session_rows(ctx.store);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, big, "mcp", &x), CB_E_INVALID);
    T_EQ_INT(auth_fakestore_session_rows(ctx.store), sessions);   // refused before any session is written
    cb_auth_now = cb_now_ms;
    teardown();
}

static void oauth_refresh_rotates_and_keeps_the_session_end(void) {
    setup();
    g_fake_now = 1700000000000LL;
    cb_auth_now = fake_now;
    cb_session fp, s0, s1, s2;
    cb_user_row row = oauth_user("or@foolish.cards", "OR", &fp);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp read", &s0), CB_OK);
    cb_session_row before;
    T_EQ_INT(CB_STORE_CALL(ctx.store, session_get, s0.user.session_id, g_fake_now, &before), CB_OK);
    g_fake_now += 3600 * 1000LL;
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, NULL, &s1), CB_OK);
    T_CHECK(strcmp(s1.refresh_token, s0.refresh_token) != 0);
    T_CHECK(strncmp(s1.refresh_token, "o1.", 3) == 0);
    T_EQ_INT(strlen(s1.refresh_token), 46);
    T_EQ_STR(s1.user.session_id, s0.user.session_id);
    T_EQ_STR(s1.user.aud, RES);
    T_EQ_STR(s1.user.scope, "mcp read");
    cb_user u;
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s1.access_token, &u), CB_OK);
    T_EQ_STR(u.aud, RES);
    T_EQ_STR(u.scope, "mcp read");
    T_EQ_INT(cb_auth_verify_token(ctx.auth, s1.access_token, &u), CB_E_AUTH);
    // The 180-day cap is carried: the session's end did not move, and neither did the grant's.
    cb_session_row after;
    T_EQ_INT(CB_STORE_CALL(ctx.store, session_get, s0.user.session_id, g_fake_now, &after), CB_OK);
    T_EQ_INT(after.expires_at, before.expires_at);
    cb_oauth_grant_row g;
    T_EQ_INT(CB_STORE_CALL(ctx.store, oauth_grant_get, s0.user.session_id, g_fake_now, &g), CB_OK);
    T_EQ_INT(g.expires_at, before.expires_at);
    int64_t lo, hi;
    auth_fakestore_token_expires(ctx.store, s0.user.session_id, &lo, &hi);
    T_EQ_INT(hi, before.expires_at);
    // The resource, when asked, is the grant's (spelled as stored, no other).
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s1.refresh_token, CLIENT, RES, NULL, &s2), CB_OK);
    // A refresh may narrow the scope: the token has the narrower one ...
    cb_session n1;
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s2.refresh_token, CLIENT, NULL, "read", &n1), CB_OK);
    T_EQ_STR(n1.user.scope, "read");
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, n1.access_token, &u), CB_OK);
    T_EQ_STR(u.scope, "read");
    // ... and the grant stays what it was, so the next refresh with no ask has the grant's scope again.
    cb_session n2, n3;
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, n1.refresh_token, CLIENT, NULL, NULL, &n2), CB_OK);
    T_EQ_STR(n2.user.scope, "mcp read");
    // The same scopes in another order, and a repeated one, are the same set.
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, n2.refresh_token, CLIENT, NULL, "read mcp read", &n3), CB_OK);
    T_EQ_STR(n3.user.scope, "read mcp read");
    cb_auth_now = cb_now_ms;
    teardown();
}

static void oauth_refresh_refusals(void) {
    setup();
    g_fake_now = 1700000000000LL;
    cb_auth_now = fake_now;
    cb_session fp, s0, x;
    cb_user_row row = oauth_user("of@foolish.cards", "OF", &fp);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp read", &s0), CB_OK);
    cb_user u;
    // Widening the scope: refused with its own code. The token is given back (oauth_refusals_give_the_token_back
    // proves it past the grace), the session is not touched, and the same token asks again.
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, "mcp write", &x), CB_AUTH_E_BAD_SCOPE);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s0.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, "mcp read write", &x), CB_AUTH_E_BAD_SCOPE);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, "mc", &x), CB_AUTH_E_BAD_SCOPE);
    // Another resource.
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, "https://api.example/other", NULL, &x), CB_AUTH_E_BAD_RESOURCE);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, "https://API.example/mcp", NULL, &x), CB_AUTH_E_BAD_RESOURCE);
    // Another client: bad refresh, and the session is NOT revoked.
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, OTHER_CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, "", NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, NULL, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s0.access_token, &u), CB_OK);
    // The right client at last, still inside the grace of the first use.
    cb_session ok;
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, NULL, &ok), CB_OK);
    T_EQ_STR(ok.user.session_id, s0.user.session_id);
    // Unknown and malformed tokens.
    char fake[47];
    memcpy(fake, "o1.", 3);
    memset(fake + 3, 'A', 43);
    fake[46] = 0;
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, fake, CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, "o1.", CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, "", CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, NULL, CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    fake[0] = 'O';
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, fake, CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    cb_auth_now = cb_now_ms;
    teardown();
}

// A refusal that comes after the rotation (the client, the resource, the scope) is the ask's fault: the token is
// given back, so past the grace the right caller still refreshes, and the wrong one cannot burn it.
static void oauth_refusals_give_the_token_back(void) {
    setup();
    g_fake_now = 1700000000000LL;
    cb_auth_now = fake_now;
    cb_session fp, s0, x;
    cb_user_row row = oauth_user("og@foolish.cards", "OG", &fp);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp read", &s0), CB_OK);
    cb_user u;
    int revoked = -1;
    // Each refusal, then far past the grace (a spent token would now be reuse), the token unspent every time.
    for (int round = 0; round < 3; round++) {
        g_fake_now += CB_AUTH_REUSE_GRACE_MS * 3;
        if (round == 0) T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, OTHER_CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
        if (round == 1) T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, "https://api.example/other", NULL, &x), CB_AUTH_E_BAD_RESOURCE);
        if (round == 2) T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, "mcp write", &x), CB_AUTH_E_BAD_SCOPE);
        T_EQ_INT(auth_fakestore_session_tokens(ctx.store, s0.user.session_id, &revoked), 1);   // the row stands
        T_EQ_INT(revoked, 0);                                                                  // and is not spent
        T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s0.access_token, &u), CB_OK);            // the session was never touched
    }
    // The right caller, long past the grace: a new pair, not a reuse.
    cb_session ok, next;
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, NULL, &ok), CB_OK);
    T_EQ_STR(ok.user.session_id, s0.user.session_id);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, ok.access_token, &u), CB_OK);
    // That one is spent now, as a refresh spends it: a retry inside the grace is answered, one past it is reuse.
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, NULL, &next), CB_OK);
    g_fake_now += CB_AUTH_REUSE_GRACE_MS + 1;
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, NULL, &x), CB_AUTH_E_REFRESH_USED);
    // A refusal on an already spent token (a retry inside the grace) gives nothing back, and spends nothing more.
    cb_session t0, t1;
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &t0), CB_OK);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, t0.refresh_token, CLIENT, NULL, NULL, &t1), CB_OK);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, t0.refresh_token, OTHER_CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);   // the same ms
    g_fake_now += CB_AUTH_REUSE_GRACE_MS + 1;   // past the grace of the FIRST use: the token must still read as spent
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, t0.refresh_token, CLIENT, NULL, NULL, &x), CB_AUTH_E_REFRESH_USED);
    cb_auth_now = cb_now_ms;
    teardown();
}

static void the_two_kinds_of_refresh_token_never_cross(void) {
    setup();
    cb_session fp, s, x;
    cb_user_row row = oauth_user("ok@foolish.cards", "OK", &fp);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &s), CB_OK);
    // The first-party entry refuses an "o1." token before it reads any row.
    int takes = auth_fakestore_takes(ctx.store);
    T_EQ_INT(cb_auth_refresh(ctx.auth, s.refresh_token, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(auth_fakestore_takes(ctx.store), takes);
    // The token is still good at the OAuth entry (nothing was taken), and the first-party token is
    // refused by the OAuth entry, also before any row is read.
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, fp.refresh_token, CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(auth_fakestore_takes(ctx.store), takes);
    T_EQ_INT(cb_auth_refresh(ctx.auth, fp.refresh_token, &x), CB_OK);   // the first-party token was not spent
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s.refresh_token, CLIENT, NULL, NULL, &x), CB_OK);
    // A token of the right length without the exact prefix is read from no row either.
    char odd[47];
    memcpy(odd, "O1.", 3);
    memset(odd + 3, 'A', 43);
    odd[46] = 0;
    takes = auth_fakestore_takes(ctx.store);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, odd, CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    memcpy(odd, "o2.", 3);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, odd, CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(cb_auth_refresh(ctx.auth, odd, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(auth_fakestore_takes(ctx.store), takes);
    // The prefix stripped off is a first-party-shaped token whose hash is no row's.
    T_EQ_INT(cb_auth_refresh(ctx.auth, x.refresh_token + 3, &fp), CB_AUTH_E_BAD_REFRESH);
    // An "o1." token of a session that has no grant is nothing: see the missing-grant case.
    teardown();
}

static void oauth_reuse_past_the_grace_revokes_the_session(void) {
    setup();
    g_fake_now = 1700000000000LL;
    cb_auth_now = fake_now;
    cb_session fp, s0, s1, s2, x;
    cb_user_row row = oauth_user("ou@foolish.cards", "OU", &fp);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &s0), CB_OK);
    g_fake_now += 1000;
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, NULL, &s1), CB_OK);
    // Inside the grace, a retry of the first token is answered with a sibling pair.
    g_fake_now += CB_AUTH_REUSE_GRACE_MS;
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, NULL, &s2), CB_OK);
    cb_user u;
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s1.access_token, &u), CB_OK);
    // One ms past it, the spent token is reuse: the session ends, its access tokens stop verifying at
    // once, and its newest refresh token is refused.
    g_fake_now += 1;
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, NULL, &x), CB_AUTH_E_REFRESH_USED);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s1.access_token, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s2.access_token, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s0.access_token, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s2.refresh_token, CLIENT, NULL, NULL, &x), CB_AUTH_E_REFRESH_USED);
    // The account's first-party session is its own: untouched.
    T_EQ_INT(cb_auth_verify_token(ctx.auth, fp.access_token, &u), CB_OK);
    // Reuse is judged before the client: a spent token from the wrong client is reuse all the same.
    cb_session t0, t1;
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &t0), CB_OK);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, t0.refresh_token, CLIENT, NULL, NULL, &t1), CB_OK);
    g_fake_now += CB_AUTH_REUSE_GRACE_MS + 1;
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, t0.refresh_token, OTHER_CLIENT, NULL, NULL, &x), CB_AUTH_E_REFRESH_USED);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, t1.access_token, &u), CB_E_AUTH);
    cb_auth_now = cb_now_ms;
    teardown();
}

static void oauth_refresh_without_a_grant_revokes(void) {
    setup();
    cb_session fp, s0, x;
    cb_user_row row = oauth_user("og@foolish.cards", "OG", &fp);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &s0), CB_OK);
    cb_user u;
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s0.access_token, &u), CB_OK);
    auth_fakestore_drop_grant(ctx.store, s0.user.session_id);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, NULL, &x), CB_AUTH_E_BAD_REFRESH);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s0.access_token, &u), CB_E_AUTH);   // the session went with it
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s0.refresh_token, CLIENT, NULL, NULL, &x), CB_AUTH_E_REFRESH_USED);
    teardown();
}

static void oauth_sessions_end_as_every_session_does(void) {
    setup();
    g_fake_now = 1700000000000LL;
    cb_auth_now = fake_now;
    cb_session fp, other, s, x;
    cb_user_row row = oauth_user("oe@foolish.cards", "OE", &fp);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &s), CB_OK);
    cb_user u;
    // A password change elsewhere ends every other session, the OAuth one among them.
    T_EQ_INT(cb_auth_change_password(ctx.auth, &fp.user, "secret-11", "secret-22"), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s.access_token, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, s.refresh_token, CLIENT, NULL, NULL, &x), CB_AUTH_E_REFRESH_USED);
    // A global sign-out too.
    cb_user_row row2;
    T_EQ_INT(cb_auth_user_row(ctx.auth, fp.user.id, &row2), CB_OK);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row2, CLIENT, RES, "mcp", &s), CB_OK);
    T_EQ_INT(cb_auth_signin(ctx.auth, "oe@foolish.cards", "secret-22", &other), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_logout(ctx.auth, &other.user, CB_LOGOUT_GLOBAL), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, s.access_token, &u), CB_E_AUTH);
    // The session's end: refreshed every day, the OAuth session still ends at 180 days.
    cb_user_row row3;
    T_EQ_INT(cb_auth_user_row(ctx.auth, fp.user.id, &row3), CB_OK);
    cb_session a, b;
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row3, CLIENT, RES, "mcp", &a), CB_OK);
    const int64_t began = g_fake_now;
    while (g_fake_now + 24 * 3600 * 1000LL < began + CB_AUTH_SESSION_MS) {
        g_fake_now += 24 * 3600 * 1000LL;
        T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, a.refresh_token, CLIENT, NULL, NULL, &b), CB_OK);
        a = b;
    }
    g_fake_now = began + CB_AUTH_SESSION_MS;
    int rc = cb_auth_oauth_refresh(ctx.auth, a.refresh_token, CLIENT, NULL, NULL, &x);
    T_CHECK(rc == CB_AUTH_E_BAD_REFRESH || rc == CB_AUTH_E_REFRESH_USED);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, a.access_token, &u), CB_E_AUTH);
    cb_auth_now = cb_now_ms;
    teardown();
}

static void oauth_revocation(void) {
    g_held = true;
    setup_maybe_held();
    cb_session fp, a, b, c, x;
    cb_user_row row = oauth_user("orv@foolish.cards", "ORV", &fp);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &a), CB_OK);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &b), CB_OK);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &c), CB_OK);
    cb_user u;
    // Held sessions (serve): the checks read nothing, and a revocation takes the session out at once.
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, a.access_token, &u), CB_OK);
    int reads = g_session_reads;
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, a.access_token, &u), CB_OK);
    T_EQ_INT(g_session_reads, reads);
    T_EQ_INT(cb_auth_oauth_revoke_session(ctx.auth, a.user.session_id, fp.user.id), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, a.access_token, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, a.refresh_token, CLIENT, NULL, NULL, &x), CB_AUTH_E_REFRESH_USED);
    // By an access token: its session ends; the others and the first-party one stand.
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, b.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, b.access_token, NULL), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, b.access_token, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, b.refresh_token, CLIENT, NULL, NULL, &x), CB_AUTH_E_REFRESH_USED);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, c.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, fp.access_token, &u), CB_OK);
    // By a refresh token: its session ends, access token and all.
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, c.refresh_token, NULL), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, c.access_token, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_oauth_refresh(ctx.auth, c.refresh_token, CLIENT, NULL, NULL, &x), CB_AUTH_E_REFRESH_USED);
    // Anything else is a success that revokes nothing (RFC 7009): a first-party access token, a first-party
    // refresh token, an unknown "o1." token, garbage, an access token already revoked, NULL and "".
    cb_session d;
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &d), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, fp.access_token, NULL), CB_OK);
    T_EQ_INT(cb_auth_verify_token(ctx.auth, fp.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, fp.refresh_token, NULL), CB_OK);
    T_EQ_INT(cb_auth_refresh(ctx.auth, fp.refresh_token, &x), CB_OK);   // not spent, not revoked
    char fake[47];
    memcpy(fake, "o1.", 3);
    memset(fake + 3, 'B', 43);
    fake[46] = 0;
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, fake, NULL), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, "garbage", NULL), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, b.access_token, NULL), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, NULL, NULL), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, "", NULL), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, d.access_token, &u), CB_OK);   // d stood through all of it
    // With the client given, another client's tokens are none of its to revoke: nothing ends, and a refresh token
    // looked at to find out is given back, not spent. The right client ends the session by either token.
    cb_session e, e2;
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &e), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, e.access_token, OTHER_CLIENT), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, e.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, e.refresh_token, OTHER_CLIENT), CB_OK);
    int spent = -1;
    T_EQ_INT(auth_fakestore_session_tokens(ctx.store, e.user.session_id, &spent), 1);
    T_EQ_INT(spent, 0);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, e.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, e.access_token, CLIENT), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, e.access_token, &u), CB_E_AUTH);
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &e2), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, e2.refresh_token, CLIENT), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, e2.access_token, &u), CB_E_AUTH);
    // A session whose grant is gone belongs to no client: only the unconditioned revoke (NULL) ends it.
    cb_session g;
    T_EQ_INT(cb_auth_oauth_begin(ctx.auth, &row, CLIENT, RES, "mcp", &g), CB_OK);
    auth_fakestore_drop_grant(ctx.store, g.user.session_id);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, g.access_token, CLIENT), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, g.access_token, &u), CB_OK);
    T_EQ_INT(cb_auth_oauth_revoke_token(ctx.auth, g.access_token, NULL), CB_OK);
    T_EQ_INT(cb_auth_verify_oauth_token(ctx.auth, g.access_token, &u), CB_E_AUTH);
    // A revoked session's id and a user, as the revoke by id takes them: NULLs are refused.
    T_EQ_INT(cb_auth_oauth_revoke_session(ctx.auth, NULL, fp.user.id), CB_E_INVALID);
    T_EQ_INT(cb_auth_oauth_revoke_session(ctx.auth, d.user.session_id, NULL), CB_E_INVALID);
    teardown();
    g_held = false;
}

int main(void) {
    T_RUN(signup_then_signin);
    T_RUN(signup_refusals);
    T_RUN(signin_lockout);
    T_RUN(signin_lockout_same_for_unknown_names);
    T_RUN(signin_unknown_name_window);
    T_RUN(signin_unknown_table_is_bounded);
    T_RUN(signin_unknown_names_do_not_share_a_slot);
    T_RUN(check_password_alone);
    T_RUN(refresh_rotates_and_reuse_revokes);
    T_RUN(logout_password_delete);
    T_RUN(a_held_session_reads_nothing_and_ends_at_once);
    T_RUN(a_held_sign_out_of_one_session_leaves_every_other_live);
    g_held = true;   // the revocation tests again, with the sessions held in memory
    T_RUN(logout_password_delete);
    T_RUN(password_change_needs_the_current_one_and_ends_the_rest);
    g_held = false;
    T_RUN(password_change_needs_the_current_one_and_ends_the_rest);
    T_RUN(sessions_and_tokens_expire);
    T_RUN(a_session_from_before_sessions);
    T_RUN(verify_bearer_and_expiry);
    T_RUN(audience_rule);
    T_RUN(oauth_begin_issues_a_version_2_token);
    T_RUN(oauth_refresh_rotates_and_keeps_the_session_end);
    T_RUN(oauth_refresh_refusals);
    T_RUN(oauth_refusals_give_the_token_back);
    T_RUN(the_two_kinds_of_refresh_token_never_cross);
    T_RUN(oauth_reuse_past_the_grace_revokes_the_session);
    T_RUN(oauth_refresh_without_a_grant_revokes);
    T_RUN(oauth_sessions_end_as_every_session_does);
    T_RUN(oauth_revocation);
    return T_DONE();
}
