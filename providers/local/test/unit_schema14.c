// unit_schema14.c - sign-up invites, the account cap, recovery codes and the operator's reset mark (schema 14)
// on the SQL store: a database made at schema 13 opens and upgrades (its rows kept, the tables made), and the
// entries keep store.h's rules. An invite is taken once, in the account's own transaction, and not past its
// time; a wrong invite is refused before the name is looked at, and a taken name gives the invite back. The cap
// counts in the insert's transaction, so creations racing at it make no more than it. A recovery code is taken
// once; a recovery and a reset end every session; a reset deletes the passkeys and the codes and marks the
// account, and a recovery clears the mark. All of it goes with the account.
#include "t.h"
#include "lib_proc.h"
#include "lib_platform_store.h"

#include "store/store.h"
#include "util/err.h"

#include <pthread.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char g_db[512];

// A database named for the test, in a fresh directory of its own (tp_tempdir: removed at exit).
static void use_db(const char *name) {
    char dir[400];
    T_EQ_INT(tp_tempdir(dir, sizeof dir), 0);
    snprintf(g_db, sizeof g_db, "%s/%s.sqlite", dir, name);
}

static bool one_cell(int n, const char *const *names, const char *const *values, void *ud) {
    (void)names;
    if (n > 0) snprintf(ud, 64, "%s", values[0] ? values[0] : "");
    return false;
}

static long scalar(cb_store *s, const char *sql) {
    char v[64] = "-1";
    T_CHECK(CB_STORE_CALL(s, admin_query, sql, false, one_cell, v) >= 0);
    return atol(v);
}

#define ALICE "11111111-2222-4333-8444-555555555555"
#define BOB   "22222222-3333-4444-8555-666666666666"
#define CAROL "33333333-4444-4555-8666-777777777777"
#define HASH1 "$2b$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234"
#define HASH2 "$2b$10$zyxwvutsrqponmlkjihgfeabcdefghijklmnopqrstuvwxyz01234"

static void row(cb_user_row *u, const char *id, const char *email) {
    memset(u, 0, sizeof *u);
    snprintf(u->id, sizeof u->id, "%s", id);
    snprintf(u->email, sizeof u->email, "%s", email);
    snprintf(u->password_hash, sizeof u->password_hash, "%s", HASH1);
    u->created_at = 5;
}

static void user(cb_store *s, const char *id, const char *email) {
    cb_user_row u;
    row(&u, id, email);
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_OK);
}

static void hash_of(uint8_t h[CB_SECRET_HASH], uint8_t seed) { memset(h, seed, CB_SECRET_HASH); }

static int64_t invites_left(cb_store *s, int64_t now) {
    int64_t n = -1;
    T_EQ_INT(CB_STORE_CALL(s, invites_count, now, &n), CB_OK);
    return n;
}

static int64_t codes_left(cb_store *s, const char *id) {
    int64_t n = -1;
    T_EQ_INT(CB_STORE_CALL(s, recovery_codes_count, id, &n), CB_OK);
    return n;
}

static void a_schema_13_database_upgrades(void) {
    use_db("schema14-up");
    cb_store *s = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    user(s, ALICE, "alice@x.example");
    cb_store_close(s);
    sqlite3 *raw = NULL;
    T_EQ_INT(sqlite3_open(g_db, &raw), SQLITE_OK);
    T_EQ_INT(sqlite3_exec(raw, "DROP TABLE invites; DROP TABLE recovery_codes; DROP TABLE password_resets; PRAGMA user_version = 13;",
                          NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(raw);
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM sqlite_schema WHERE name IN ('invites', 'recovery_codes', 'password_resets')"), 3);
    T_EQ_INT(scalar(s, "SELECT user_version FROM pragma_user_version"), 14);
    cb_user_row g;
    T_EQ_INT(CB_STORE_CALL(s, user_get, ALICE, &g), CB_OK);
    T_EQ_STR(g.email, "alice@x.example");
    uint8_t h[CB_SECRET_HASH];
    hash_of(h, 1);
    T_EQ_INT(CB_STORE_CALL(s, recovery_codes_set, ALICE, (const uint8_t (*)[CB_SECRET_HASH])h, 1, 9), CB_OK);
    T_EQ_INT((int)codes_left(s, ALICE), 1);
    cb_store_close(s);
    char copy[600];
    T_CHECK(cb_store_local_pre_upgrade_path(g_db, copy, sizeof copy));
    T_CHECK(access(copy, F_OK) == 0);
}

static void invites_are_taken_once_in_the_accounts_transaction(void) {
    use_db("schema14-inv");
    cb_store *s = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    uint8_t a[CB_SECRET_HASH], b[CB_SECRET_HASH], c[CB_SECRET_HASH];
    hash_of(a, 0xa1);
    hash_of(b, 0xb2);
    hash_of(c, 0xc3);
    T_EQ_INT(CB_STORE_CALL(s, invite_put, a, 1000, 50000), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, invite_put, a, 1000, 50000), CB_E_CONFLICT);   // fresh
    T_EQ_INT(CB_STORE_CALL(s, invite_put, b, 1000, 3000), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, invite_put, c, 1000, 1000), CB_E_INVALID);    // ends where it begins
    T_EQ_INT(CB_STORE_CALL(s, invite_put, c, 0, 1000), CB_E_INVALID);
    T_EQ_INT((int)invites_left(s, 2000), 2);
    T_EQ_INT((int)invites_left(s, 3000), 1);   // b ends at 3000

    cb_user_row u;
    cb_signup_extra x = { .invite = a, .now = 2000 };
    row(&u, ALICE, "alice@x.example");
    T_EQ_INT(CB_STORE_CALL(s, user_create_with, &u, NULL, &x), CB_OK);
    T_EQ_INT((int)invites_left(s, 2000), 1);
    // Used: refused, nothing written.
    row(&u, BOB, "bob@x.example");
    T_EQ_INT(CB_STORE_CALL(s, user_create_with, &u, NULL, &x), CB_E_FORBIDDEN);
    T_EQ_INT(CB_STORE_CALL(s, user_get, BOB, &u), CB_E_NOT_FOUND);
    // Past its time: refused, and not taken.
    row(&u, BOB, "bob@x.example");
    x.invite = b;
    x.now = 3000;
    T_EQ_INT(CB_STORE_CALL(s, user_create_with, &u, NULL, &x), CB_E_FORBIDDEN);
    // Unknown: refused.
    x.invite = c;
    x.now = 2000;
    T_EQ_INT(CB_STORE_CALL(s, user_create_with, &u, NULL, &x), CB_E_FORBIDDEN);
    // A wrong invite at a taken name says nothing of the name: refused for the invite.
    row(&u, BOB, "alice@x.example");
    T_EQ_INT(CB_STORE_CALL(s, user_create_with, &u, NULL, &x), CB_E_FORBIDDEN);
    // A right invite at a taken name: the name is taken, and the invite is still there, unspent.
    x.invite = b;
    T_EQ_INT(CB_STORE_CALL(s, user_create_with, &u, NULL, &x), CB_E_CONFLICT);
    T_EQ_INT((int)invites_left(s, 2000), 1);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM invites WHERE used_at != 0"), 1);
    // With an identity, in the same transaction.
    cb_identity_row r;
    memset(&r, 0, sizeof r);
    r.idp = 1;
    snprintf(r.subject, sizeof r.subject, "apple-sub");
    snprintf(r.user_id, sizeof r.user_id, "%s", BOB);
    row(&u, BOB, "bob@x.example");
    u.password_hash[0] = 0;
    T_EQ_INT(CB_STORE_CALL(s, user_create_with, &u, &r, &x), CB_OK);
    T_EQ_INT((int)invites_left(s, 2000), 0);
    cb_identity_row got;
    T_EQ_INT(CB_STORE_CALL(s, identity_get, 1, "apple-sub", &got), CB_OK);
    T_EQ_STR(got.user_id, BOB);
    // The sweep: a put past an invite's end removes it, used or not.
    T_EQ_INT(scalar(s, "SELECT count(*) FROM invites"), 2);
    T_EQ_INT(CB_STORE_CALL(s, invite_put, c, 60000, 90000), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM invites"), 1);
    // No invite asked: user_create_with is user_create.
    row(&u, CAROL, "carol@x.example");
    T_EQ_INT(CB_STORE_CALL(s, user_create_with, &u, NULL, NULL), CB_OK);
    cb_store_close(s);
}

// Creations racing on one invite, or at the cap: how many of them made their account.
#define RACERS 8
typedef struct {
    cb_store       *s;
    int             i;
    const uint8_t  *invite;
    int             rc;
} racer;

static void *race_one(void *ud) {
    racer *r = ud;
    cb_user_row u;
    char id[40], email[64];
    snprintf(id, sizeof id, "4444444%d-5555-4666-8777-888888888888", r->i);
    snprintf(email, sizeof email, "racer%d@x.example", r->i);
    row(&u, id, email);
    cb_signup_extra x = { .invite = r->invite, .now = 2000 };
    r->rc = CB_STORE_CALL(r->s, user_create_with, &u, NULL, r->invite ? &x : NULL);
    return NULL;
}

static int race(cb_store *s, const uint8_t *invite, int want_refusal) {
    pthread_t t[RACERS];
    racer r[RACERS];
    for (int i = 0; i < RACERS; i++) {
        r[i] = (racer){ s, i, invite, -999 };
        T_EQ_INT(pthread_create(&t[i], NULL, race_one, &r[i]), 0);
    }
    int made = 0;
    for (int i = 0; i < RACERS; i++) {
        pthread_join(t[i], NULL);
        if (r[i].rc == CB_OK) made++;
        else T_EQ_INT(r[i].rc, want_refusal);
    }
    return made;
}

static void one_invite_makes_one_account_however_many_race(void) {
    use_db("schema14-inv-race");
    cb_store *s = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    uint8_t a[CB_SECRET_HASH];
    hash_of(a, 0x5a);
    T_EQ_INT(CB_STORE_CALL(s, invite_put, a, 1000, 50000), CB_OK);
    T_EQ_INT(race(s, a, CB_E_FORBIDDEN), 1);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM users"), 1);
    cb_store_close(s);
}

static void the_cap_holds_for_every_creation(void) {
    use_db("schema14-cap");
    cb_store *s = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    s->max_accounts = 2;
    user(s, ALICE, "alice@x.example");
    user(s, BOB, "bob@x.example");
    cb_user_row u;
    row(&u, CAROL, "carol@x.example");
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_E_FULL);
    cb_identity_row r;
    memset(&r, 0, sizeof r);
    r.idp = 1;
    snprintf(r.subject, sizeof r.subject, "carol-sub");
    snprintf(r.user_id, sizeof r.user_id, "%s", CAROL);
    T_EQ_INT(CB_STORE_CALL(s, user_create_identity, &u, &r), CB_E_FULL);
    T_EQ_INT(CB_STORE_CALL(s, user_create_with, &u, NULL, NULL), CB_E_FULL);
    T_EQ_INT(CB_STORE_CALL(s, identity_get, 1, "carol-sub", &r), CB_E_NOT_FOUND);   // nothing written
    // An invite is not spent on a refusal for the cap.
    uint8_t a[CB_SECRET_HASH];
    hash_of(a, 0x77);
    T_EQ_INT(CB_STORE_CALL(s, invite_put, a, 1000, 50000), CB_OK);
    cb_signup_extra x = { .invite = a, .now = 2000 };
    T_EQ_INT(CB_STORE_CALL(s, user_create_with, &u, NULL, &x), CB_E_FULL);
    T_EQ_INT((int)invites_left(s, 2000), 1);
    // An operator's restore is not a sign-up.
    T_EQ_INT(CB_STORE_CALL(s, user_import, &u), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM users"), 3);
    // A deleted account frees its place.
    T_EQ_INT(CB_STORE_CALL(s, user_delete, CAROL), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_delete, BOB), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_OK);
    // Off: any number.
    s->max_accounts = 0;
    row(&u, BOB, "bob@x.example");
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM users"), 3);
    cb_store_close(s);
}

static void creations_racing_at_the_cap_make_no_more_than_it(void) {
    use_db("schema14-cap-race");
    cb_store *s = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    s->max_accounts = 3;
    T_EQ_INT(race(s, NULL, CB_E_FULL), 3);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM users"), 3);
    cb_store_close(s);
}

static void recovery_codes_are_taken_once_and_end_every_session(void) {
    use_db("schema14-rc");
    cb_store *s = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    uint8_t h[10][CB_SECRET_HASH];
    for (int i = 0; i < 10; i++) hash_of(h[i], (uint8_t)(0x10 + i));
    cb_user_row u, g;
    row(&u, ALICE, "alice@x.example");
    cb_signup_extra x = { .codes = (const uint8_t (*)[CB_SECRET_HASH])h, .n_codes = 10 };
    T_EQ_INT(CB_STORE_CALL(s, user_create_with, &u, NULL, &x), CB_OK);
    user(s, BOB, "bob@x.example");
    T_EQ_INT((int)codes_left(s, ALICE), 10);
    T_EQ_INT((int)codes_left(s, BOB), 0);
    T_EQ_INT(CB_STORE_CALL(s, user_set_password, ALICE, HASH1, BOB), CB_OK);   // a kept session, to see it go
    // A code of another account is none of this one's.
    T_EQ_INT(CB_STORE_CALL(s, user_recover, BOB, h[3], HASH2), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, user_get, BOB, &g), CB_OK);
    T_EQ_STR(g.password_hash, HASH1);
    // Taken: the password set, every session over, none kept.
    T_EQ_INT(CB_STORE_CALL(s, user_get, ALICE, &g), CB_OK);
    const int64_t gen = g.session_gen;
    T_EQ_INT(CB_STORE_CALL(s, user_recover, ALICE, h[3], HASH2), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_get, ALICE, &g), CB_OK);
    T_EQ_STR(g.password_hash, HASH2);
    T_EQ_INT((int)g.session_gen, (int)gen + 1);
    T_EQ_STR(g.kept_session, "");
    T_EQ_INT((int)codes_left(s, ALICE), 9);
    // Once.
    T_EQ_INT(CB_STORE_CALL(s, user_recover, ALICE, h[3], HASH1), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, user_get, ALICE, &g), CB_OK);
    T_EQ_STR(g.password_hash, HASH2);
    T_EQ_INT((int)g.session_gen, (int)gen + 1);
    // A new set replaces the old one.
    uint8_t n2[2][CB_SECRET_HASH];
    hash_of(n2[0], 0x91);
    hash_of(n2[1], 0x92);
    T_EQ_INT(CB_STORE_CALL(s, recovery_codes_set, ALICE, (const uint8_t (*)[CB_SECRET_HASH])n2, 2, 77), CB_OK);
    T_EQ_INT((int)codes_left(s, ALICE), 2);
    T_EQ_INT(CB_STORE_CALL(s, user_recover, ALICE, h[4], HASH1), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, user_recover, ALICE, n2[1], HASH1), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, recovery_codes_set, CAROL, (const uint8_t (*)[CB_SECRET_HASH])n2, 2, 77), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, user_recover, CAROL, NULL, HASH1), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, user_recover, ALICE, NULL, ""), CB_E_INVALID);
    // They go with the account.
    T_EQ_INT(CB_STORE_CALL(s, user_delete, ALICE), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM recovery_codes"), 0);
    cb_store_close(s);
}

static void a_reset_removes_passkeys_and_codes_and_marks_the_account(void) {
    use_db("schema14-reset");
    cb_store *s = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    user(s, ALICE, "alice@x.example");
    user(s, BOB, "bob@x.example");
    cb_passkey_row p;
    memset(&p, 0, sizeof p);
    memset(p.cred_id, 7, 40);
    p.cred_id_len = 40;
    snprintf(p.user_id, sizeof p.user_id, "%s", ALICE);
    memset(p.public_key, 9, 77);
    p.public_key_len = 77;
    p.alg = -7;
    snprintf(p.fmt, sizeof p.fmt, "none");
    p.created_at = 100;
    T_EQ_INT(CB_STORE_CALL(s, passkey_put, &p), CB_OK);
    p.cred_id[0] = 8;
    snprintf(p.user_id, sizeof p.user_id, "%s", BOB);
    T_EQ_INT(CB_STORE_CALL(s, passkey_put, &p), CB_OK);
    uint8_t h[CB_SECRET_HASH];
    hash_of(h, 0x33);
    T_EQ_INT(CB_STORE_CALL(s, recovery_codes_set, ALICE, (const uint8_t (*)[CB_SECRET_HASH])h, 1, 9), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_must_reset, ALICE), 0);
    cb_user_row g;
    T_EQ_INT(CB_STORE_CALL(s, user_get, ALICE, &g), CB_OK);
    const int64_t gen = g.session_gen;
    T_EQ_INT(CB_STORE_CALL(s, user_reset, ALICE, HASH2, 500), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_get, ALICE, &g), CB_OK);
    T_EQ_STR(g.password_hash, HASH2);
    T_EQ_INT((int)g.session_gen, (int)gen + 1);
    int64_t n = -1;
    T_EQ_INT(CB_STORE_CALL(s, passkey_count, ALICE, &n), CB_OK);
    T_EQ_INT((int)n, 0);
    T_EQ_INT(CB_STORE_CALL(s, passkey_count, BOB, &n), CB_OK);   // another account's stay
    T_EQ_INT((int)n, 1);
    T_EQ_INT((int)codes_left(s, ALICE), 0);
    T_EQ_INT(CB_STORE_CALL(s, user_must_reset, ALICE), 1);
    T_EQ_INT(CB_STORE_CALL(s, user_must_reset, BOB), 0);
    T_EQ_INT(CB_STORE_CALL(s, user_reset, CAROL, HASH2, 500), CB_E_NOT_FOUND);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM password_resets"), 1);
    // A recovery with no code (the new password after the one-time one) clears the mark and ends every session.
    T_EQ_INT(CB_STORE_CALL(s, user_recover, ALICE, NULL, HASH1), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_must_reset, ALICE), 0);
    T_EQ_INT(CB_STORE_CALL(s, user_get, ALICE, &g), CB_OK);
    T_EQ_STR(g.password_hash, HASH1);
    T_EQ_INT((int)g.session_gen, (int)gen + 2);
    // A password change (a session from a linked identity, and the one-time password as the current one) clears
    // the mark too, so the next sign-in with the new password asks for no other.
    T_EQ_INT(CB_STORE_CALL(s, user_reset, ALICE, HASH2, 550), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_must_reset, ALICE), 1);
    T_EQ_INT(CB_STORE_CALL(s, user_set_password, ALICE, HASH1, NULL), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_must_reset, ALICE), 0);
    // The mark goes with the account.
    T_EQ_INT(CB_STORE_CALL(s, user_reset, ALICE, HASH2, 600), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, user_delete, ALICE), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM password_resets"), 0);
    cb_store_close(s);
}

int main(void) {
    T_RUN(a_schema_13_database_upgrades);
    T_RUN(invites_are_taken_once_in_the_accounts_transaction);
    T_RUN(one_invite_makes_one_account_however_many_race);
    T_RUN(the_cap_holds_for_every_creation);
    T_RUN(creations_racing_at_the_cap_make_no_more_than_it);
    T_RUN(recovery_codes_are_taken_once_and_end_every_session);
    T_RUN(a_reset_removes_passkeys_and_codes_and_marks_the_account);
    return T_DONE();
}
