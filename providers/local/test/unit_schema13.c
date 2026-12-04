// unit_schema13.c - the passkeys' tables (schema 13) on the SQL store: a database made at schema 12 opens and
// upgrades (its rows kept, the tables made), and the six passkey entries keep store.h's rules: a challenge is taken
// once and is gone past its time (swept at the next put past it), a credential id is registered once, the counter
// moves by compare and set, an account's passkeys are counted and go with the account.
#include "t.h"
#include "lib_platform_store.h"

#include "store/store.h"
#include "util/err.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char g_db[512];

static void wipe(void) {
    const char *sfx[] = { "", "-wal", "-shm", ".pre-schema13", ".pre-schema13.tmp" };
    for (int i = 0; i < 5; i++) {
        char p[600];
        snprintf(p, sizeof p, "%s%s", g_db, sfx[i]);
        unlink(p);
    }
}

static void use_db(const char *name) {
    const char *tmp = getenv("TMPDIR");
    snprintf(g_db, sizeof g_db, "%s/cbase-%s-%d.sqlite", tmp && *tmp ? tmp : "/tmp", name, (int)getpid());
    wipe();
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

static void user(cb_store *s, const char *id, const char *email) {
    cb_user_row u;
    memset(&u, 0, sizeof u);
    snprintf(u.id, sizeof u.id, "%s", id);
    snprintf(u.email, sizeof u.email, "%s", email);
    snprintf(u.password_hash, sizeof u.password_hash, "$2b$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234");
    u.created_at = 5;
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_OK);
}

static void challenge(cb_passkey_challenge_row *c, uint8_t seed, int kind, const char *user_id, int64_t created, int64_t expires) {
    memset(c, 0, sizeof *c);
    memset(c->challenge_hash, seed, sizeof c->challenge_hash);
    memset(c->bind, seed + 1, sizeof c->bind);
    c->kind = kind;
    if (user_id) snprintf(c->user_id, sizeof c->user_id, "%s", user_id);
    c->created_at = created;
    c->expires_at = expires;
}

static void passkey(cb_passkey_row *p, uint8_t seed, const char *user_id) {
    memset(p, 0, sizeof *p);
    memset(p->cred_id, seed, 40);
    p->cred_id_len = 40;
    snprintf(p->user_id, sizeof p->user_id, "%s", user_id);
    for (int i = 0; i < 77; i++) p->public_key[i] = (uint8_t)(seed + i);
    p->public_key_len = 77;
    p->alg = -7;
    p->sign_count = 3;
    p->backup_eligible = true;
    snprintf(p->fmt, sizeof p->fmt, "none");
    p->created_at = 100;
}

static void a_schema_12_database_upgrades(void) {
    use_db("schema13-up");
    cb_store *s = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    user(s, ALICE, "alice@x.example");
    cb_store_close(s);
    sqlite3 *raw = NULL;
    T_EQ_INT(sqlite3_open(g_db, &raw), SQLITE_OK);
    T_EQ_INT(sqlite3_exec(raw, "DROP TABLE passkeys; DROP TABLE passkey_challenges; PRAGMA user_version = 12;", NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(raw);
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM sqlite_schema WHERE name IN ('passkeys', 'passkey_challenges')"), 2);
    cb_user_row g;
    T_EQ_INT(CB_STORE_CALL(s, user_get, ALICE, &g), CB_OK);
    T_EQ_STR(g.email, "alice@x.example");
    cb_passkey_row p;
    passkey(&p, 1, ALICE);
    T_EQ_INT(CB_STORE_CALL(s, passkey_put, &p), CB_OK);
    cb_store_close(s);
    char copy[600];
    T_CHECK(cb_store_local_pre_upgrade_path(g_db, copy, sizeof copy));
    T_CHECK(access(copy, F_OK) == 0);
    wipe();
}

static void challenges_are_taken_once_and_expire(void) {
    use_db("schema13-ch");
    cb_store *s = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    user(s, ALICE, "alice@x.example");
    cb_passkey_challenge_row c, out;
    challenge(&c, 0x11, CB_PASSKEY_REGISTER, ALICE, 1000, 1000 + 300000);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_put, &c), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_put, &c), CB_E_CONFLICT);   // fresh
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_take, c.challenge_hash, 2000, &out), CB_OK);
    T_EQ_INT(out.kind, CB_PASSKEY_REGISTER);
    T_EQ_STR(out.user_id, ALICE);
    T_CHECK(memcmp(out.bind, c.bind, 32) == 0 && out.expires_at == c.expires_at);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_take, c.challenge_hash, 2000, &out), CB_E_NOT_FOUND);   // once
    // Past its time: none, and gone.
    challenge(&c, 0x22, CB_PASSKEY_AUTHENTICATE, NULL, 1000, 5000);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_put, &c), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_take, c.challenge_hash, 5000, &out), CB_E_NOT_FOUND);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM passkey_challenges"), 0);
    T_EQ_STR(out.user_id, "");
    // The sweep: a put at or past a row's end removes it.
    challenge(&c, 0x33, CB_PASSKEY_AUTHENTICATE, NULL, 1000, 5000);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_put, &c), CB_OK);
    challenge(&c, 0x44, CB_PASSKEY_AUTHENTICATE, NULL, 4999, 9000);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_put, &c), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM passkey_challenges"), 2);
    challenge(&c, 0x55, CB_PASSKEY_AUTHENTICATE, NULL, 5000, 9000);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_put, &c), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM passkey_challenges"), 2);
    // The rule: a registration's challenge names its account; times are positive and in order.
    challenge(&c, 0x66, CB_PASSKEY_REGISTER, NULL, 1000, 2000);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_put, &c), CB_E_INVALID);
    challenge(&c, 0x66, 3, NULL, 1000, 2000);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_put, &c), CB_E_INVALID);
    challenge(&c, 0x66, CB_PASSKEY_AUTHENTICATE, NULL, 2000, 2000);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_put, &c), CB_E_INVALID);
    challenge(&c, 0x66, CB_PASSKEY_REGISTER, "not-a-uuid", 1000, 2000);
    T_EQ_INT(CB_STORE_CALL(s, passkey_challenge_put, &c), CB_E_INVALID);
    cb_store_close(s);
    wipe();
}

static void passkeys_register_once_count_and_move_by_cas(void) {
    use_db("schema13-pk");
    cb_store *s = NULL;
    T_EQ_INT(t_open_sqlite(g_db, &s), CB_OK);
    user(s, ALICE, "alice@x.example");
    user(s, BOB, "bob@x.example");
    cb_passkey_row p, q, out;
    passkey(&p, 1, ALICE);
    T_EQ_INT(CB_STORE_CALL(s, passkey_put, &p), CB_OK);
    q = p;
    snprintf(q.user_id, sizeof q.user_id, "%s", BOB);
    T_EQ_INT(CB_STORE_CALL(s, passkey_put, &q), CB_E_CONFLICT);   // the id is registered, to anyone
    T_EQ_INT(CB_STORE_CALL(s, passkey_get, p.cred_id, p.cred_id_len, &out), CB_OK);
    T_EQ_STR(out.user_id, ALICE);
    T_EQ_INT((int)out.public_key_len, 77);
    T_CHECK(memcmp(out.public_key, p.public_key, 77) == 0);
    T_EQ_INT(out.alg, -7);
    T_EQ_INT((int)out.sign_count, 3);
    T_CHECK(out.backup_eligible && !out.backup_state);
    T_EQ_STR(out.fmt, "none");
    T_EQ_INT(CB_STORE_CALL(s, passkey_get, p.cred_id, 39, &out), CB_E_NOT_FOUND);   // a prefix is no id
    int64_t n = -1;
    T_EQ_INT(CB_STORE_CALL(s, passkey_count, ALICE, &n), CB_OK);
    T_EQ_INT((int)n, 1);
    T_EQ_INT(CB_STORE_CALL(s, passkey_count, BOB, &n), CB_OK);
    T_EQ_INT((int)n, 0);
    // The counter: from the value read, else a conflict; a passkey that is not there is none.
    T_EQ_INT(CB_STORE_CALL(s, passkey_use, p.cred_id, p.cred_id_len, 3, 9, true, 777), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, passkey_use, p.cred_id, p.cred_id_len, 3, 10, true, 778), CB_E_CONFLICT);
    T_EQ_INT(CB_STORE_CALL(s, passkey_get, p.cred_id, p.cred_id_len, &out), CB_OK);
    T_EQ_INT((int)out.sign_count, 9);
    T_CHECK(out.backup_state && out.last_used_at == 777);
    T_EQ_INT(CB_STORE_CALL(s, passkey_use, q.cred_id, 12, 0, 1, false, 779), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, passkey_use, p.cred_id, p.cred_id_len, 9, 0x100000000LL, false, 779), CB_E_INVALID);
    // The rule: an id of no length or past 1023, a key of no length, a count past 32 bits.
    q = p;
    q.cred_id_len = 0;
    T_EQ_INT(CB_STORE_CALL(s, passkey_put, &q), CB_E_INVALID);
    q.cred_id_len = CB_PASSKEY_ID_MAX + 1;
    T_EQ_INT(CB_STORE_CALL(s, passkey_put, &q), CB_E_INVALID);
    passkey(&q, 2, ALICE);
    q.public_key_len = 0;
    T_EQ_INT(CB_STORE_CALL(s, passkey_put, &q), CB_E_INVALID);
    passkey(&q, 2, ALICE);
    q.sign_count = 0x100000000LL;
    T_EQ_INT(CB_STORE_CALL(s, passkey_put, &q), CB_E_INVALID);
    // The longest id round-trips.
    passkey(&q, 3, BOB);
    memset(q.cred_id, 0xab, CB_PASSKEY_ID_MAX);
    q.cred_id_len = CB_PASSKEY_ID_MAX;
    T_EQ_INT(CB_STORE_CALL(s, passkey_put, &q), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, passkey_get, q.cred_id, q.cred_id_len, &out), CB_OK);
    T_EQ_INT((int)out.cred_id_len, CB_PASSKEY_ID_MAX);
    // An account's passkeys go with it.
    T_EQ_INT(CB_STORE_CALL(s, user_delete, ALICE), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, passkey_get, p.cred_id, p.cred_id_len, &out), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(s, passkey_count, BOB, &n), CB_OK);
    T_EQ_INT((int)n, 1);
    cb_store_close(s);
    wipe();
}

int main(void) {
    T_RUN(a_schema_12_database_upgrades);
    T_RUN(challenges_are_taken_once_and_expire);
    T_RUN(passkeys_register_once_count_and_move_by_cas);
    return T_DONE();
}
