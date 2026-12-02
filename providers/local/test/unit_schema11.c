// unit_schema11.c - the OAuth server's tables (schema 11) on the SQLite store: a database made at schema
// 10 opens and upgrades (its rows kept, the copy beside it, the tables made), and the expired rows of each
// table go at the next write into it past them (store.h cb_oauth_*_row; schema.sql).
#include "t.h"

#include "store/store.h"
#include "util/err.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char g_db[512];

static void wipe(void) {
    const char *sfx[] = { "", "-wal", "-shm", ".pre-schema11", ".pre-schema11.tmp" };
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

// A scalar of the database's own, read through the store's read-only console statement.
static bool one_cell(int n, const char *const *names, const char *const *values, void *ud) {
    (void)names;
    if (n > 0) snprintf(ud, 64, "%s", values[0]);
    return false;
}

static long scalar(cb_store *s, const char *sql) {
    char v[64] = "-1";
    T_CHECK(CB_STORE_CALL(s, admin_query, sql, false, one_cell, v) >= 0);   // the rows it answered
    return atol(v);
}

// PRAGMA user_version, read on a connection of its own (the console's statements are SELECTs).
static int user_version(void) {
    sqlite3 *raw = NULL;
    sqlite3_stmt *st = NULL;
    int v = -1;
    if (sqlite3_open(g_db, &raw) == SQLITE_OK && sqlite3_prepare_v2(raw, "PRAGMA user_version", -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    sqlite3_close(raw);
    return v;
}

static void client(cb_oauth_client_row *c, const char *id, int64_t created, int64_t expires) {
    memset(c, 0, sizeof *c);
    snprintf(c->client_id, sizeof c->client_id, "%s", id);
    snprintf(c->name, sizeof c->name, "n");
    c->n_redirects = 1;
    snprintf(c->redirect_uris[0], sizeof c->redirect_uris[0], "https://a.example/cb");
    c->created_at = created;
    c->expires_at = expires;
}

static void a_schema_10_database_upgrades(void) {
    use_db("schema11-up");
    cb_store *s = NULL;
    T_EQ_INT(cb_store_open_sqlite(g_db, &s), CB_OK);
    cb_user_row u = { .id = "11111111-2222-4333-8444-555555555555", .email = "up@x.example", .created_at = 5 };
    snprintf(u.password_hash, sizeof u.password_hash, "$2b$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234");
    T_EQ_INT(CB_STORE_CALL(s, user_create, &u), CB_OK);
    T_EQ_INT(user_version(), CB_SCHEMA_VERSION);
    T_EQ_INT(CB_SCHEMA_VERSION, 11);
    cb_store_close(s);

    // The database as schema 10 left it: no OAuth tables, user_version 10.
    sqlite3 *raw = NULL;
    T_EQ_INT(sqlite3_open(g_db, &raw), SQLITE_OK);
    T_EQ_INT(sqlite3_exec(raw, "DROP TABLE oauth_clients; DROP TABLE oauth_codes; DROP TABLE oauth_grants; "
                               "PRAGMA user_version = 10;", NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(raw);

    T_EQ_INT(cb_store_open_sqlite(g_db, &s), CB_OK);
    T_EQ_INT(user_version(), 11);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM sqlite_schema WHERE name IN ('oauth_clients', 'oauth_codes', 'oauth_grants')"), 3);
    cb_user_row g;
    T_EQ_INT(CB_STORE_CALL(s, user_get, u.id, &g), CB_OK);   // the rows it had are as they were
    T_EQ_STR(g.email, "up@x.example");
    cb_oauth_client_row c, r;
    client(&c, "c_upgrade", 100, 1000);
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_put, &c), CB_OK);
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_get, "c_upgrade", 100, &r), CB_OK);
    cb_store_close(s);
    char copy[600];
    T_CHECK(cb_store_local_pre_upgrade_path(g_db, copy, sizeof copy));
    T_CHECK(access(copy, F_OK) == 0);   // the copy before the upgrade, kept

    // A database whose version is newer than the binary's is refused, as before.
    T_EQ_INT(sqlite3_open(g_db, &raw), SQLITE_OK);
    T_EQ_INT(sqlite3_exec(raw, "PRAGMA user_version = 12;", NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(raw);
    T_CHECK(cb_store_open_sqlite(g_db, &s) != CB_OK);
    wipe();
}

static void expired_rows_go_at_the_next_write(void) {
    use_db("schema11-sweep");
    cb_store *s = NULL;
    T_EQ_INT(cb_store_open_sqlite(g_db, &s), CB_OK);
    const char *hash_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const char *hash_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const char *sess_a = "aaaaaaaa-0000-4000-8000-000000000001", *sess_b = "bbbbbbbb-0000-4000-8000-000000000002";
    cb_oauth_client_row c;
    client(&c, "c_old", 100, 1000);
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_put, &c), CB_OK);
    cb_oauth_code_row k;
    memset(&k, 0, sizeof k);
    snprintf(k.code_hash, sizeof k.code_hash, "%s", hash_a);
    snprintf(k.client_id, sizeof k.client_id, "c_old");
    snprintf(k.user_id, sizeof k.user_id, "%s", sess_a);
    k.created_at = 100;
    k.valid_until = 600;
    k.expires_at = 1000;
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_put, &k), CB_OK);
    cb_oauth_grant_row gr;
    memset(&gr, 0, sizeof gr);
    snprintf(gr.session_id, sizeof gr.session_id, "%s", sess_a);
    snprintf(gr.client_id, sizeof gr.client_id, "c_old");
    gr.created_at = 100;
    gr.expires_at = 1000;
    T_EQ_INT(CB_STORE_CALL(s, oauth_grant_put, &gr), CB_OK);
    // Still there (as rows) until a write into their own table goes past their end.
    T_EQ_INT(scalar(s, "SELECT count(*) FROM oauth_clients"), 1);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM oauth_codes"), 1);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM oauth_grants"), 1);
    // A write before their end sweeps nothing; one at or past it sweeps that table, and only that one.
    client(&c, "c_new", 999, 5000);
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_put, &c), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM oauth_clients"), 2);
    client(&c, "c_newer", 1000, 5000);
    T_EQ_INT(CB_STORE_CALL(s, oauth_client_put, &c), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM oauth_clients WHERE client_id = 'c_old'"), 0);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM oauth_clients"), 2);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM oauth_codes"), 1);   // another table's writes did not sweep it
    snprintf(k.code_hash, sizeof k.code_hash, "%s", hash_b);
    k.created_at = 1000;
    k.expires_at = 5000;
    T_EQ_INT(CB_STORE_CALL(s, oauth_code_put, &k), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM oauth_codes WHERE hex(code_hash) = upper('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')"), 0);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM oauth_codes"), 1);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM oauth_grants"), 1);
    snprintf(gr.session_id, sizeof gr.session_id, "%s", sess_b);
    gr.created_at = 1000;
    gr.expires_at = 5000;
    T_EQ_INT(CB_STORE_CALL(s, oauth_grant_put, &gr), CB_OK);
    T_EQ_INT(scalar(s, "SELECT count(*) FROM oauth_grants"), 1);
    cb_store_close(s);
    wipe();
}

int main(void) {
    T_RUN(a_schema_10_database_upgrades);
    T_RUN(expired_rows_go_at_the_next_write);
    return T_DONE();
}
