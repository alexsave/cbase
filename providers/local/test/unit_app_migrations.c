// unit_app_migrations.c - a product's own numbered SQL migrations (store.h cb_store_app sql_migrations):
// each runs once, in order, in the open's transaction; a failure rolls the open back and names the
// number; a newer database and a malformed table are refused; the copy "<db>.pre-app<n>" is kept before
// migrating an existing database; cb_store_app_version answers what is applied.
#include "t.h"
#include "lib_proc.h"
#include "lib_platform_store.h"

#include "store/store.h"
#include "store/store_sql.h"
#include "util/err.h"
#include "util/log.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char g_db[512];

static void wipe(void) {
    const char *sfx[] = { "", "-wal", "-shm", ".pre-schema13", ".pre-schema13.tmp", ".pre-app2", ".pre-app3", ".pre-app2.tmp",
                          ".pre-app3.tmp" };
    for (size_t i = 0; i < sizeof sfx / sizeof *sfx; i++) {
        char p[600];
        snprintf(p, sizeof p, "%s%s", g_db, sfx[i]);
        unlink(p);
    }
}

// A database named for the test, in a fresh directory of its own (tp_tempdir: removed at exit).
static void use_db(const char *name) {
    char dir[400];
    T_EQ_INT(tp_tempdir(dir, sizeof dir), 0);
    snprintf(g_db, sizeof g_db, "%s/%s.sqlite", dir, name);
}

// A scalar of the file `path`, on a connection of its own (-1: no such thing).
static long scalar_of(const char *path, const char *sql) {
    sqlite3 *raw = NULL;
    sqlite3_stmt *st = NULL;
    long v = -1;
    if (sqlite3_open(path, &raw) == SQLITE_OK && sqlite3_prepare_v2(raw, sql, -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW)
        v = (long)sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    sqlite3_close(raw);
    return v;
}

static void raw_exec(const char *sql) {
    sqlite3 *raw = NULL;
    T_EQ_INT(sqlite3_open(g_db, &raw), SQLITE_OK);
    T_EQ_INT(sqlite3_exec(raw, sql, NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(raw);
}

static long scalar(const char *sql) { return scalar_of(g_db, sql); }

static long has_table_in(const char *path, const char *name) {
    char q[200];
    snprintf(q, sizeof q, "SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = '%s'", name);
    return scalar_of(path, q);
}

static long has_table(const char *name) { return has_table_in(g_db, name); }

static bool exists(const char *suffix) {
    char p[600];
    snprintf(p, sizeof p, "%s%s", g_db, suffix);
    return access(p, F_OK) == 0;
}

// Whether some error logged after `after` holds `needle`.
static bool logged(uint64_t after, const char *needle) {
    cb_log_entry e[64];
    const size_t n = cb_log_read(after, CB_LOG_ERROR, e, 64);
    for (size_t i = 0; i < n; i++)
        if (strstr(e[i].msg, needle)) return true;
    return false;
}

static int g_ran[8];   // how many times the function of migration i ran

static int fn_one(struct cb_sql *x) { g_ran[1]++; return cb_sql_exec(x, "CREATE TABLE m1 (a INTEGER)"); }
static int fn_two(struct cb_sql *x) { g_ran[2]++; return cb_sql_exec(x, "CREATE TABLE m2 (a INTEGER)"); }
static int fn_three(struct cb_sql *x) { g_ran[3]++; return cb_sql_exec(x, "CREATE TABLE m3 (a INTEGER)"); }
static int fn_refuses(struct cb_sql *x) { (void)x; g_ran[3]++; return CB_E_STATE; }

static const cb_sql_migration TWO[] = { { 1, NULL, fn_one }, { 2, "CREATE TABLE m2 (a INTEGER); INSERT INTO m2 VALUES (7);", NULL } };
static const cb_sql_migration THREE[] = { { 1, NULL, fn_one }, { 2, NULL, fn_two }, { 3, NULL, fn_three } };
static const cb_sql_migration BAD_SQL[] = { { 1, NULL, fn_one }, { 2, "CREATE TABLE m2 (a INTEGER); NOT SQL AT ALL;", NULL } };
static const cb_sql_migration BAD_FN[] = { { 1, NULL, fn_one }, { 2, NULL, fn_two }, { 3, NULL, fn_refuses } };
static const cb_sql_migration GAP[] = { { 1, NULL, fn_one }, { 3, NULL, fn_three } };
static const cb_sql_migration FROM_TWO[] = { { 2, NULL, fn_two } };
static const cb_sql_migration BOTH[] = { { 1, "CREATE TABLE m1 (a INTEGER)", fn_one } };
static const cb_sql_migration NEITHER[] = { { 1, NULL, NULL } };

static int open_with(const cb_sql_migration *m, int n, cb_store **s) {
    static cb_store_app a;
    memset(&a, 0, sizeof a);
    a.sql_migrations = m;
    a.n_sql_migrations = n;
    return t_open_sql_app(g_db, &a, s);
}

static int64_t version_of(cb_store *s) {
    int64_t v = -1;
    T_EQ_INT(cb_store_app_version(s, &v), CB_OK);
    return v;
}

static void a_fresh_database_runs_all_and_a_reopen_none(void) {
    use_db("appmig-fresh");
    memset(g_ran, 0, sizeof g_ran);
    cb_store *s = NULL;
    T_EQ_INT(open_with(TWO, 2, &s), CB_OK);
    T_EQ_INT(g_ran[1], 1);
    T_EQ_INT(version_of(s), 2);
    cb_store_close(s);
    T_EQ_INT(scalar("SELECT version FROM cb_app_schema WHERE id = 1"), 2);
    T_EQ_INT(scalar("SELECT a FROM m2"), 7);   // the sql script ran
    T_CHECK(!exists(".pre-app2"));             // a fresh database has nothing to copy
    // A trigger counts any write of the version row from here on: a reopen at the same version writes none.
    raw_exec("CREATE TABLE wlog (x); CREATE TRIGGER wlog_up AFTER UPDATE ON cb_app_schema BEGIN INSERT INTO wlog VALUES (1); END;");
    T_EQ_INT(open_with(TWO, 2, &s), CB_OK);
    T_EQ_INT(g_ran[1], 1);                     // nothing ran again
    T_EQ_INT(scalar("SELECT count(*) FROM wlog"), 0);
    T_EQ_INT(scalar("SELECT count(*) FROM m2"), 1);
    T_EQ_INT(version_of(s), 2);
    cb_store_close(s);
    T_CHECK(!exists(".pre-app2"));             // and nothing was copied
}

static void a_new_migration_runs_alone_after_a_copy(void) {
    use_db("appmig-next");
    memset(g_ran, 0, sizeof g_ran);
    cb_store *s = NULL;
    T_EQ_INT(open_with(TWO, 2, &s), CB_OK);
    cb_store_close(s);
    memset(g_ran, 0, sizeof g_ran);
    T_EQ_INT(open_with(THREE, 3, &s), CB_OK);
    T_EQ_INT(g_ran[1], 0);
    T_EQ_INT(g_ran[2], 0);
    T_EQ_INT(g_ran[3], 1);
    T_EQ_INT(version_of(s), 3);
    cb_store_close(s);
    T_EQ_INT(scalar("SELECT version FROM cb_app_schema"), 3);
    T_EQ_INT(has_table("m3"), 1);
    T_CHECK(exists(".pre-app3"));
    // The copy is the database before the step: version 2, no m3.
    char copy[600];
    snprintf(copy, sizeof copy, "%s.pre-app3", g_db);
    T_EQ_INT(scalar_of(copy, "SELECT version FROM cb_app_schema"), 2);
    T_EQ_INT(has_table_in(copy, "m3"), 0);
}

static void a_failed_migration_rolls_the_open_back(void) {
    use_db("appmig-fail");
    memset(g_ran, 0, sizeof g_ran);
    cb_log_init(0, 256);
    cb_store *s = NULL;
    // Bad SQL at 2 on a fresh database: 1's table goes with it, and no version is stored.
    uint64_t seq = cb_log_last_seq();
    T_CHECK(open_with(BAD_SQL, 2, &s) != CB_OK);
    T_CHECK(s == NULL);
    T_CHECK(logged(seq, "app migration 2 failed"));
    T_EQ_INT(has_table("m1"), 0);
    T_EQ_INT(has_table("m2"), 0);
    T_EQ_INT(has_table("cb_app_schema"), 0);   // not even the platform's table was kept
    wipe();

    // A database at version 2, opened by a binary whose 3 fails: version 2 stays, 3 left nothing.
    T_EQ_INT(open_with(THREE, 2, &s), CB_OK);
    cb_store_close(s);
    seq = cb_log_last_seq();
    T_CHECK(open_with(BAD_FN, 3, &s) != CB_OK);
    T_CHECK(logged(seq, "app migration 3 failed"));
    T_EQ_INT(scalar("SELECT version FROM cb_app_schema"), 2);
    T_EQ_INT(has_table("m3"), 0);
    wipe();

    // A function that fails at 3 after 1 and 2 ran in the same open.
    seq = cb_log_last_seq();
    T_CHECK(open_with(BAD_FN, 3, &s) != CB_OK);
    T_CHECK(logged(seq, "app migration 3 failed"));
    T_EQ_INT(has_table("m1"), 0);
    T_EQ_INT(has_table("m2"), 0);
    T_EQ_INT(has_table("cb_app_schema"), 0);
}

static void a_newer_database_is_refused(void) {
    use_db("appmig-newer");
    cb_log_init(0, 256);
    cb_store *s = NULL;
    T_EQ_INT(open_with(THREE, 3, &s), CB_OK);
    cb_store_close(s);
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(open_with(TWO, 2, &s), CB_E_STATE);
    T_CHECK(logged(seq, "app schema 3, this binary knows 2"));
    T_EQ_INT(scalar("SELECT version FROM cb_app_schema"), 3);
}

static void a_malformed_table_is_refused_before_the_database_is_touched(void) {
    use_db("appmig-bad");
    cb_log_init(0, 256);
    cb_store *s = NULL;
    uint64_t seq = cb_log_last_seq();
    T_EQ_INT(open_with(GAP, 2, &s), CB_E_INVALID);
    T_CHECK(logged(seq, "not contiguous from 1"));
    seq = cb_log_last_seq();
    T_EQ_INT(open_with(FROM_TWO, 1, &s), CB_E_INVALID);
    T_CHECK(logged(seq, "not contiguous from 1"));
    seq = cb_log_last_seq();
    T_EQ_INT(open_with(BOTH, 1, &s), CB_E_INVALID);
    T_CHECK(logged(seq, "both sql and fn"));
    seq = cb_log_last_seq();
    T_EQ_INT(open_with(NEITHER, 1, &s), CB_E_INVALID);
    T_CHECK(logged(seq, "neither sql nor fn"));
    T_EQ_INT(has_table("users"), 0);   // none of the refusals made a schema
}

static void the_version_and_no_migrations(void) {
    use_db("appmig-none");
    cb_store *s = NULL;
    static const cb_store_app none_app = { 0 };
    T_EQ_INT(t_open_sql_app(g_db, &none_app, &s), CB_OK);
    T_EQ_INT(version_of(s), 0);
    cb_store_close(s);
    T_EQ_INT(scalar("SELECT count(*) FROM cb_app_schema"), 0);   // the table is the platform's; no row is written
    T_EQ_INT(scalar("PRAGMA user_version"), CB_SCHEMA_VERSION);
    static const cb_store_app empty = { .sql_migrations = TWO, .n_sql_migrations = 0 };
    T_EQ_INT(t_open_sql_app(g_db, &empty, &s), CB_OK);
    cb_store_close(s);
    T_EQ_INT(scalar("SELECT count(*) FROM cb_app_schema"), 0);
    // Then a product with migrations: the version appears.
    T_EQ_INT(open_with(TWO, 2, &s), CB_OK);
    T_EQ_INT(version_of(s), 2);
    cb_store_close(s);
    T_EQ_INT(CB_SCHEMA_VERSION, 13);
    wipe();

    // A store that is not the SQL store has no app version.
    static const cb_store_ops none_ops = { .name = "none" };
    cb_store other = { .ops = &none_ops };
    int64_t v = 5;
    T_EQ_INT(cb_store_app_version(&other, &v), CB_E_NOTIMPL);
}

int main(void) {
    T_RUN(a_fresh_database_runs_all_and_a_reopen_none);
    T_RUN(a_new_migration_runs_alone_after_a_copy);
    T_RUN(a_failed_migration_rolls_the_open_back);
    T_RUN(a_newer_database_is_refused);
    T_RUN(a_malformed_table_is_refused_before_the_database_is_touched);
    T_RUN(the_version_and_no_migrations);
    return T_DONE();
}
