// unit_foreign_keys.c - the local store enforces the REFERENCES of a product's sql_schema: every
// connection answers PRAGMA foreign_keys = 1; a child of a missing parent is refused as a conflict
// and ON DELETE CASCADE works; a migration may rebuild a referenced table (the checks are deferred
// to the COMMIT) but may not leave a dangling child (the open fails and rolls back); a database
// that already holds a dangling child is refused at the next open, naming the table and the count.
#include "t.h"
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
    const char *sfx[] = { "", "-wal", "-shm", ".pre-app2", ".pre-app2.tmp", ".pre-app3", ".pre-app3.tmp" };
    for (size_t i = 0; i < sizeof sfx / sizeof *sfx; i++) {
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

// A scalar of the file, on a connection of its own (-1: no such thing).
static long scalar(const char *sql) {
    sqlite3 *raw = NULL;
    sqlite3_stmt *st = NULL;
    long v = -1;
    if (sqlite3_open(g_db, &raw) == SQLITE_OK && sqlite3_prepare_v2(raw, sql, -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW)
        v = (long)sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    sqlite3_close(raw);
    return v;
}

// A raw connection, where foreign keys are off as SQLite's default has them.
static void raw_exec(const char *sql) {
    sqlite3 *raw = NULL;
    T_EQ_INT(sqlite3_open(g_db, &raw), SQLITE_OK);
    T_EQ_INT(sqlite3_exec(raw, sql, NULL, NULL, NULL), SQLITE_OK);
    sqlite3_close(raw);
}

// The first error logged after `after` that holds `needle`: a copy of the message ("" if none).
static const char *logged(uint64_t after, const char *needle) {
    static char msg[1024];
    cb_log_entry e[64];
    const size_t n = cb_log_read(after, CB_LOG_ERROR, e, 64);
    for (size_t i = 0; i < n; i++)
        if (strstr(e[i].msg, needle)) {
            snprintf(msg, sizeof msg, "%s", e[i].msg);
            return msg;
        }
    return "";
}

#define PARENT_CHILD \
    "CREATE TABLE IF NOT EXISTS parent (id INTEGER PRIMARY KEY, name TEXT);" \
    "CREATE TABLE IF NOT EXISTS child (id INTEGER PRIMARY KEY, pid INTEGER NOT NULL REFERENCES parent (id) ON DELETE CASCADE);"

enum { ST_FK, ST_ADD_CHILD, ST_ADD_PARENT, ST_DEL_PARENT, ST_N };
static const char *const STMTS[ST_N] = {
    [ST_FK] = "PRAGMA foreign_keys",
    [ST_ADD_CHILD] = "INSERT INTO child (id, pid) VALUES (?1, ?2)",
    [ST_ADD_PARENT] = "INSERT INTO parent (id, name) VALUES (?1, 'p')",
    [ST_DEL_PARENT] = "DELETE FROM parent WHERE id = ?1",
};

static int open_app(const cb_store_app *app, cb_store **s) { return t_open_sql_app(g_db, app, s); }

static const cb_store_app SCHEMA_APP = { .sql_schema = PARENT_CHILD, .sql_stmts = STMTS, .n_sql_stmts = ST_N };

static int fk_pragma(cb_sql *x, void *ud) {
    sqlite3_stmt *st = cb_sql_stmt(x, ST_FK);
    if (!st || sqlite3_step(st) != SQLITE_ROW) return CB_E_DB;
    *(int *)ud = sqlite3_column_int(st, 0);
    sqlite3_reset(st);
    return CB_OK;
}

static int one(cb_sql *x, int id, int a, int b) {
    sqlite3_stmt *st = cb_sql_stmt(x, id);
    if (!st) return CB_E_DB;
    sqlite3_bind_int(st, 1, a);
    sqlite3_bind_int(st, 2, b);
    return cb_sql_run(x, st, "test");
}

static int add_parent(cb_sql *x, void *ud) { return one(x, ST_ADD_PARENT, *(int *)ud, 0); }
static int add_child(cb_sql *x, void *ud) { const int *v = ud; return one(x, ST_ADD_CHILD, v[0], v[1]); }
static int del_parent(cb_sql *x, void *ud) { return one(x, ST_DEL_PARENT, *(int *)ud, 0); }

static void every_connection_enforces(void) {
    use_db("fk-pragma");
    cb_store *s = NULL;
    T_EQ_INT(open_app(&SCHEMA_APP, &s), CB_OK);
    int w = -1, r = -1;
    T_EQ_INT(cb_sql_write(s, fk_pragma, &w), CB_OK);
    T_EQ_INT(cb_sql_read(s, fk_pragma, &r), CB_OK);
    T_EQ_INT(w, 1);
    T_EQ_INT(r, 1);
    cb_store_close(s);
    // A store with no product schema at all enforces too: there is no switch.
    static const cb_store_app bare = { .sql_stmts = STMTS, .n_sql_stmts = ST_N };
    T_EQ_INT(open_app(&bare, &s), CB_OK);
    w = -1;
    T_EQ_INT(cb_sql_write(s, fk_pragma, &w), CB_OK);
    T_EQ_INT(w, 1);
    cb_store_close(s);
    wipe();
}

static void a_dangling_child_is_refused_and_a_parent_cascades(void) {
    use_db("fk-write");
    cb_log_init(0, 256);
    cb_store *s = NULL;
    T_EQ_INT(open_app(&SCHEMA_APP, &s), CB_OK);
    int p1 = 1;
    int ok[2] = { 10, 1 };
    int bad[2] = { 11, 99 };
    T_EQ_INT(cb_sql_write(s, add_parent, &p1), CB_OK);
    T_EQ_INT(cb_sql_write(s, add_child, ok), CB_OK);
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(cb_sql_write(s, add_child, bad), CB_E_CONFLICT);
    T_CHECK(strstr(logged(seq, "foreign key"), "foreign key constraint failed") != NULL);
    T_EQ_INT(scalar("SELECT count(*) FROM child"), 1);
    T_EQ_INT(cb_sql_write(s, del_parent, &p1), CB_OK);
    T_EQ_INT(scalar("SELECT count(*) FROM parent"), 0);
    T_EQ_INT(scalar("SELECT count(*) FROM child"), 0);   // ON DELETE CASCADE
    cb_store_close(s);
    wipe();
}

// Migration 1 makes the tables and two children of two parents; 2 rebuilds the parent (the children
// cascade, and are kept: the drop of the old parent does not run their ON DELETE action).
static const cb_sql_migration REBUILD[] = {
    { 1, PARENT_CHILD "INSERT INTO parent VALUES (1, 'a'), (2, 'b'); INSERT INTO child VALUES (1, 1), (2, 2);", NULL },
    { 2, "CREATE TABLE parent_new (id INTEGER PRIMARY KEY, name TEXT, extra INTEGER DEFAULT 0);"
         "INSERT INTO parent_new (id, name) SELECT id, name FROM parent;"
         "DROP TABLE parent; ALTER TABLE parent_new RENAME TO parent;", NULL },
};
static int open_migs(const cb_sql_migration *m, int n, cb_store **s) {
    static cb_store_app a;
    memset(&a, 0, sizeof a);
    a.sql_migrations = m;
    a.n_sql_migrations = n;
    return open_app(&a, s);
}

static void a_migration_may_rebuild_a_referenced_table(void) {
    use_db("fk-rebuild");
    cb_store *s = NULL;
    T_EQ_INT(open_migs(REBUILD, 1, &s), CB_OK);
    cb_store_close(s);
    T_EQ_INT(open_migs(REBUILD, 2, &s), CB_OK);   // the old parent is dropped with children pointing at it
    cb_store_close(s);
    T_EQ_INT(scalar("SELECT count(*) FROM parent"), 2);
    T_EQ_INT(scalar("SELECT count(*) FROM child"), 2);
    T_EQ_INT(scalar("SELECT count(*) FROM pragma_foreign_key_check"), 0);
    wipe();
}

static void a_migration_that_leaves_a_dangling_child_fails_the_open(void) {
    use_db("fk-dangle");
    cb_log_init(0, 256);
    cb_store *s = NULL;
    // Migration 1 is applied; 2 points child 2 at a parent that is not there, and 3 follows it in the same open.
    static const cb_sql_migration LEAVE[] = {
        { 1, PARENT_CHILD "INSERT INTO parent VALUES (1, 'a'), (2, 'b'); INSERT INTO child VALUES (1, 1), (2, 2);", NULL },
        { 2, "UPDATE child SET pid = 7 WHERE id = 2;", NULL },
        { 3, "CREATE TABLE later (a INTEGER);", NULL },
    };
    T_EQ_INT(open_migs(LEAVE, 1, &s), CB_OK);
    cb_store_close(s);
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(open_migs(LEAVE, 3, &s), CB_E_STATE);
    T_CHECK(s == NULL);
    T_CHECK(strstr(logged(seq, "app migrations 2..3: foreign key violation at commit"), "2..3") != NULL);
    // The rollback: the database is as it was before the open.
    T_EQ_INT(scalar("SELECT version FROM cb_app_schema"), 1);
    T_EQ_INT(scalar("SELECT pid FROM child WHERE id = 2"), 2);
    T_EQ_INT(scalar("SELECT count(*) FROM sqlite_schema WHERE name = 'later'"), 0);
    wipe();
}

static void a_database_that_breaks_its_schema_is_refused(void) {
    use_db("fk-check");
    cb_log_init(0, 256);
    cb_store *s = NULL;
    T_EQ_INT(open_app(&SCHEMA_APP, &s), CB_OK);
    cb_store_close(s);
    // A connection that does not enforce writes three children of missing parents.
    raw_exec("INSERT INTO child (id, pid) VALUES (1, 41), (2, 42), (3, 43);");
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(open_app(&SCHEMA_APP, &s), CB_E_STATE);
    T_CHECK(s == NULL);
    const char *m = logged(seq, "foreign key check");
    T_CHECK(strstr(m, "3 row(s)") != NULL);
    T_CHECK(strstr(m, "child rowid 1 -> parent") != NULL);
    // More than the five named are only counted.
    raw_exec("INSERT INTO child (id, pid) VALUES (4, 44), (5, 45), (6, 46), (7, 47);");
    const uint64_t seq2 = cb_log_last_seq();
    T_EQ_INT(open_app(&SCHEMA_APP, &s), CB_E_STATE);
    m = logged(seq2, "foreign key check");
    T_CHECK(strstr(m, "7 row(s)") != NULL);
    T_CHECK(strstr(m, "child rowid 5 -> parent") != NULL);
    T_CHECK(strstr(m, "child rowid 6") == NULL);
    // Mending the rows lets it open again.
    raw_exec("DELETE FROM child;");
    T_EQ_INT(open_app(&SCHEMA_APP, &s), CB_OK);
    cb_store_close(s);
    wipe();
}

// The database's own violations are named as its own, not as a migration's, when a migration is pending.
static void what_the_database_held_is_not_blamed_on_a_migration(void) {
    use_db("fk-held");
    cb_log_init(0, 256);
    cb_store *s = NULL;
    static const cb_sql_migration M[] = {
        { 1, PARENT_CHILD, NULL },
        { 2, "CREATE TABLE m2 (a INTEGER);", NULL },
    };
    T_EQ_INT(open_migs(M, 1, &s), CB_OK);
    cb_store_close(s);
    raw_exec("INSERT INTO child (id, pid) VALUES (1, 41);");
    const uint64_t seq = cb_log_last_seq();
    T_EQ_INT(open_migs(M, 2, &s), CB_E_STATE);
    T_CHECK(strstr(logged(seq, "foreign key check: 1 row(s)"), "child rowid 1") != NULL);
    T_CHECK(*logged(seq, "app migrations") == 0);
    T_EQ_INT(scalar("SELECT count(*) FROM sqlite_schema WHERE name = 'm2'"), 0);
    wipe();
}

int main(void) {
    T_RUN(every_connection_enforces);
    T_RUN(a_dangling_child_is_refused_and_a_parent_cascades);
    T_RUN(a_migration_may_rebuild_a_referenced_table);
    T_RUN(a_migration_that_leaves_a_dangling_child_fails_the_open);
    T_RUN(a_database_that_breaks_its_schema_is_refused);
    T_RUN(what_the_database_held_is_not_blamed_on_a_migration);
    return T_DONE();
}
