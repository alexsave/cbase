// todo_store.c - the todo list's table (todo_store.h), on the platform's SQL store: the one file of this product that
// names the database library, so the name gate's allowlist for the product (name_allow.txt) names this file alone.
#include "todo_store.h"

#include "store/store_sql.h"
#include "util/err.h"

#include <sqlite3.h>
#include <string.h>

#define MCP_TODO_PER_USER 200

static const char SCHEMA[] =
    "CREATE TABLE IF NOT EXISTS mcp_todos (\n"
    "    id         INTEGER PRIMARY KEY AUTOINCREMENT,\n"
    "    user_id    TEXT NOT NULL,\n"
    "    text       TEXT NOT NULL,\n"
    "    created_at INTEGER NOT NULL\n"
    ");\n"
    "CREATE INDEX IF NOT EXISTS mcp_todos_user ON mcp_todos(user_id, id);\n";

enum { Q_COUNT, Q_INSERT, Q_LIST, Q_DELETE_USER };
static const char *const STMTS[] = {
    [Q_COUNT] = "SELECT COUNT(*) FROM mcp_todos WHERE user_id = ?1",
    [Q_INSERT] = "INSERT INTO mcp_todos (user_id, text, created_at) VALUES (?1, ?2, ?3)",
    [Q_LIST] = "SELECT id, text FROM mcp_todos WHERE user_id = ?1 ORDER BY id LIMIT 200",
    [Q_DELETE_USER] = "DELETE FROM mcp_todos WHERE user_id = ?1",
};

typedef struct {
    const char *user_id;
    const char *text;
    int64_t     now_ms;
    cb_buf     *out;   // list: the lines
    int         n;
} todo_job;

static int sql_add(cb_sql *x, void *ud) {
    todo_job *j = ud;
    sqlite3_stmt *st = cb_sql_stmt(x, Q_COUNT);
    if (!st) return CB_E_DB;
    sqlite3_bind_text(st, 1, j->user_id, -1, SQLITE_STATIC);
    long long have = sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int64(st, 0) : -1;
    sqlite3_reset(st);
    if (have < 0) return CB_E_DB;
    if (have >= MCP_TODO_PER_USER) return CB_E_FULL;
    st = cb_sql_stmt(x, Q_INSERT);
    if (!st) return CB_E_DB;
    sqlite3_bind_text(st, 1, j->user_id, -1, SQLITE_STATIC);
    sqlite3_bind_text(st, 2, j->text, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 3, j->now_ms);
    return cb_sql_run(x, st, "mcp todo insert");
}

static int sql_list(cb_sql *x, void *ud) {
    todo_job *j = ud;
    sqlite3_stmt *st = cb_sql_stmt(x, Q_LIST);
    if (!st) return CB_E_DB;
    sqlite3_bind_text(st, 1, j->user_id, -1, SQLITE_STATIC);
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        cb_buf_printf(j->out, "%lld. %s\n", (long long)sqlite3_column_int64(st, 0), (const char *)sqlite3_column_text(st, 1));
        j->n++;
    }
    sqlite3_reset(st);
    return rc == SQLITE_DONE ? CB_OK : cb_sql_fail(x, "mcp todo list", rc);
}

// An account's end takes its list with it (cb_store_app sql_delete, in the delete's transaction).
static int sql_delete(cb_sql *x, const char *user_id) {
    sqlite3_stmt *st = cb_sql_stmt(x, Q_DELETE_USER);
    if (!st) return CB_E_DB;
    sqlite3_bind_text(st, 1, user_id, -1, SQLITE_STATIC);
    return cb_sql_run(x, st, "mcp todo delete");
}

const cb_store_app TODO_STORE = {
    .sql_schema = SCHEMA,
    .sql_stmts = STMTS,
    .n_sql_stmts = (int)(sizeof STMTS / sizeof STMTS[0]),
    .sql_delete = sql_delete,
};

bool todo_store_usable(cb_store *s) { return cb_store_is_sql(s); }

int todo_add(cb_store *s, const char *user_id, const char *text, int64_t now_ms) {
    todo_job j = { .user_id = user_id, .text = text, .now_ms = now_ms };
    return cb_sql_write(s, sql_add, &j);
}

int todo_list(cb_store *s, const char *user_id, cb_buf *lines, int *n) {
    todo_job j = { .user_id = user_id, .out = lines };
    int rc = cb_sql_read(s, sql_list, &j);
    *n = j.n;
    return rc;
}
