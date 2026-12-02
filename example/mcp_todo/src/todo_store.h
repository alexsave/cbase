// todo_store.h - the todo list's rows: mcp_todos(id, user_id, text, created_at), per person, in the platform's SQL
// store (the local provider's). The app names it as its cb_store_app (cbase/app.h store), so every store opened
// anywhere holds the table, and an account's end takes its rows (sql_delete).
#ifndef TODO_STORE_H
#define TODO_STORE_H

#include "store/store.h"
#include "util/str.h"

#include <stdbool.h>
#include <stdint.h>

extern const cb_store_app TODO_STORE;

// Does this store hold the table (the SQL store does; another backend would add its own rows beside it)?
bool todo_store_usable(cb_store *s);

// Adds an item for the person: CB_OK, CB_E_FULL when they hold 200 already, or the store's failure.
int todo_add(cb_store *s, const char *user_id, const char *text, int64_t now_ms);
// The person's items, oldest first, one "<id>. <text>" line each, appended to lines; *n their number.
int todo_list(cb_store *s, const char *user_id, cb_buf *lines, int *n);

#endif
