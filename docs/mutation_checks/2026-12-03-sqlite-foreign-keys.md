# Mutation checks: the local store enforces foreign keys (sqlite-foreign-keys)

## Foreign keys enforced

All in providers/local/src/store/store_sqlite.c; the tests are providers/local/test/unit_foreign_keys.c.

- store_sqlite.c: `apply_schema` does not turn enforcement back on after the open's transaction -> `every_connection_enforces` `w == 1`.
- store_sqlite.c: `fail` maps SQLITE_CONSTRAINT_FOREIGNKEY to CB_E_NOT_FOUND again -> `a_dangling_child_is_refused_and_a_parent_cascades` `cb_sql_write(s, add_child, bad) == CB_E_CONFLICT`.
- store_sqlite.c: `fail` does not log the foreign key -> `a_dangling_child_is_refused_and_a_parent_cascades` `strstr(logged(seq, "foreign key"), "foreign key constraint failed")`.
- store_sqlite.c: `apply_schema` leaves enforcement on in the open's transaction (`fk_enforce(q, false)` dropped) -> `a_migration_may_rebuild_a_referenced_table` `scalar("SELECT count(*) FROM child") == 2` (the drop cascaded the children away).
- store_sqlite.c: `apply_schema` does not call `foreign_key_check` before the COMMIT -> `a_migration_that_leaves_a_dangling_child_fails_the_open` `open_migs(LEAVE, 3, &s) == CB_E_STATE`.
- store_sqlite.c: `foreign_key_check` answers CB_OK on a violation -> `a_migration_that_leaves_a_dangling_child_fails_the_open` `open_migs(LEAVE, 3, &s) == CB_E_STATE`, and `a_database_that_breaks_its_schema_is_refused` `open_app(&SCHEMA_APP, &s) == CB_E_STATE`.
- store_sqlite.c: the message gives the total less one -> `a_database_that_breaks_its_schema_is_refused` `strstr(m, "3 row(s)")`.
- store_sqlite.c: the list names six rows (FK_NAMED 6) -> `a_database_that_breaks_its_schema_is_refused` `strstr(m, "child rowid 6") == NULL`.
- store_sqlite.c: the check before the migrations dropped (`migrating` false) -> `what_the_database_held_is_not_blamed_on_a_migration` `*logged(seq, "app migrations") == 0`.
- store_sqlite.c: the message of a migrating open without the migrations' range -> `a_migration_that_leaves_a_dangling_child_fails_the_open` `strstr(logged(seq, "app migrations 2..3: foreign key violation at commit"), "2..3")`.
