# Mutation checks: the app reads the backup's status (backup-status-getter)

An app had no way to read what the server's backup last did: the status was in the local provider's private header, and the backup serve starts was a static with no getter.
`cb_backup_read_status(ctx, &st)` in `core/include/cbase/backup.h` is now the one public read, through the provider's `backup_status` hook (`cb_backup_serving_status` for serve, none for the Lambda's).
The status struct moved to that header and gained the off-site hook's last run (`last_hook_ms`, `last_hook_ok`, `last_hook_exit`) and `running`.

The test is `an_app_reads_the_status_of_the_backup_serve_runs` in providers/local/test/unit_backup_local.c, plus three asserts on the hook's last run in `the_hook_runs_after_each_daily_with_its_path`.
Each mutant below was built and run on the Mac, then the source was restored and the test was green again (35 tests, 887 checks, 0 failed).

| mutant | where | red at |
|---|---|---|
| the local provider sets no `backup_status` | providers/local/src/provider_local.c | `s.running` (line 1341) |
| `cb_backup_read_status` does not call the provider | core/src/backup_status.c | `s.running` (line 1341) |
| `last_hook_exit` always 0 | providers/local/src/store/backup.c run_hook | `s.last_hook_exit == 3` |
| `last_hook_ok` always true | providers/local/src/store/backup.c run_hook | `!s.last_hook_ok` |
| `last_hook_ms` never set | providers/local/src/store/backup.c run_hook | `s.last_hook_ms == at(2026, 12, 2, 11, 0, 0, 0)` and the app test's time window |
| `cb_backup_get_status` leaves `running` false | providers/local/src/store/backup.c | `s.running` (line 1341) |
| serve does not publish the backup it started | providers/local/src/store/backup.c cb_backup_serve_start | `b != NULL` (line 1338) |

The harness fix rode along: `a_directory_that_is_not_safe_is_refused` closes stderr to prove a failed log write does not change the answer, and the failed write left stderr's error flag set.
On macOS stdio then dropped every later line, so a failing check after that test printed only the final tally and never its `FAIL file:line` line.
The test now calls `clearerr(stderr)` after restoring descriptor 2.
Without it a green run prints 2 lines on the Mac, and with it 314; the mutant table above was read from the restored `FAIL` lines.
