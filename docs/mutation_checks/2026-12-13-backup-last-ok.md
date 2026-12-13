# Mutation checks: the last good backup survives a restart

Change: the backup marker holds ok_ms, the time of the last backup that finished.
A restart reads it back, and a marker from before (no ok_ms) reads as 0.
Every backup that finishes writes the marker, with daily copies off too.

Each row: the code is broken, the test runs, the named assertion fails, and the code is restored.
Result: all five mutants failed the named test, and the code was restored.

| # | Break | Test that fails | Assertion | Result |
|---|-------|-----------------|-----------|--------|
| 1 | marker_write: leave out ok_ms | both restart tests | unit_backup_local.c:1066 and :1092 last_ok_ms | failed, as needed |
| 2 | marker_read: read ok_ms and drop it | both restart tests | unit_backup_local.c:1066 and :1092 last_ok_ms | failed, as needed |
| 3 | cb_backup_once: no marker write for a backup that is not a daily | both restart tests | unit_backup_local.c:1066 and :1092 last_ok_ms | failed, as needed |
| 4 | cb_backup_once: write the marker only when keep_days > 0 and a daily day is set | a_restart_keeps_the_last_ok_with_daily_copies_off | unit_backup_local.c:1092 last_ok_ms | failed, as needed |
| 5 | seed_history: return before marker_read when keep_days is 0 | a_restart_keeps_the_last_ok_with_daily_copies_off | unit_backup_local.c:1092 last_ok_ms | failed, as needed |
