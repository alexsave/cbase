# Mutation checks: the last good backup survives a restart

Change: the backup marker holds ok_ms, the time of the last backup that finished.
A restart reads it back, and a marker from before (no ok_ms) reads as 0.
Every backup that finishes writes the marker, with daily copies off too.

Each row: the code is broken, the test runs, the named assertion fails, and the code is restored.
Status: the rows are filled in when the build runs.

| # | Break | Test that fails | Assertion | Result |
|---|-------|-----------------|-----------|--------|
| 1 | marker_write: leave out ok_ms | unit_backup_local a_restart_keeps_the_last_ok | last_ok_ms after the restart | to run |
| 2 | marker_read: ignore ok_ms | unit_backup_local a_restart_keeps_the_last_ok | last_ok_ms after the restart | to run |
| 3 | cb_backup_once: no marker write for a backup that is not a daily | unit_backup_local a_restart_keeps_the_last_ok | last_ok_ms equals the 15:00 backup | to run |
| 4 | cb_backup_once: write the marker only when keep_days > 0 and a daily day is set | unit_backup_local a_restart_keeps_the_last_ok_with_daily_copies_off | last_ok_ms after the restart | to run |
| 5 | seed_history: return before marker_read when keep_days is 0 | unit_backup_local a_restart_keeps_the_last_ok_with_daily_copies_off | last_ok_ms after the restart | to run |
