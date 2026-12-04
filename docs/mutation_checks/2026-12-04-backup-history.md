# BK1: the backup status and the off-site hook survive a restart

providers/local/test/unit_backup_local.c, against providers/local/src/store/backup.c; each mutant rebuilt, run, and the file rewritten from a saved copy.
- marker_read leaves last_daily_ms and last_hook_ms at 0 -> `a_restart_tells_the_last_daily_and_the_off_site_step` `s.last_daily_ms == at(2026, 12, 1, 10, 0, 0, 0)`, and `a_restart_in_the_middle_of_a_day_keeps_one_daily` the same.
- the marker written without hook_owed after the daily's put -> equivalent for the tests: hook_attempt writes the debt (and the counted try) again just before the run, so dropping it from the daily's write opens only a crash during the sweep of old dailies, which no unit can stage. The pre-run write itself is checked by the next-to-last line below.
- pay_owed_hook never called -> `a_crash_before_the_hook_finished_runs_it_after_the_restart` `runs() == 2`, and `a_failed_hook_is_retried_until_it_succeeds_or_gives_up` `runs() == 2`.
- no wait between tries -> `a_failed_hook_is_retried_until_it_succeeds_or_gives_up` `runs() == 1` (at 10:04:59).
- the wait not doubled -> `a_failed_hook_is_retried_until_it_succeeds_or_gives_up` `runs() == 2` (at 10:14:59).
- never gives up (HOOK_TRIES made 1000) -> `a_failed_hook_is_retried_until_it_succeeds_or_gives_up` `runs() == 4 + 6` and the one "gave up" WARN.
- hook_tries not read back -> `a_failed_hook_is_retried_until_it_succeeds_or_gives_up` `runs() == 4 + 6` (the restart in the middle of the day).
- the day of a one-line marker not said in the status line -> `a_one_line_marker_of_before_still_parses` `"last daily 2026-12-01,"`.
- a marker without daily_ms refused -> `a_one_line_marker_of_before_still_parses` `s.dailies == 0`.
- a lost marker with today's file in the place does not owe the hook -> `a_crash_before_the_hook_finished_runs_it_after_the_restart` `runs() == 3`.
- the status line's counts not labelled "since start" -> `a_restart_tells_the_last_daily_and_the_off_site_step` `"since start ok=1 failed=0 dailies=0 off-site ok=0 off-site failed=0"`.
- seeded at the first backup instead of at configure -> `a_restart_tells_the_last_daily_and_the_off_site_step` `s.last_daily_ms == at(2026, 12, 1, 10, 0, 0, 0)` (read before any backup), and `a_restart_in_the_middle_of_a_day_keeps_one_daily` `st.last_daily_ms`.
- the WARN for an owed day that a newer daily replaces removed -> `a_failed_hook_is_retried_until_it_succeeds_or_gives_up` `said_since(seq2, CB_LOG_WARN, "2026-12-03", "never sent") == 1`.
- the try counted after the run instead of before it -> `a_crash_loop_during_the_hook_meets_the_cap` `runs() == 6` (11 on the mutant: the crash loop never meets the cap) and the one "gave up" WARN; on 852f2d16 the same two fail.
