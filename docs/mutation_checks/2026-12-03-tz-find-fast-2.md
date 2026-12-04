# lib/tz: in_dst computes only the transitions an answer needs, per call

This replaces the memo records of tz-find-fast-2's first commit (the cache key, `same_date`, the planted entries and the two threads), since the memo is gone.
Each mutant was applied alone to the file named, then tz_fast_test was built and run, and the file was restored by rewriting it and touching it after 1.2 s.

- lib/tz/tz.c `trans`: the window is y..y+2 instead of y-1..y+1 (`c->y + i`): killed by tz_fast_test.c:265 [in_dst hourly 1900-2100], :285 [in_dst at transitions], :307 [in_dst at year boundaries], :348 [tz_rule_utc_ms against the old conversion], :445 and :446 [every zone near its transitions and New Years], :469 and :470 [every zone at the edges of the supported range].
- lib/tz/tz.c `std_year`: the instant's year read a day late (`fdiv(...) - 1`), which files the instants of local January 1 under the year before: equivalent. Both windows hold the year before and the year of the instant, and the last transition at or before an instant on January 1 is in one of those two, so the answer cannot change (the reason #139 gives for its own year-boundary mutant).
- lib/tz/tz.c `tz_rule_utc_ms`: t_dst always read in t's year (`if (delta > 1000000)` for the same-month test): killed by tz_fast_test.c:348 [tz_rule_utc_ms against the old conversion] (the made-up rules with a day of DST, whose t and t_dst are a day apart).
- lib/tz/tz.c `dst_at`: the year after never read (`0 &&` before `trans(c, 2, k)`): killed by :265, :285, :307, :348.
- lib/tz/tz.c `trans`: start and end swapped for a southern rule (`k ^ (r->start.m > r->end.m)`): killed by :265, :285, :307, :348, :445, :446, :469, :470.
- lib/tz/tz.c `trans`: every transition a second late (`+ 1`): killed by :265, :285, :307, :348, :445, :446, :496 [every zone at random instants].
- lib/tz/tz.c `dst_at`: a tie at one second goes to the end (`yi[0] < yi[1]`): killed by :265, :285, :307, :348 (the made-up all-year-DST rule, whose end each New Year is the next start to the second).
- lib/tz/tz.c `TZ_YEAR_STEP` 370 days, past the proven 359: killed by :265, :285, :307, :348.
- lib/tz/tz.c `tz_find`: `lo = mid` for `lo = mid + 1`, re-run against this commit: killed by the watchdog, "tz_fast: FAIL tz_find: no answer within 20 s (a search that does not narrow)".
- lib/tz/tzhist.c: the `tz_zone_order` line sorted case-insensitively, re-run against this commit: killed by tz_fast_test.c:132 [tz_find index] "tz_zone_order's names ascend strictly in byte order" and :145 [tz_find every name].
- tools/tz_gen.py `zone_order` sorted case-insensitively, re-run against this commit: killed by `tz_gen.py --self-test`: "zone_order(['Etc/UTC', 'EST5EDT', 'Egypt']) is [2, 1, 0], want [1, 2, 0]".
