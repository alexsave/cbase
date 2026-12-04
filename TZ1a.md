BRANCH tz-find-fast (repo github.com/alexsave/cbase)
TZ1a: make cbase's zone lookup and DST test fast (a one-shot cloud job, Opus: it is measurement-led). From openloops-orch, the repo manager of github.com/alexsave/openloops, which pins cbase as a submodule. Nobody can answer questions while you run.

BRANCH
- Clone github.com/alexsave/cbase, `git fetch origin`, and create branch `tz-find-fast` from origin/main. Open a DRAFT PR against cbase main with "Status: done" (or "Status: blocked") as the body's first line.

WHY (measured on Alex's Mac with `sample`, openloops' bench_expand, 0.916 ms for each 7-day expand of 200 series)
- tz_find (lib/tz/tz.c) takes 31% of the main thread. It is a linear strcmp scan over about 597 zone names, and openloops calls it for every occurrence.
- date_day inside in_dst (lib/tz/tz.c) takes 12%. in_dst calls year_trans for three years (y-1, y, y+1) on every call, and each call converts days to civil dates again.
- tz_rule_parse takes only 1.5%, so parsing is not the problem.

WHAT TO BUILD
1. tz_find becomes a binary search over the names in sorted order.
   - The handle stays the zone's position in tz_zones[]. lib/tz/tz_test.c asserts `tz_find("America/New_York") == 0`, `tz_find("Asia/Singapore") == 4` and "the handles are positions", and callers store handles. So do NOT reorder tz_zones[]: add a generated, sorted index array (uint16_t positions sorted by name), made by the same generator that makes the zone table from lib/tz/tzdb.tsv (find it: grep the Makefile and tools/ for tzdb.tsv). Keep the zones loaded at run time from the system zoneinfo (tzhist.c, U3) in mind: if those can add names at run time, the search must cover them too. Read tzhist.c first and say in the PR how they are found.
   - Exact semantics stay: NULL gives -1, a prefix or an extension of a name gives -1, and names compare byte for byte, case-sensitive.
   - Add a unit that checks tz_find against the old linear scan for every zone name, plus 1,000 near misses (each name with one byte changed, truncated or extended), with the near misses from lib/rng.h under one named seed.
2. in_dst stops recomputing the transitions. Compute each rule's two transition instants for a year once, and reuse them across calls.
   - cbase runs threads (a server with jobs). A cache must be safe without locks on the hot path: a small `_Thread_local` cache keyed by (rule pointer, year) is acceptable, as is a per-rule table of precomputed transitions for a fixed span of years filled when the rule is parsed. Pick one by measurement, and say why in the PR.
   - A global mutable cache without thread safety is not acceptable.
   - Behaviour must not change at all. Prove it with a differential unit: the new in_dst against a copy of the old one (keep the old code in the test file) over every zone with DST, every hour from 1900 to 2100 plus the minute before and after every transition. Say the count of instants checked.
3. Bench: add (or extend) a cbase bench that times tz_find over all names and tz_local over a year of hourly instants in three zones, median of several runs. Hypothesis first: write the expected speedup before measuring, then the measured before and after numbers in the PR. The VM is not Alex's Mac, so the numbers are indicative; the repo manager re-measures on the Mac.

MUTATIONS (list each with the assertion that killed it)
- The binary search off by one (lo = mid instead of mid + 1, or the wrong comparison sign).
- The index sorted case-insensitively.
- The cache key without the year (or without the rule).
- in_dst returning the cached answer for the wrong year at a year boundary.

FILES: lib/tz/ (tz.c, tz.h only if needed, the generator and its output, tests), the Makefile lines for any new test or bench, and the bench. Nothing outside lib/tz, the generator and the bench.
ORACLE: cbase's own `make -j4 check` passes with gcc and clang (`CC=clang make -j4 check`). The repo manager reruns on Alex's Mac and then bumps openloops' pin.
When blocked: stop, push what you have, and write the problem in the PR body. Do not redesign.
