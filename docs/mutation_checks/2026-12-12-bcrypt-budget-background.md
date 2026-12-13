# bcrypt cost 10 budget under a background process

Cause: a background process (a parent run under `taskpolicy -b` makes every child one) costs 86 to 115 ms of CPU for the hash that costs 75 ms in a normal process.
The in-thread QoS call does not change that.
`setpriority(PRIO_DARWIN_PROCESS, 0, 0)` ends the background state: 10 of 10 runs at 74 to 77 ms under `taskpolicy -b`.

core/test/unit_bcrypt.c cost_ten_budget: `T_EQ_INT(setpriority(PRIO_DARWIN_PROCESS, 0, 0), 0);` replaced by `(void)0;`.
Run under `taskpolicy -b`, the test went red at the `getpriority(PRIO_DARWIN_PROCESS, 0) == 0` check in 5 of 5 runs.
It went red at `hash_ms < 100` in 2 of 5 runs as well (hash 102 and 103 ms).

core/test/unit_bcrypt.c cost_ten_budget: the hash call at cost 11 instead of CB_BCRYPT_COST.
The test went red at the `"$2b$10$"` prefix check, at `hash_ms < 100` (140 ms) and at `verify_ms < 100` (137 ms).

The measure runs up to 10 times and stops at the first run with hash and verify under 100 ms.
core/test/unit_bcrypt.c cost_ten_budget with the hash at cost 11 (all 10 runs used): red at the `"$2b$10$"` prefix check, `hash_ms < 100` (141 ms) and `verify_ms < 100` (141 ms).
core/test/unit_bcrypt.c cost_ten_budget with each hash and verify call run twice (double the work): red at `hash_ms < 100` and `verify_ms < 100` (141 ms each, 10 runs used).
A real slowdown makes every run slow, so the retry does not hide it.
