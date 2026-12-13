# Mutation checks: sign-in backoff for every name (SEC2)

Status: PLANNED. The checks are not run yet. Fill in the results when they run.

Change: a name with no account is counted by the same lock rule as one with an account.
A refused sign-in is 429 with Retry-After for every name.
A wrong name or password on /v1/auth/signin is 401.

For each row: break the code, run the test, confirm it fails on the stated assertion, restore the code.

| # | Break | Test that must fail | Assertion | Result |
|---|-------|---------------------|-----------|--------|
| 1 | In cb_auth_signin_r, a success does not clear the count (remove the signin_fails_clear call in verify_counted) | unit_auth signin_lockout | five free failures again after a success | not run |
| 2 | check_password_at: skip unknown_count for an unknown name | unit_auth signin_lockout_same_for_unknown_names | ghost.rc[5 + 3j] is TOO_MANY | not run |
| 3 | count_failure: remove the cap (no CB_AUTH_LOCK_MAX_MS) | unit_auth signin_lockout_same_for_unknown_names | retry of step 5 is 899 | not run |
| 4 | unknown_locked: always return false | unit_auth signin_lockout_same_for_unknown_names and unit_auth_http rate_limits (DORA) | TOO_MANY / 429 at the seventh try | not run |
| 5 | unknown_count: no eviction (stop adding when the table is full) | unit_auth signin_unknown_table_is_bounded | keep@ is not locked, or used is not CB_AUTH_UNKNOWN_SLOTS | not run |
| 6 | unknown_count: evict the newest instead of the oldest | unit_auth signin_unknown_table_is_bounded | keep@ is TOO_MANY after one-more@ | not run |
| 7 | auth_failed_at: BAD_LOGIN on sign-in answers 400 | unit_auth_http, unit_oidc, unit_auth_sqlite | 401 expected | not run |
| 8 | auth_failed_at: BAD_LOGIN on the password route answers 401 | unit_auth_http password_change | 400 expected | not run |
| 9 | auth_failed_at: TOO_MANY without Retry-After | unit_auth_http rate_limits | Retry-After 30 or 29 | not run |
| 10 | unknown_count: key the slot by the first 8 bytes only (names share a slot) | unit_auth signin_lockout_same_for_unknown_names | ghost2 or real lock differs | not run |
