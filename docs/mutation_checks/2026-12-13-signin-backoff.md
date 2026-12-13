# Mutation checks: sign-in backoff for every name (SEC2)

Change: a name with no account is counted by the same lock rule as one with an account.
A refused sign-in is 429 with Retry-After for every name.
A wrong name or password on /v1/auth/signin is 401.

Each row: the code was broken, the tests ran, the named assertion failed, and the code was restored.
Mutation 10 first survived (no test caught it).
The test signin_unknown_names_do_not_share_a_slot was added, and mutation 10 then failed it.

| # | Break | Test that failed | Assertion | Result |
|---|-------|------------------|-----------|--------|
| 1 | verify_counted: a success does not clear the count | unit_auth signin_lockout | unit_auth.c:389 BAD_LOGIN expected after a success | failed, as needed |
| 2 | check_password_at: skip unknown_count | unit_auth signin_lockout_same_for_unknown_names; unit_auth_http rate_limits | unit_auth.c:481 real.rc == ghost.rc; unit_auth_http.c:337 i == 6 | failed, as needed |
| 3 | count_failure: no cap on the lock | unit_auth signin_lockout and the same-for-unknown test | unit_auth.c:406 and :408 | failed, as needed |
| 4 | unknown_locked: always false | unit_auth signin_lockout_same_for_unknown_names; unit_auth_http rate_limits | unit_auth.c:481; unit_auth_http.c:337 | failed, as needed |
| 5 | unknown_count: no eviction when the table is full | unit_auth signin_unknown_table_is_bounded | unit_auth.c:551 keep@ is TOO_MANY | failed, as needed |
| 6 | unknown_count: evict the newest slot | unit_auth signin_unknown_table_is_bounded | unit_auth.c:554 keep@ is TOO_MANY | failed, as needed |
| 7 | auth_failed_at: BAD_LOGIN on sign-in answers 400 | unit_auth_http, unit_oidc | unit_auth_http.c:205, :207; unit_oidc.c:772 | failed, as needed |
| 8 | auth_failed_at: BAD_LOGIN on the password route answers 401 | unit_auth_http password_change | unit_auth_http.c:239 400 expected | failed, as needed |
| 9 | auth_failed_at: 429 without Retry-After | unit_auth_http rate_limits | unit_auth_http.c:339 and :351 Retry-After | failed, as needed |
| 10 | unknown_count and unknown_locked: compare the first 8 bytes only | unit_auth signin_unknown_names_do_not_share_a_slot (new) | unit_auth.c:535 BAD_LOGIN expected for the second name | failed, as needed (after the test was added) |
