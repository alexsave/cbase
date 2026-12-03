# Mutation checks: one account, enforced by the server (one-account)

## One account (2026-12-03: one-account)

Each mutant was applied alone, the covering test rebuilt and run, the named assertion seen red, the source restored (a second's wait before the rebuild) and the test seen green again.
The store's cases are core/test/conformance/auth.c `ca_one_account_run`, run by providers/local/test/unit_conf_auth_local.c (the SQL store) and providers/aws/test/unit_conf_auth_dynamo.c (the item layout, against DynamoDB Local 3.3.1 in Docker, `. build/dynamo.env`); the routes' are core/test/unit_oidc.c, the login page's core/test/unit_oauth_flow.c (both on the SQL store).

- providers/local/src/store/store_sqlite.c: the one-account read skipped (`false &&` before the test in user_put_step) -> `one_account_refuses_a_second` user_create(&b) == CB_E_CLOSED and user_create_identity(&c, &rc) == CB_E_CLOSED (unit_conf_auth_local).
- providers/local/src/store/store_sqlite.c: the read made in its own read before the write transaction (check-then-insert: cb_sql_read of one_account_open in sq_user_create, the check in user_put_step skipped) -> `one_account_race` made == 1 (two or more accounts made by creations at once on the empty store).
- providers/local/src/store/store_sqlite.c: the read made whatever the switch (`p->s->one_account` dropped) -> `one_account_unset_makes_a_second` user_create(&b) == CB_OK (unit_conf_auth_local), and `one_account_unset_login_page` post("/authorize", ...) == 200 and users() == i + 1 (unit_oauth_flow).
- core/src/store/rows_auth.c: the one-account item written with no condition (CB_IF_ABSENT dropped) -> `one_account_race` made == 1 (unit_conf_auth_dynamo); the sequential cases stay green, since the carry-over read finds the account: the race alone holds the condition.
- core/src/store/rows_auth.c: the one-account item never written (one_account_write answers 0) -> `one_account_race` made == 1 (unit_conf_auth_dynamo).
- core/src/store/rows_auth.c: the carry-over read finds nothing (one_account_existing answers CB_OK whatever it read) -> `one_account_switched_on_over_an_account` user_create(&b) == CB_E_CLOSED (unit_conf_auth_dynamo).
- core/src/store/rows_auth.c: the account's delete keeps the one-account item (n = 2) -> `one_account_refuses_a_second` user_create_identity(&c, &rc) == CB_OK after the delete (unit_conf_auth_dynamo).
- core/src/store/rows_auth.c: user_create's refused one-account item answered as the email taken (CB_E_CONFLICT) -> `one_account_race` tk[i].rc == CB_E_CLOSED (unit_conf_auth_dynamo).
- core/src/store/rows_auth.c: user_create_identity's refused one-account item answered as the email taken -> `one_account_race` tk[i].rc == CB_E_CLOSED (unit_conf_auth_dynamo).
- core/src/store/store.c: cb_store_init sets one_account whatever the app says (true) -> `one_account_unset_makes_more` !g_ctx.store->one_account and signup("SECOND") == 200 (unit_oidc).
  The other direction (the app's true read as false) is reached by no test program: each links the example app as cb_main_app, which serves more than one person.
- core/src/auth/auth.c: cb_auth_signup passes CB_E_CLOSED up unmapped -> `one_account_signup_and_apple` signup("SECOND") == 403 and refused(CBW_WHY_ACCOUNT, CBW_ACCOUNT_E_CLOSED) (a 500 instead).
- core/src/auth/auth.c: cb_auth_oidc passes CB_E_CLOSED up unmapped -> `one_account_signup_and_apple` oidc(NULL, CBW_IDP_APPLE, 0, tok, NONCE, NULL, "APPLER") == 403 and refused(CBW_WHY_ACCOUNT, CBW_ACCOUNT_E_CLOSED).
- core/src/auth/auth_http.c: CBW_ACCOUNT_E_CLOSED answered 400 -> `one_account_signup_and_apple` signup("SECOND") == 403 and the Apple sign-in's == 403.
- core/src/auth/auth_http.c: CB_AUTH_E_CLOSED given no wire code (its case dropped from account_code) -> `one_account_signup_and_apple` signup("SECOND") == 403 and refused(CBW_WHY_ACCOUNT, CBW_ACCOUNT_E_CLOSED).
- core/src/oauth/oauth_authorize.c: the login page offers sign-up whatever cb_auth_signup_offered says -> `one_account_login_page` !body_has("Create account") (both pages after the owner's account).
- core/src/oauth/oauth_authorize.c: the sign-up step's CB_AUTH_E_CLOSED case dropped (a server error page instead) -> `one_account_login_page` post("/authorize", ...) == 403 and body_has("Sign-up is closed").

- core/src/store/rows_auth.c: the one-account item written with no condition -> `one_account_items` conds == 3 (providers/aws/test/unit_dynamo_ops.c, the scripted transport `make check` runs).
- core/src/store/rows_auth.c: an account the index lists but a consistent read no longer finds counted as held (the CB_E_NOT_FOUND skip dropped in one_seen_step) -> `one_account_items` user_create(&u) == CB_OK (the creation after a delete the index lags).
- core/src/store/rows_auth.c: the account's delete keeps the one-account item -> `one_account_items` the script's step "TransactWriteItems ... ACCOUNT#ONE" (the request lacks what the script expects).
- core/src/store/rows_auth.c: the one-account item written whatever the switch -> `one_account_unset_reads_nothing` strstr(sc_.bodies[0], "ACCOUNT#ONE") == NULL.
