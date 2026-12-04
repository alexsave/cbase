# Mutation checks: platform tests open their stores with the platform's switches (platform-tests-own-switches)

Inside a product's build cbase's platform tests ran with the product's one_account (openloops #52: unit_admin_sqlite, unit_auth_sqlite, unit_conf_auth_local, unit_oidc and conformance/auth.c refused every account after the first).
Every test now opens its stores through core/test/lib_platform_store.h (one_account off), and unit_store_switches.c proves the linked app's switch still reaches a store opened directly.

In cbase:

- core/src/store/store.c: cb_store_init sets one_account true whatever the app says -> `one_account_is_the_linked_apps` s != NULL && s->one_account == want (red, restored, green).
- tools/repo_gate_test.sh: unit_auth_sqlite.c opening its store with cb_store_open_sqlite directly -> red at `a test opens a store directly (above)`.

Inside openloops' build (one_account on; tools in scratchpad chku4fix.sh, cbase pinned to this branch):

- core/test/lib_platform_store.h: t_store_platform leaves one_account as the store opened it -> the openloops #52 failures come back (unit_admin_sqlite, unit_auth_sqlite, unit_conf_auth_local, unit_oidc).
- core/src/store/store.c: cb_store_init sets one_account false whatever the app says -> `one_account_is_the_linked_apps` red (the product's on is lost).
