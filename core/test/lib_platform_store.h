// lib_platform_store.h - the one way a platform test opens a store, with the platform's own switches.
//
// cbase's platform tests also run inside a product's build (the product's `make check` takes cbase's
// whole test machinery), where cb_main_app is the PRODUCT's app, and the store takes the product's
// switches from it at open (store.c cb_store_init): today one_account. A platform test is about the
// platform, so the store it opens has the platform's defaults whatever product links it: one_account
// off. A test of a switch sets it on the store it opened (conformance/auth.c, unit_oauth_flow.c,
// unit_oidc.c one_account_*); unit_store_switches.c proves the product's switch still reaches a store
// opened without this file.
//
// Every store a test opens goes through these (tools/repo_gate_test.sh holds the tests to it: no
// cb_store_open_* call outside this file and unit_store_switches.c).
#ifndef CB_LIB_PLATFORM_STORE_H
#define CB_LIB_PLATFORM_STORE_H

#include "store/store.h"

// rc, after setting the platform's switches on *s when the open succeeded.
static inline int t_store_platform(int rc, cb_store **s) {
    if (rc == CB_OK && s && *s) (*s)->one_account = false;
    return rc;
}

#define t_open_sqlite(path, s)               t_store_platform(cb_store_open_sqlite((path), (s)), (s))
#define t_open_sql_app(path, app, s)         t_store_platform(cb_store_open_sql_app((path), (app), (s)), (s))
#define t_open_dynamo(table, s)              t_store_platform(cb_store_open_dynamo((table), (s)), (s))
#define t_open_dynamo_with(table, fn, ud, s) t_store_platform(cb_store_open_dynamo_with((table), (fn), (ud), (s)), (s))

#endif
