// unit_conf_auth_dynamo.c - the auth rows' conformance suite (core/test/conformance/auth.h) on the
// aws provider's backend, DynamoDB (rows_auth.c over store_dynamo.c), against DynamoDB Local in its
// own fresh table (`make check-dynamo`, CBASE_STORE=dynamo). Without DynamoDB Local it skips,
// saying so: the suite's SQLite run is providers/local/test/unit_conf_auth_local.c.
#include "t.h"
#include "lib_platform_store.h"

#include "conformance/auth.h"
#include "lib_dynamo_local.h"

#include <stdio.h>
#include <stdlib.h>

static cb_store *open_dynamo(void *ud) {
    (void)ud;
    char name[64];
    tdl_table_name("auth_", name, sizeof name);
    cb_store *s = NULL;
    if (tdl_create_table(name) != 0 || t_open_dynamo(name, &s) != CB_OK) return NULL;
    return s;
}

static void dynamo_conforms(void) {
    cs_backend b = { "dynamo", open_dynamo, NULL };
    int checks = 0;
    T_EQ_INT(ca_auth_run(&b, &checks), 0);
    T_CHECK(checks > 200);
}

static void dynamo_keeps_one_account(void) {
    cs_backend b = { "dynamo", open_dynamo, NULL };   // a fresh table: the rule's cases start with no account
    int checks = 0;
    T_EQ_INT(ca_one_account_run(&b, &checks), 0);
    T_CHECK(checks > 300);
}

int main(void) {
    if (!tdl_enabled()) {
        printf("skip unit_conf_auth_dynamo.c: no DynamoDB Local (CBASE_STORE=dynamo, make check-dynamo)\n");
        return 0;
    }
    T_RUN(dynamo_conforms);
    T_RUN(dynamo_keeps_one_account);
    return T_DONE();
}
