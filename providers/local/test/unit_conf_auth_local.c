// unit_conf_auth_local.c - the auth rows' conformance suite (core/test/conformance/auth.h) on the
// local provider's backend, SQLite, in a fresh file. The DynamoDB run is
// providers/aws/test/unit_conf_auth_dynamo.c (`make check-dynamo`).
#include "t.h"
#include "lib_proc.h"
#include "lib_platform_store.h"

#include "conformance/auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static char g_db[512];

// A database named for the suite, in a fresh directory of its own (tp_tempdir: removed at exit).
static void use_db(const char *name) {
    char dir[400];
    T_EQ_INT(tp_tempdir(dir, sizeof dir), 0);
    snprintf(g_db, sizeof g_db, "%s/conf-%s.sqlite", dir, name);
}

static cb_store *open_sqlite(void *ud) {
    (void)ud;
    cb_store *s = NULL;
    return t_open_sqlite(g_db, &s) == CB_OK ? s : NULL;
}

static void sqlite_conforms(void) {
    use_db("auth");
    cs_backend b = { "sqlite", open_sqlite, NULL };
    int checks = 0;
    T_EQ_INT(ca_auth_run(&b, &checks), 0);
    T_CHECK(checks > 200);
}

static void sqlite_keeps_passkeys(void) {
    use_db("passkey");
    cs_backend b = { "sqlite", open_sqlite, NULL };
    int checks = 0;
    T_EQ_INT(ca_passkey_run(&b, &checks), 0);
    T_CHECK(checks > 40);
}

static void sqlite_keeps_one_account(void) {
    use_db("one");
    cs_backend b = { "sqlite", open_sqlite, NULL };
    int checks = 0;
    T_EQ_INT(ca_one_account_run(&b, &checks), 0);
    T_CHECK(checks > 300);
}

int main(void) {
    T_RUN(sqlite_conforms);
    T_RUN(sqlite_keeps_passkeys);
    T_RUN(sqlite_keeps_one_account);
    return T_DONE();
}
