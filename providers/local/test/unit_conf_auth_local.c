// unit_conf_auth_local.c - the auth rows' conformance suite (core/test/conformance/auth.h) on the
// local provider's backend, SQLite, in a fresh file. The DynamoDB run is
// providers/aws/test/unit_conf_auth_dynamo.c (`make check-dynamo`).
#include "t.h"
#include "lib_platform_store.h"

#include "conformance/auth.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static char g_db[512];

static cb_store *open_sqlite(void *ud) {
    (void)ud;
    cb_store *s = NULL;
    return t_open_sqlite(g_db, &s) == CB_OK ? s : NULL;
}

static void sqlite_conforms(void) {
    const char *tmp = getenv("TMPDIR");
    snprintf(g_db, sizeof g_db, "%s/cbase-conf-auth-%d.sqlite", tmp && *tmp ? tmp : "/tmp", (int)getpid());
    unlink(g_db);
    cs_backend b = { "sqlite", open_sqlite, NULL };
    int checks = 0;
    T_EQ_INT(ca_auth_run(&b, &checks), 0);
    T_CHECK(checks > 200);
    char side[600];
    unlink(g_db);
    snprintf(side, sizeof side, "%s-wal", g_db);
    unlink(side);
    snprintf(side, sizeof side, "%s-shm", g_db);
    unlink(side);
}

static void sqlite_keeps_passkeys(void) {
    snprintf(g_db, sizeof g_db, "%s/cbase-conf-passkey-%d.sqlite", getenv("TMPDIR") && *getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", (int)getpid());
    unlink(g_db);
    cs_backend b = { "sqlite", open_sqlite, NULL };
    int checks = 0;
    T_EQ_INT(ca_passkey_run(&b, &checks), 0);
    T_CHECK(checks > 40);
    char side[600];
    unlink(g_db);
    snprintf(side, sizeof side, "%s-wal", g_db);
    unlink(side);
    snprintf(side, sizeof side, "%s-shm", g_db);
    unlink(side);
}

static void sqlite_keeps_one_account(void) {
    snprintf(g_db, sizeof g_db, "%s/cbase-conf-one-%d.sqlite", getenv("TMPDIR") && *getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", (int)getpid());
    unlink(g_db);
    cs_backend b = { "sqlite", open_sqlite, NULL };
    int checks = 0;
    T_EQ_INT(ca_one_account_run(&b, &checks), 0);
    T_CHECK(checks > 300);
    char side[600];
    unlink(g_db);
    snprintf(side, sizeof side, "%s-wal", g_db);
    unlink(side);
    snprintf(side, sizeof side, "%s-shm", g_db);
    unlink(side);
}

int main(void) {
    T_RUN(sqlite_conforms);
    T_RUN(sqlite_keeps_passkeys);
    T_RUN(sqlite_keeps_one_account);
    return T_DONE();
}
