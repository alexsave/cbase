// unit_store_switches.c - the product's store switches reach a store opened the ordinary way: one_account is
// the linked app's (cbase/app.h cb_main_app, store.c cb_store_init). Inside cbase that app is the example's
// (off); inside a product's build it is the product's, so this test asserts the product's own choice there.
// Every other platform test opens its stores through core/test/lib_platform_store.h, which sets the platform's
// defaults; this file alone opens one directly (tools/repo_gate_test.sh), to prove the switch is not lost.
#include "t.h"

#include "cbase/app.h"
#include "store/store.h"
#include "util/err.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void wipe(const char *db) {
    const char *sfx[] = { "", "-wal", "-shm" };
    for (int i = 0; i < 3; i++) {
        char p[600];
        snprintf(p, sizeof p, "%s%s", db, sfx[i]);
        unlink(p);
    }
}

static void one_account_is_the_linked_apps(void) {
    char db[512];
    const char *tmp = getenv("TMPDIR");
    snprintf(db, sizeof db, "%s/cbase-store-switches-%d.sqlite", tmp && *tmp ? tmp : "/tmp", (int)getpid());
    wipe(db);
    cb_store *s = NULL;
    T_EQ_INT(cb_store_open_sqlite(db, &s), CB_OK);
    const bool want = cb_main_app && cb_main_app->one_account;
    printf("     the linked app %s: one_account %s\n", cb_main_app && cb_main_app->name ? cb_main_app->name : "(none)",
           want ? "on" : "off");
    T_CHECK(s != NULL && s->one_account == want);
    if (s) cb_store_close(s);
    wipe(db);
}

int main(void) {
    T_RUN(one_account_is_the_linked_apps);
    return T_DONE();
}
