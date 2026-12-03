// unit_conf_passkey_fake.c - the passkey rows' conformance cases (core/test/conformance/auth.h ca_passkey_run) on the
// tests' in-RAM store (lib_auth_fakestore.c), so the store the OAuth tests run on keeps the rules the SQL store's
// run (providers/local/test/unit_conf_auth_local.c) holds: the tests are only as good as their store.
#include "t.h"

#include "conformance/auth.h"
#include "lib_auth_fakestore.h"

static cb_store *open_fake(void *ud) {
    (void)ud;
    return auth_fakestore_new();
}

static void fake_keeps_passkeys(void) {
    cs_backend b = { "fake", open_fake, NULL };
    int checks = 0;
    T_EQ_INT(ca_passkey_run(&b, &checks), 0);
    T_CHECK(checks > 40);
}

int main(void) {
    T_RUN(fake_keeps_passkeys);
    return T_DONE();
}
