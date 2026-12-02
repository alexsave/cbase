// unit_rate_limits.c - the in-memory rate limits (rate_limits.h).
//   * a peek of a key never seen answers "allowed" and leaves no bucket behind: peeks (the console's
//     gate peeks on every request) must not use table slots or evict a bucket that holds a debt.
#include "t.h"

#include "rate_limits.h"

#include <stdio.h>

// Exhaust one key, then peek far more fresh keys than the table has slots (4096): were each peek to
// insert a bucket, the exhausted key's (the oldest in its probe window) would be evicted, and
// evicted is forgiven. It must still be refused afterwards.
static void peeking_fresh_keys_evicts_nothing(void) {
    cb_limits_reset();
    const cb_limit_kind kind = CB_LIMIT_ADMIN_FAIL_IP;
    int64_t now = 1000000;
    int retry;
    for (int i = 0; i < cb_limit_rules[kind].burst; i++) T_CHECK(cb_limit_take(kind, "debtor", now, &retry));
    T_CHECK(!cb_limit_take(kind, "debtor", now, &retry));
    for (int i = 0; i < 50000; i++) {
        char key[32];
        snprintf(key, sizeof key, "fresh-%d", i);
        T_CHECK(cb_limit_peek(kind, key, now + 1 + i / 1000, &retry));
        T_EQ_INT(retry, 0);
    }
    T_CHECK(!cb_limit_take(kind, "debtor", now + 100, &retry));
    T_CHECK(retry > 0);
    // A peek of a key with a bucket still sees its tokens.
    T_CHECK(!cb_limit_peek(kind, "debtor", now + 100, &retry));
    cb_limits_reset();
}

int main(void) {
    T_RUN(peeking_fresh_keys_evicts_nothing);
    return T_DONE();
}
