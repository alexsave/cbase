// app_limits.c - what a product's handler calls to use the limits its cb_app declares
// (rate_limits.h "the app's own limits"): the buckets are rate_limits.c's, the clock is the auth clock
// and the 429 is net/refuse.c's.
#include "rate_limits.h"

#include "auth/auth.h"
#include "net/refuse.h"

bool cb_app_limit_take(cb_ctx *ctx, int limit, const char *key, int *retry_s) {
    (void)ctx;
    return cb_app_limit_at(limit, key, cb_auth_now(), retry_s, true);
}

bool cb_app_limit_peek(cb_ctx *ctx, int limit, const char *key, int *retry_s) {
    (void)ctx;
    return cb_app_limit_at(limit, key, cb_auth_now(), retry_s, false);
}

bool cb_app_limit_within(cb_ctx *ctx, int limit, const char *key, cb_http_res *res) {
    int retry = 0;
    if (cb_app_limit_take(ctx, limit, key, &retry)) return true;
    cb_refuse_limited(res, retry, false);
    return false;
}
