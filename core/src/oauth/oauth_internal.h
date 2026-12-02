// oauth_internal.h - what the OAuth server's route files share (oauth_http.c, oauth_authorize.c, oauth_token.c).
// Nothing outside core/src/oauth includes it.
#ifndef CB_OAUTH_INTERNAL_H
#define CB_OAUTH_INTERNAL_H

#include "ctx.h"
#include "net/http.h"
#include "util/str.h"

#define CB_OAUTH_AUTHORIZE_BODY_MAX 8192   // POST /authorize
#define CB_OAUTH_TOKEN_BODY_MAX     4096   // POST /token and /revoke

// A JSON body a writer appended to b, with `status`, application/json and Cache-Control no-store.
void cb_oauth_send_json(cb_http_res *res, int status, cb_buf *b);
// The OAuth error body (RFC 6749 5.2) with `status`, no-store.
void cb_oauth_error(cb_http_res *res, int status, const char *error, const char *description);
// A store or server failure as an OAuth error body: a throttled store is 503 temporarily_unavailable with
// Retry-After 1 (the client sends it again), no store 503, anything else 500 server_error, logged. Never a 4xx.
void cb_oauth_server_failed(cb_http_res *res, int rc);

// The handlers the routes name (oauth_http.c lists the routes).
void cb_oauth_h_authorize_get(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res);
void cb_oauth_h_authorize_post(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res);
void cb_oauth_h_token(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res);
void cb_oauth_h_revoke(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res);

#endif
