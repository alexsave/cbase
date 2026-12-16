// auth_http.h - the platform's session routes: every app's sign-up, sign-in, refresh, sign-out and
// password change, in the bytes of cbase/auth_wire.h (the server's half: auth/auth_wire.h).
//
//   POST /v1/auth/signup     CBW_SIGNUP -> 200 CBW_SESSION; with CBASE_SIGNUP_INVITES=1 the body may end in its
//                            invite, and with CBASE_RECOVERY_CODES=1 the answer is CBW_SESSION_CODES
//   POST /v1/auth/signin     CBW_SIGNIN -> 200 CBW_SESSION; 403 MUST_RESET for the operator's one-time password
//   POST /v1/auth/recover    CBW_RECOVER -> 200 CBW_SESSION: a recovery code (404 with recovery codes off) or the
//                            operator's one-time password, with the new password; every session of the account
//                            ends first (auth.h cb_auth_recover)
//   POST /v1/auth/codes      (bearer) CBW_NEW_CODES (current password) -> 200 CBW_CODES; registered only with
//                            CBASE_RECOVERY_CODES=1
//   POST /v1/auth/refresh    CBW_REFRESH -> 200 CBW_SESSION
//   POST /v1/auth/signout    (bearer) CBW_SIGNOUT -> 204
//   POST /v1/auth/password   (bearer) CBW_PASSWORD (current, new) -> 204; every other session ends
//   POST /v1/auth/oidc       CBW_OIDC -> 200 CBW_SESSION: a provider's identity signed in, or made
//                            into an account with the name it carries (auth.h cb_auth_oidc);
//                            with CBW_OIDC_LINK (bearer) -> 204: linked to the bearer's account
//
// A refusal is the platform's (net/refuse.h): an account refusal is CBW_WHY_ACCOUNT with a
// CBW_ACCOUNT_E_* code (409 for a taken name, 429 for too many attempts, 403 for a closed or full sign-up, an
// invite that does not work and a password that must be changed first, else 400), a missing or
// bad bearer CBW_WHY_AUTH (401), a body this route does not read CBW_WHY_MALFORMED (400). Every
// answer is Cache-Control no-store.
//
// A NAME IS AN ACCOUNT. The client sends the name as typed (upper-cased by the host); the server
// takes its case step (auth/names.h cb_name_case) and finds the account by the email the result
// derives: hex(SHA-256(name))[:16] "@" the app's account domain (cbase/app.h account_domain). An
// app with no account domain answers these name routes 503: it has no accounts by name.
//
// The rate limits come before any work (rate_limits.h): sign-up by address and by the whole
// process, sign-in by address and by account, refresh by address, a password change and a new set of recovery codes
// by account, recovery by address (and a one-time password by account, as a sign-in);
// a provider's sign-in by address as a sign-in, and when it carries a new account's name, as a
// sign-up too. An identity refusal is CBW_ACCOUNT_E_BAD_IDENTITY, NEEDS_NAME or NO_PROVIDER (400),
// LINKED (409); a provider whose keys cannot be had for a moment is 503 CBW_WHY_BUSY.
#ifndef CB_AUTH_HTTP_H
#define CB_AUTH_HTTP_H

#include "ctx.h"
#include "net/http.h"
#include "store/store.h"

#include <stddef.h>

// The routes above, added to ctx->router (handler.c registers them before the app's).
int cb_auth_routes(cb_ctx *ctx);

// A store or server failure answered as the platform's routes do (net/refuse.h): a request that would wait on
// the loop runs again on the pool (res->to_pool), a store throttled past its backoff is 503 BUSY, no store 503,
// and anything else 500, logged. For the other modules' routes (oauth/oauth_http.h); never 401: a check that
// could not run must not sign a client out.
void cb_auth_http_failed(cb_http_res *res, int rc);

// The email `name` (n bytes, after cb_name_case) derives under `domain` into out, NUL-terminated:
// its length, or -1 when domain is NULL or empty or the address does not fit.
int cb_auth_name_email(const char *domain, const char *name, size_t n, char out[CB_EMAIL_MAX + 1]);

#endif
