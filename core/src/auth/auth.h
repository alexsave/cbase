// auth.h - accounts and sessions: what GoTrue did, behind the routes in
// auth_http.h.
//
// Email + password only (the clients derive the email from the username:
// hex(SHA-256(UPPER(name)))[:16] + "@" + the app's account_domain). An access token is an
// signed token (jwt.h: a fixed binary layout, HMAC-SHA256, not a JWT) valid CBASE_JWT_TTL seconds; a refresh token is 32 random
// bytes, base64url, stored only as its SHA-256 and rotated on every use. A
// username containing '%' is refused (that prefix is reserved for an app's own names).
#ifndef CB_AUTH_H
#define CB_AUTH_H

#include "ctx.h"
#include "jwt.h"
#include "net/http.h"
#include "store/store.h"
#include "auth/codes.h"

// Who a verified request is.
typedef struct cb_user {
    cb_uuid id;
    char    email[CB_EMAIL_MAX + 1];
    char    username[CB_USERNAME_MAX + 1];
    cb_uuid session_id;
    // The OAuth token's audience and scope (jwt.h), "" for a first-party user (every user the
    // first-party entries below return, and a socket's).
    char    aud[CB_JWT_AUD_MAX + 1];
    char    scope[CB_JWT_SCOPE_MAX + 1];
    int64_t expires_at;   // the token's exp, seconds since the epoch (cb_auth_verify_token; 0 otherwise)
} cb_user;

// What a sign-in, sign-up or refresh hands back (GoTrue's session object).
typedef struct {
    char    access_token[CB_JWT_MAX];
    char    refresh_token[64];      // base64url of 32 random bytes
    int     expires_in;             // seconds
    int64_t expires_at;             // seconds since the epoch
    cb_user user;
    int64_t user_created_at;        // ms, for the user object in the body
    int64_t last_sign_in_at;        // ms
} cb_session;

// Refusal codes beyond the common ones, for auth_http's error bodies.
#define CB_AUTH_E_EXISTS        (-101)  // signup: the email is registered ("user_already_exists")
#define CB_AUTH_E_BAD_LOGIN     (-102)  // signin: wrong email or password ("invalid_credentials")
#define CB_AUTH_E_WEAK_PASSWORD (-103)  // under 8 characters, common, or the username ("weak_password")
#define CB_AUTH_E_BAD_USERNAME  (-104)  // empty, too long, or containing '%'
#define CB_AUTH_E_BAD_REFRESH   (-105)  // unknown refresh token, or its user is gone ("refresh_token_not_found")
#define CB_AUTH_E_REFRESH_USED  (-106)  // a consumed or revoked token: the session is now revoked ("refresh_token_already_used")
#define CB_AUTH_E_SAME_PASSWORD (-107)  // change password: the new one is the old one ("same_password")
#define CB_AUTH_E_BAD_EMAIL     (-108)  // signup: not an address ("email_address_invalid")
#define CB_AUTH_E_LONG_PASSWORD (-109)  // over 72 bytes, which bcrypt would silently cut ("validation_failed")
#define CB_AUTH_E_TOO_MANY      (-110)  // signin: the account is locked for failed attempts, or a rate limit (rate_limits.h)
#define CB_AUTH_E_BAD_IDENTITY  (-111)  // oidc: the provider's token did not verify, or was used already
#define CB_AUTH_E_NEEDS_NAME    (-112)  // oidc: no account has the identity, and no name came to make one
#define CB_AUTH_E_LINKED        (-113)  // oidc link: the identity is another account's
#define CB_AUTH_E_NO_PROVIDER   (-114)  // oidc: the provider is not configured
#define CB_AUTH_E_BAD_SCOPE     (-115)  // oauth refresh: a scope the session's grant does not hold (invalid_scope)
#define CB_AUTH_E_BAD_RESOURCE  (-116)  // oauth refresh: a resource other than the session's grant's (invalid_target)
#define CB_AUTH_E_CLOSED        (-117)  // signup, oidc: the product serves one person and has them (cb_app one_account)
#define CB_AUTH_E_INVITE        (-118)  // signup, oidc: invites are on, and no unused, unexpired invite came (CBASE_SIGNUP_INVITES)
#define CB_AUTH_E_FULL          (-119)  // signup, oidc: the store holds CBASE_MAX_ACCOUNTS accounts
#define CB_AUTH_E_MUST_RESET    (-120)  // signin: the password is right, and it is the operator's one-time
                                        // password: a new one must be chosen first (cb_auth_recover)

// Passwords (sign-up and a change; sign-in takes any password, so an account
// made under an older rule still signs in): at least CB_AUTH_PASSWORD_MIN
// characters, at most 72 bytes, and not one of the most common passwords nor
// the username itself (case aside).
#define CB_AUTH_PASSWORD_MIN 8
// Is pw one of the embedded most-common passwords (any case)? passwords.c.
bool cb_auth_password_common(const char *pw);

// Guessing one account's password (security finding H1). A wrong password
// at an account counts in the table (store.h signin_fails); after
// CB_AUTH_FAIL_FREE of them, none CB_AUTH_FAIL_WINDOW_MS after the one
// before (a quiet window starts the count again), each further one
// locks the account for CB_AUTH_LOCK_BASE_MS, doubling, at most
// CB_AUTH_LOCK_MAX_MS. While locked, a sign-in is refused CB_AUTH_E_TOO_MANY
// at once, with no bcrypt and no write, whatever the password: a guess
// learns nothing, and costs one read. A name with no account is counted by
// the same rule, in memory (CB_AUTH_UNKNOWN_SLOTS names, the one heard from
// longest ago out first), so the refusal, its time and its Retry-After are
// the same for a name that exists and one that does not. A sign-in that
// succeeds clears the count.
#define CB_AUTH_FAIL_FREE       5
#define CB_AUTH_FAIL_WINDOW_MS  (15LL * 60 * 1000)
#define CB_AUTH_LOCK_BASE_MS    (30LL * 1000)
#define CB_AUTH_LOCK_MAX_MS     (15LL * 60 * 1000)
#define CB_AUTH_UNKNOWN_SLOTS   1024   // names with no account that the count holds at once

// Uses ctx->store and ctx->cfg (secret, TTL, public URL). CB_OK and *out.
int  cb_auth_new(cb_ctx *ctx, cb_auth **out);
void cb_auth_free(cb_auth *a);

// The user a request's "Authorization: Bearer <jwt>" names. CB_OK, CB_E_AUTH
// (no token, a bad signature, expired), or CB_E_NOMEM when the check itself
// could not run (jwt.h): a 5xx, never "signed out". The token's session and
// user are read (two point reads): a token of a session that ended (signed
// out, revoked, a password changed elsewhere, past its end) or of a deleted
// account is CB_E_AUTH at once, not at its expiry. Under cb_auth_hold_sessions
// a session already found live reads nothing. Without a store only the
// signature and expiry are checked.
//
// THE AUDIENCE RULE (one owner, auth.c verify_as): these two are the FIRST-PARTY entries, and every
// route of this server that takes a token uses them. They refuse (CB_E_AUTH) a token whose audience
// is not empty, so an OAuth token (jwt.h version 2) is never a first-party session. The OAuth entries
// below do exactly the same checks (signature, expiry, session live, account exists) and take only
// a token with an audience; they fill out->aud and out->scope. Whether that audience is the right
// resource is the caller's (oauth.h).
int cb_auth_verify_bearer(cb_auth *a, const cb_http_req *req, cb_user *out);
int cb_auth_verify_token(cb_auth *a, const char *jwt, cb_user *out);
// A socket's request (http.h auth_user) is a first-party user, so the OAuth entry refuses it.
int cb_auth_verify_oauth_bearer(cb_auth *a, const cb_http_req *req, cb_user *out);
int cb_auth_verify_oauth_token(cb_auth *a, const char *jwt, cb_user *out);
// Does the session (and account) of a verified user still stand? CB_OK, CB_E_AUTH
// (ended, revoked, past its end, or the account is gone), or the store's failure.
int cb_auth_session_live(cb_auth *a, const cb_user *u);
// Where one process makes every write to the sessions and accounts (cbase serve), a session a check
// found live is held in memory and the next check of it reads nothing; every write here that ends a
// session takes it out first-hand, so revocation stays instant. boot.c turns it on for such a provider
// (provider.h CB_PROV_ONE_PROCESS). A write made around this module (an admin SQL write) calls
// cb_auth_forget_sessions, after which each session is read once again.
void cb_auth_hold_sessions(cb_auth *a);
void cb_auth_forget_sessions(cb_auth *a);

// Tests only: one more failure at a name with no account at `now`, with no bcrypt; and how many
// of the CB_AUTH_UNKNOWN_SLOTS slots hold a name.
void cb_auth_test_unknown_fail(cb_auth *a, const char *email, int64_t now);
int  cb_auth_test_unknown_used(cb_auth *a);

// A new account, signed in. CB_AUTH_E_CLOSED when the product serves one person and the store holds their
// account (cb_app one_account; the store decides it, store.h user_create); CB_AUTH_E_FULL at the account cap;
// CB_AUTH_E_INVITE when invites are on (it takes none: cb_auth_signup_with does).
int cb_auth_signup(cb_auth *a, const char *email, const char *password, const char *username, cb_session *out);
// Whether a sign-up is worth offering: false only when the product serves one person and the store answers
// that it holds an account. A page's choice to show the form, never the rule: the store still refuses
// (cb_auth_signup's CB_AUTH_E_CLOSED) whatever this said a moment before.
bool cb_auth_signup_offered(cb_auth *a);

// SIGN-UP AND RECOVERY (docs/OAUTH.md "Invites, the account cap, recovery codes and the operator's reset";
// config.h CBASE_SIGNUP_INVITES, CBASE_MAX_ACCOUNTS, CBASE_RECOVERY_CODES; store.h, schema 14).
//
// Boot's check, after the store opens: the cap given to the store (cb_store max_accounts), and a setting that
// is on refused, with a sentence in err, when the store lacks the entries that keep it (store.h user_create_with
// and the seven after it: the item layout). CB_OK, or CB_E_INVALID.
int cb_auth_features_check(cb_ctx *ctx, char *err, size_t cap);
bool cb_auth_invites_on(const cb_auth *a);
bool cb_auth_recovery_on(const cb_auth *a);
// A set of recovery codes as shown, once: CB_RECOVERY_CODES of them, or none (n 0).
typedef struct {
    int  n;
    char code[CB_RECOVERY_CODES][CB_CODE_TEXT];
} cb_recovery_set;
// What a sign-up takes and gives beside its name and password.
typedef struct {
    const char      *invite;   // the invite as typed; NULL or "" for none (refused CB_AUTH_E_INVITE when invites are on)
    cb_recovery_set *codes;    // with recovery codes on, the account's new codes; NULL: none are made
    cb_user_row     *row;      // the new account's row, when not NULL
} cb_signup_opts;
// cb_auth_signup with o (NULL: none), and a session only when out is not NULL. Refused as cb_auth_signup is, and
// CB_AUTH_E_INVITE (an invite that is not one, used, past its time or missing: one answer, read before the name
// is, so it never says whether the name is taken) and CB_AUTH_E_FULL. The invite is used in the account's own
// write, so a refusal spends none.
int cb_auth_signup_with(cb_auth *a, const char *email, const char *password, const char *username, const cb_signup_opts *o,
                        cb_session *out);
// A sign-in with a recovery code (CB_RECOVER_CODE) or with the operator's one-time password (CB_RECOVER_RESET),
// and the new password the person chose, in one write (store.h user_recover): the code is used, the password set,
// the reset mark cleared, and every session of the account ended (its sockets closed). CB_OK, the row in *row (if
// given) and a new session in *out (if given). Refused: CB_AUTH_E_BAD_LOGIN for a wrong name, code or password,
// one answer for every name, and a recovery code at an account the operator has not reset is no one-time
// password; CB_AUTH_E_WEAK_PASSWORD and CB_AUTH_E_LONG_PASSWORD for the new password (judged before anything is
// read, against `username`, the name as typed); CB_AUTH_E_TOO_MANY with *retry_s: a recovery code counts
// CB_AUTH_RECOVER_FAILS wrong ones at a name in an hour and then refuses that name's codes for
// CB_AUTH_RECOVER_LOCK_MS, whatever the code (counted in the store for every name, one with no account too); a
// one-time password is counted as a sign-in's password is. CB_E_STATE with no store, or with CB_RECOVER_CODE and
// recovery codes off.
#define CB_RECOVER_CODE  1
#define CB_RECOVER_RESET 2
#define CB_AUTH_RECOVER_FAILS   5
#define CB_AUTH_RECOVER_LOCK_MS (60LL * 60 * 1000)
int cb_auth_recover(cb_auth *a, int how, const char *email, const char *username, const char *secret, const char *new_password,
                    cb_user_row *row, cb_session *out, int *retry_s);
// The new password after the operator's reset, for a caller that has checked the one-time password itself (the
// login page: its check answered CB_AUTH_E_MUST_RESET and its form token names the account): as cb_auth_recover,
// with no code, and refused CB_AUTH_E_BAD_LOGIN when the account carries no reset mark (any more).
int cb_auth_reset_finish(cb_auth *a, const char *user_id, const char *new_password, cb_user_row *row);
// A signed-in person's new set of recovery codes, after their current password (counted as a password change's
// is): the old set is gone in the same write. CB_OK and *out, CB_AUTH_E_BAD_LOGIN, CB_AUTH_E_TOO_MANY with
// *retry_s, CB_E_STATE when recovery codes are off.
int cb_auth_new_codes(cb_auth *a, const cb_user *u, const char *current, cb_recovery_set *out, int *retry_s);
// The operator's reset (POST /admin/api/users/reset, `cbase reset-user`): a new one-time password, in one write
// with the end of every session, the delete of every passkey and recovery code, and the mark that makes the next
// password sign-in choose a new password (store.h user_reset). CB_OK and the password, shown once, in one_time;
// CB_E_NOT_FOUND, CB_E_NOTIMPL on a store without the entry. The sockets of the ended sessions close.
int cb_auth_operator_reset(cb_auth *a, const char *user_id, char one_time[CB_CODE_TEXT]);
// The same write on a store with no cb_auth beside it (the subcommand): no session table to empty, no sockets.
int cb_auth_store_reset(cb_store *s, const char *user_id, char one_time[CB_CODE_TEXT]);
// n (1 to CB_INVITES_MAX) new invites, each good for CB_INVITE_TTL_MS from now_ms, as shown, into out: only their
// hashes are kept. CB_OK, CB_E_INVALID for n out of range, CB_E_NOTIMPL on a store without invites.
#define CB_INVITES_MAX   100
#define CB_INVITE_TTL_MS (14LL * 24 * 3600 * 1000)
int cb_auth_invites_make(cb_store *s, int n, int64_t now_ms, char (*out)[CB_CODE_TEXT]);

int cb_auth_signin(cb_auth *a, const char *email, const char *password, cb_session *out);
// As cb_auth_signin. On CB_AUTH_E_TOO_MANY (the name is locked), *retry_s (if given) is the whole
// seconds until the lock ends, at least 1: the answer's Retry-After. It is not written otherwise.
int cb_auth_signin_r(cb_auth *a, const char *email, const char *password, cb_session *out, int *retry_s);
// The sign-in's password check alone, for a login page that begins no session (the OAuth
// authorization page): the same code cb_auth_signin runs first, so the lockout (CB_AUTH_E_TOO_MANY
// while locked, with no bcrypt and no write), the bcrypt spent on an unknown email, the counting of
// each wrong password and the clearing on success are one rule. CB_AUTH_E_MUST_RESET (and the row in *out)
// when the password is right and the operator reset it (store.h user_must_reset). CB_OK and the account's row in *out,
// or the codes cb_auth_signin answers (CB_AUTH_E_BAD_LOGIN, CB_AUTH_E_TOO_MANY, CB_E_STATE with no
// store, a store's failure; *out is not written on a refusal). It does NOT write last_sign_in_at:
// nothing has been consented to yet, and cb_auth_signin writes it only after this succeeds.
int cb_auth_check_password(cb_auth *a, const char *email, const char *password, cb_user_row *out);
// As cb_auth_check_password. On CB_AUTH_E_TOO_MANY, *retry_s (if given) is cb_auth_signin_r's.
int cb_auth_check_password_r(cb_auth *a, const char *email, const char *password, cb_user_row *out, int *retry_s);
// A session ends by itself this long after it began, refreshed or not
// (store.h cb_session_row): an absolute lifetime, then a sign-in again.
#define CB_AUTH_SESSION_MS (180LL * 24 * 3600 * 1000)
// A spent refresh token is kept this long after its first use, for reuse
// detection; then the table's TTL removes it (security finding M2).
#define CB_AUTH_SPENT_TOKEN_MS (7LL * 24 * 3600 * 1000)
// A consumed token presented again within this window of its first use is a
// retry, answered with a new pair (GoTrue's REFRESH_TOKEN_REUSE_INTERVAL, 10 s).
#define CB_AUTH_REUSE_GRACE_MS 10000
// The first-party refresh (POST /v1/auth/refresh): a first-party refresh token only. A token the OAuth
// endpoint issued (the "o1." prefix, below) is CB_AUTH_E_BAD_REFRESH at once, before any row is read.
int cb_auth_refresh(cb_auth *a, const char *refresh_token, cb_session *out);
// The clock auth reads (cb_now_ms); a test seam.
extern int64_t (*cb_auth_now)(void);
// SESSIONS OF THE OAUTH SERVER (oauth/oauth.h, docs/history/OAUTH_PLAN.md section 5): the same sessions
// (the 180-day cap, session_gen, rotation, the grace, reuse detection, revocation: one code path), with an
// audience and a scope. Each OAuth session has a grant row (store.h cb_oauth_grant_row: client, resource,
// scope, ending with the session), and its access tokens are version 2 (jwt.h) with the resource as aud, which
// only the OAuth verify entries take. Its refresh tokens are "o1." and the usual 43 base64url characters
// (hashed whole), which only cb_auth_oauth_refresh takes.
//
// A new session for `u` for `client_id`, `resource` and `scope` (blank-separated, may be empty): the session,
// its grant row and the first pair; the account's last sign-in moves. CB_OK and *out (out->user.aud and .scope
// say what the token carries), CB_E_INVALID for an empty client or resource or one past its row's size, or the
// store's failure.
int cb_auth_oauth_begin(cb_auth *a, const cb_user_row *u, const char *client_id, const char *resource, const char *scope,
                        cb_session *out);
// Rotates an "o1." refresh token (as cb_auth_refresh does, the same code), then holds the session's grant to
// the ask. Refused CB_AUTH_E_BAD_REFRESH: a token without the prefix (a first-party one, read from no row), an
// unknown or unusable one, a client other than the grant's (the session is not revoked), and a session with
// no grant row (the session is revoked); CB_AUTH_E_REFRESH_USED as cb_auth_refresh answers; CB_AUTH_E_BAD_RESOURCE
// when `resource` (NULL: not asked) is not the grant's; CB_AUTH_E_BAD_SCOPE when `scope` (NULL: the grant's) holds
// a token the grant's does not (a refresh may narrow, never widen). The session's end does not move. A refusal
// after the rotation (the client, the resource, the scope) gives the token back (store.h refresh_unspend): it is the
// ask's fault, not the token's, so the right caller can still use it, and a wrong client_id cannot burn another's.
int cb_auth_oauth_refresh(cb_auth *a, const char *refresh_token, const char *client_id, const char *resource,
                          const char *scope, cb_session *out);
// One session ended, as a local logout does it (the write, the held sessions, the sockets). CB_OK, or the
// store's failure.
int cb_auth_oauth_revoke_session(cb_auth *a, const char *session_id, const char *user_id);
// RFC 7009: the session of the token ended. An "o1." refresh token names its session by its row; an access
// token (an OAuth one that verifies) by its claims. Any other token, an unknown one, an expired one: CB_OK, and
// nothing is revoked, so a caller answers 200 for any. The store's failure otherwise. With `client_id` (NULL: any
// client's), a token whose session was issued to another client is none of that client's to revoke: CB_OK, nothing
// revoked, and a refresh token looked at to find out is given back (refresh_unspend), not spent.
int cb_auth_oauth_revoke_token(cb_auth *a, const char *token, const char *client_id);

// Logout (NW_SIGNOUT's scope): LOCAL ends this session, GLOBAL every session
// of the user, each in one write that every refresh reads consistently. The
// session's access tokens stop verifying at once and its open sockets are closed.
typedef enum { CB_LOGOUT_LOCAL, CB_LOGOUT_GLOBAL } cb_logout_scope;
int cb_auth_logout(cb_auth *a, const cb_user *u, cb_logout_scope scope);
// A password change: the current password must be right (counted as a
// sign-in is, so it can lock the account), the new one must pass the rules,
// and every OTHER session ends in the same write (security finding M1).
int cb_auth_change_password(cb_auth *a, const cb_user *u, const char *current, const char *new_password);
// As cb_auth_change_password. On CB_AUTH_E_TOO_MANY, *retry_s (if given) is cb_auth_signin_r's.
int cb_auth_change_password_r(cb_auth *a, const cb_user *u, const char *current, const char *new_password,
                              int *retry_s);
// Deletes the account (store user_delete). delete-account calls this AFTER the
// app layer has redacted the user from every product row (cbase/app.h delete_account).
// First every grant the account's identities hold at their providers is revoked
// (oidc.h cb_oidc_revoke; the App Store's rule for Sign in with Apple), each tried
// twice; one that still fails is logged as an ERROR and counted
// (cb_auth_revoke_failures), and the account is deleted all the same: whoever asked
// for their account to go gets that, and the grant lapses at the provider unused.
// The identities not being readable (the store's failure) fails the delete before
// anything is deleted, so its retry still finds and revokes every grant.
int cb_auth_delete_user(cb_auth *a, const char *user_id);
// Revocations that failed since the process started (above).
int64_t cb_auth_revoke_failures(void);

// SIGN-IN WITH AN IDENTITY PROVIDER (oidc.h): the provider's ID token, the raw
// nonce it was asked for, the authorization code when the client has one, and,
// for an identity no account has yet, the name a new account takes (as
// cb_name_case left it) with the email it derives (auth_http.h
// cb_auth_name_email). The rules:
//   * an identity is an account's by (provider, subject) alone, the identities
//     table's; an email never links one, verified or not (a private relay
//     address is the provider's to give, and is kept as given);
//   * a known identity signs in to its account; an unknown one with a name
//     makes the account and the identity in one write (store.h
//     user_create_identity), with no password, so the name's password sign-in
//     refuses as any wrong password does; without a name it is
//     CB_AUTH_E_NEEDS_NAME, which spends nothing, so the client asks for a
//     name and sends the same token again;
//   * the token is used once (store.h once_claim of its hash, held until it
//     expires): a second use is CB_AUTH_E_BAD_IDENTITY;
//   * the grant (the code exchanged for the provider's refresh token, sealed)
//     is taken when the identity holds none and a code came, and kept for the
//     account's delete; a failed exchange is logged and does not fail the
//     sign-in (the next sign-in's code tries again).
typedef struct {
    int         idp;   // cbase/auth_wire.h CBW_IDP_*
    const char *id_token;
    size_t      id_token_len;
    const char *nonce;
    size_t      nonce_len;
    const char *code;   // "" or NULL: none
    size_t      code_len;
    const char *name;   // a new account's name, NULL or "" for none
    const char *email;  // that name's email
} cb_oidc_ask;
// The identity's account signed in (or made). CB_OK and *out, CB_AUTH_E_* (CB_AUTH_E_CLOSED for an identity
// no account has, when the product serves one person and has them), or the store's failure;
// CB_E_BUSY when the provider's keys could not be had (the client may send it again).
int cb_auth_oidc(cb_auth *a, const cb_oidc_ask *q, cb_session *out);
// The identity added to u's account (no session is made). CB_OK (also when it is u's already),
// CB_AUTH_E_LINKED, CB_AUTH_E_BAD_IDENTITY, CB_AUTH_E_NO_PROVIDER, CB_E_BUSY, or the store's failure.
int cb_auth_oidc_link(cb_auth *a, const cb_user *u, const cb_oidc_ask *q);
// The provider module (oidc.h) auth made from the configuration; NULL before cb_auth_new.
struct cb_oidc *cb_auth_oidc_of(cb_auth *a);
// The stored account behind a verified user (GET /user answers from it, so a
// deleted account stops answering while its token lives). CB_E_NOT_FOUND.
int cb_auth_user_row(cb_auth *a, const char *user_id, cb_user_row *out);

#endif
