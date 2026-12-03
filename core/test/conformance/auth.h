// conformance/auth.h - THE AUTH ROWS' CONFORMANCE SUITE: the accounts, the
// sessions' generation, the refresh tokens and the OAuth server's rows as store.h's contract states them
// (cb_store_ops user_* and refresh_*), as one library every backend's lane runs
// against its own store, beside the item layer's suite (conformance/store.h).
//
// The two backends write these rows in different code (SQLite its own tables in
// store_sqlite.c, DynamoDB the items of rows_auth.c), and auth.c's security
// rests on both alike, so the suite asserts what auth.c reads:
//   - a refresh token is taken once: the first take sees it unspent, every
//     later one (concurrent ones too) sees it spent and when it was first
//     taken; an expired token is gone, and stays gone however often it is
//     presented; a spent one is kept CB_AUTH_SPENT_TOKEN_MS after its FIRST
//     take, never longer;
//   - a password change and a global sign-out move the session generation up
//     in the same write, and say which session is kept;
//   - a delete takes the account, its email, its refresh tokens and its
//     identities, and leaves every other account's as it was;
//   - an import refuses a malformed id and another account's email, never
//     lowers the generation, and leaves no email pointing at an account that
//     no longer has it.
//
//   - the OAuth server's rows (store.h cb_oauth_*_row): a client replaced and expiring and kept alive by
//     touch; a code put fresh, taken once (of several takes at once, exactly one sees it unused), bound
//     to its session, and gone past its retention; a grant by session, gone past the session's end. An
//     account's delete takes none of them: they go by their own expires_at;
//
// Each case makes its own accounts (ids and emails of its own), so the suite can
// share a store that holds other rows; the user list is read through a search
// term only this run's accounts carry.
//
//   cs_backend b = { "sqlite", open_mine, NULL };
//   int checks, failed = ca_auth_run(&b, &checks);
#ifndef CB_CONF_AUTH_H
#define CB_CONF_AUTH_H

#include "conformance/store.h"

// Every case, over one store b opens (closed at the end). The number of failed
// checks; *checks (may be NULL) gets the number that ran.
int ca_auth_run(const cs_backend *b, int *checks);

// The passkey rows (store.h passkey_*), for a backend that keeps them (the SQL store, and the tests' in-RAM store):
// a passkey added and found by credential id, once and to one account; the counter moved by compare and set; a
// challenge taken once, never past its time, swept by the next put; an account's delete takes its passkeys and
// no other account's. Run over its own store b opens, like ca_auth_run; the DynamoDB lane keeps none and skips it.
int ca_passkey_run(const cs_backend *b, int *checks);

// The one-account rule (store.h user_create with cb_store one_account): over its own store b opens, which must
// start with no account. The first creation makes its account and every later one is CB_E_CLOSED with nothing
// written, by user_create and user_create_identity alike, and of creations racing on the empty store exactly one
// makes its account (many rounds); an identity linked to the account is kept; the account's delete opens the store
// again; a store that held an account before the rule refuses the next creation; and without the rule a second
// account is made.
int ca_one_account_run(const cs_backend *b, int *checks);

#endif
