// store.h - the platform's store, behind one interface with a backend per
// provider (providers/local: SQLite; providers/aws: DynamoDB).
//
// The interface is a table of function pointers (cb_store_ops): the accounts
// and the auth rows, and the admin console's reads. SQLite keeps them in
// plain tables (providers/local/sql/schema.sql, store_sqlite.c); DynamoDB in
// items (items.h, the item layer only that backend implements) written by
// rows_auth.c. A product's own rows are its own table (cb_store_app below):
// on SQLite its SQL tables (store_sql.h), on DynamoDB its items, in the
// product's own files. Callers use the wrappers. Every function is safe to call from several threads at once
// (serve runs handlers on a pool).
//
// CONVENTIONS. Times are ms since the Unix epoch. Ids are canonical lowercase
// UUID text (CB_UUID_LEN). A list function calls `fn` once per row, in the documented order,
// with a row the callee may read but not keep (copy what you keep); fn returns
// false to stop early. Every function returns CB_OK, a count, or a CB_E_* code:
// CB_E_NOT_FOUND, CB_E_CONFLICT (a unique key or a CAS lost), CB_E_DB (the
// backend failed; it has logged why), CB_E_NOTIMPL (a stub).
#ifndef CB_STORE_H
#define CB_STORE_H

#include "items.h"
#include "util/err.h"
#include "util/uuid.h"

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CB_EMAIL_MAX     320
#define CB_USERNAME_MAX  64    // a product that shows names holds its own cap equal
#define CB_HASH_MAX      128   // a bcrypt hash is 60
#define CB_TOPIC_MAX     128

typedef char cb_uuid[CB_UUID_LEN + 1];

// ---- rows ------------------------------------------------------------------------

typedef struct {
    cb_uuid id;
    char    email[CB_EMAIL_MAX + 1];       // lowercase
    char    password_hash[CB_HASH_MAX];    // bcrypt $2a$ / $2b$
    char    username[CB_USERNAME_MAX + 1]; // "" for none
    int64_t created_at;
    int64_t last_sign_in_at;               // 0 for never
    // The generation of the user's sessions: one begun at a lower one is
    // over, but kept_session. A global sign-out and a password change (auth.h)
    // each move it up by one, in one write; a count, not a time, so a session
    // begun in the same millisecond is neither missed nor caught.
    int64_t session_gen;                   // 0 until sessions are first ended
    cb_uuid kept_session;                  // "" for none
} cb_user_row;

// A session: what a sign-in or sign-up begins and every refresh continues.
// Ending it is one write (revoked), read back strongly consistent by every
// refresh, so a revoked session never refreshes again (security finding M3).
// It ends by itself at expires_at, the absolute lifetime (auth.h
// CB_AUTH_SESSION_MS); DynamoDB's TTL then removes the item.
typedef struct {
    cb_uuid id;
    cb_uuid user_id;
    int64_t created_at;
    int64_t expires_at;
    int64_t gen;        // the user's session_gen when it began
    bool    revoked;
} cb_session_row;

typedef struct {
    char    token_hash[65];   // lowercase hex SHA-256 of the refresh token
    cb_uuid user_id;
    cb_uuid session_id;
    int64_t created_at;
    bool    revoked;
    // When refresh_take rotated it (the FIRST take; later takes keep it), so
    // auth can give a retry of a lost refresh response GoTrue's 10 s grace.
    // 0 when never taken.
    int64_t revoked_at;
    // When the row may go (DynamoDB's TTL; SQLite deletes it at the next
    // write past it): its session's end while live, CB_AUTH_SPENT_TOKEN_MS
    // after its first use once spent, so the rows a session leaves behind are
    // bounded (security finding M2).
    int64_t expires_at;
} cb_refresh_row;

// Failed sign-ins at one account (auth.h CB_AUTH_FAIL_*): how many, when the
// last one was, and until when the account is locked. Kept by email,
// expiring by itself an hour after its last write (DynamoDB's TTL).
typedef struct {
    int32_t n;
    int64_t last_at;
    int64_t locked_until;   // 0: not locked
} cb_signin_fails;

// An identity at a provider (auth/oidc.h): who the provider says signed in (its idp and subject,
// unique together), and the account it is. Written when the account is made with it (user_create_
// identity) or linked to it, and again when the provider's grant (a refresh token, sealed by
// oidc.h cb_oidc_seal) or the provider's email changes. Deleted with the account.
#define CB_IDENTITY_SUB_MAX    255
#define CB_IDENTITY_CLIENT_MAX 255
#define CB_IDENTITY_GRANT_MAX  1100   // >= oidc.h CB_OIDC_SEALED_MAX
typedef struct {
    int     idp;                                    // cbase/auth_wire.h CBW_IDP_*
    char    subject[CB_IDENTITY_SUB_MAX + 1];
    cb_uuid user_id;
    char    client_id[CB_IDENTITY_CLIENT_MAX + 1];  // the client the grant was made to ("" none)
    char    email[CB_EMAIL_MAX + 1];                // the provider's, "" when it gave none
    bool    email_verified, private_email;
    char    grant[CB_IDENTITY_GRANT_MAX];           // the sealed refresh token, "" none
    int64_t created_at, updated_at;
} cb_identity_row;
typedef bool (*cb_identity_fn)(const cb_identity_row *r, void *ud);

// THE OAUTH SERVER'S ROWS (docs/history/OAUTH_PLAN.md section 4). Ids are text like the other rows' (a
// client's id and a code's hash are what a request carries), a hash is the lowercase hex SHA-256, and the
// store never makes a random value: the caller draws a client id from cb_random_bytes. Nothing in the
// three rows is a secret in the clear: a client's secret and a code are stored only as their hashes, and
// the PKCE challenge is itself a hash, so the admin console may browse them as they stand.
// Nothing here is deleted with an account (user_delete does not cascade): a code lives a minute (and its
// retention ten more), a grant ends with its session, a client belongs to no account; each expires by its
// own expires_at (a TTL, or a sweep at the next write into the table past it).
#define CB_OAUTH_REDIRECTS_MAX 5     // a client's registered redirect URIs
#define CB_OAUTH_CLIENT_ID_MAX 48    // "c_" and 22 base64url characters, with room
#define CB_OAUTH_URI_MAX       256

// A registered client (a dynamic registration, RFC 7591).
typedef struct {
    char    client_id[CB_OAUTH_CLIENT_ID_MAX];    // "c_" + base64url of 16 random bytes, drawn by the caller
    char    secret_hash[65];                      // lowercase hex SHA-256 of the secret; "" for a public client
    char    name[101];
    char    redirect_uris[CB_OAUTH_REDIRECTS_MAX][CB_OAUTH_URI_MAX];
    int     n_redirects;
    int     application_type;                     // 0 web, 1 native
    int     auth_method;                          // 0 none, 1 client_secret_post, 2 client_secret_basic
    bool    refresh_token;                        // may be issued refresh tokens
    char    scope[257];
    int64_t created_at;                           // ms
    // ms: how long an unused client is kept (the table's TTL). oauth_client_get answers CB_E_NOT_FOUND
    // past it; oauth_client_touch moves it on while the client is in use.
    int64_t expires_at;
} cb_oauth_client_row;

// An authorization code, by the SHA-256 of the code. Usable once and only before valid_until; kept after
// that (used or not) until expires_at so a second use can be seen, then gone.
typedef struct {
    char    code_hash[65];
    char    client_id[CB_OAUTH_CLIENT_ID_MAX];
    char    redirect_uri[CB_OAUTH_URI_MAX];
    char    challenge[44];                        // the PKCE S256 challenge
    char    resource[CB_OAUTH_URI_MAX];
    char    scope[256];
    cb_uuid user_id;
    cb_uuid session_id;                           // "" until oauth_code_bind (the session the exchange made)
    int64_t created_at;
    int64_t valid_until;                          // ms: the code is usable only before this
    bool    used;                                 // set by oauth_code_take
    int64_t expires_at;                           // ms retention: valid_until + 10 minutes
} cb_oauth_code_row;

// What an OAuth session was issued for, by its session id: read at every refresh and token check.
typedef struct {
    cb_uuid session_id;
    char    client_id[CB_OAUTH_CLIENT_ID_MAX];
    char    resource[CB_OAUTH_URI_MAX];
    char    scope[256];
    int64_t created_at;                           // ms: when it was issued (the sweep's clock)
    int64_t expires_at;                           // ms: the session's end
} cb_oauth_grant_row;

// THE PASSKEYS OF THE OAUTH LOGIN PAGE (docs/OAUTH.md, "Passkeys"; auth/webauthn.h). A passkey is a WebAuthn
// credential an account registered: the authenticator's credential id is its key, and the row keeps what an
// assertion is verified against (the COSE_Key as the authenticator wrote it, its algorithm) and what each one
// moves on (the signature counter, the backup state). A challenge is what one ceremony was issued: single use,
// five minutes, bound to its kind, to the authorization request it was shown for and, to register, to the
// account. The store keeps only the challenge's SHA-256, so a row read from the console is no challenge a
// browser could answer. Nothing in either row is a secret: a public key and counters.
#define CB_PASSKEY_ID_MAX  1023   // WebAuthn's limit on a credential id (L3 section 7.1)
#define CB_PASSKEY_KEY_MAX 256    // a COSE_Key: an ES256 key is 77 bytes, an Ed25519 key 42
#define CB_PASSKEY_FMT_MAX 32     // the attestation statement format's name ("none", "packed", ...)

typedef struct {
    uint8_t  cred_id[CB_PASSKEY_ID_MAX];
    size_t   cred_id_len;                          // 1 .. CB_PASSKEY_ID_MAX
    cb_uuid  user_id;
    uint8_t  public_key[CB_PASSKEY_KEY_MAX];       // the COSE_Key's bytes
    size_t   public_key_len;
    int      alg;                                  // the COSE algorithm: -7 ES256, -8 EdDSA
    int64_t  sign_count;                           // 0 .. 2^32 - 1
    bool     backup_eligible, backup_state;        // the BE and BS flags, as last seen
    char     fmt[CB_PASSKEY_FMT_MAX + 1];
    int64_t  created_at, last_used_at;             // ms; last_used_at 0 until the first sign-in
} cb_passkey_row;

typedef enum { CB_PASSKEY_REGISTER = 1, CB_PASSKEY_AUTHENTICATE = 2 } cb_passkey_kind;

typedef struct {
    uint8_t challenge_hash[32];                    // SHA-256 of the 32 challenge bytes the browser was given
    int     kind;                                  // cb_passkey_kind
    uint8_t bind[32];                              // oauth.h cb_oauth_form_bind of the authorization request
    cb_uuid user_id;                               // CB_PASSKEY_REGISTER: the account; "" otherwise
    int64_t created_at, expires_at;                // ms
} cb_passkey_challenge_row;

// The one validity rule of each row, which every backend's put holds (a key past its size, a kind that is none, a
// non-positive time).
static inline bool cb_passkey_row_ok(const cb_passkey_row *r) {
    return r && r->cred_id_len >= 1 && r->cred_id_len <= CB_PASSKEY_ID_MAX && r->public_key_len >= 1 &&
           r->public_key_len <= CB_PASSKEY_KEY_MAX && r->user_id[0] && r->sign_count >= 0 && r->sign_count <= 0xffffffffLL &&
           r->created_at > 0 && memchr(r->fmt, 0, sizeof r->fmt) != NULL;
}
static inline bool cb_passkey_challenge_ok(const cb_passkey_challenge_row *r) {
    return r && (r->kind == CB_PASSKEY_REGISTER || r->kind == CB_PASSKEY_AUTHENTICATE) &&
           (r->kind == CB_PASSKEY_AUTHENTICATE || r->user_id[0]) && r->created_at > 0 && r->expires_at > r->created_at;
}

typedef bool (*cb_name_fn)(const char *name, void *ud);   // an id, a collection name
typedef bool (*cb_user_fn)(const cb_user_row *r, void *ud);
// The admin console's raw browse: one row as name/value text pairs.
typedef bool (*cb_admin_row_fn)(int n, const char *const *names, const char *const *values, void *ud);

// ---- the interface ------------------------------------------------------------------

typedef struct cb_store cb_store;
struct cb_sql;

// What a sign-up writes beside its account (cb_store_ops user_create_with). The hashes are auth/codes.h's.
#define CB_SECRET_HASH 32
typedef struct {
    const uint8_t *invite;                       // the invite to take, or NULL: none
    int64_t        now;                          // ms: an invite whose expires_at is at or before it is not taken
    const uint8_t (*codes)[CB_SECRET_HASH];      // recovery codes kept for the account
    int            n_codes;
} cb_signup_extra;

typedef struct cb_store_ops {
    const char *name;   // "sqlite", "dynamo"
    void (*close)(cb_store *s);
    // Readiness (GET /ready): one point read that touches the database. CB_OK when it answered.
    int (*ready)(cb_store *s);

    // users
    int (*user_get)(cb_store *s, const char *id, cb_user_row *out);
    int (*user_by_email)(cb_store *s, const char *email, cb_user_row *out);
    // CB_E_CONFLICT when the email is taken. The product's signup items go
    // in the same transaction (cb_store_app signup_txn).
    // THE ONE-ACCOUNT RULE's one owner (cb_store one_account): CB_E_CLOSED, with nothing written, when
    // the store holds an account already, decided in the insert's own transaction, so of creations
    // racing on an empty store exactly one makes its account. It holds for user_create_identity alike;
    // user_import, an operator's restore, is not a sign-up and is not refused.
    // THE ACCOUNT CAP's one owner (cb_store max_accounts): CB_E_FULL, with nothing written, when the
    // store holds that many accounts, decided the same way in the same transaction, after the one-account read.
    int (*user_create)(cb_store *s, const cb_user_row *u);
    // The new hash, and in the same write session_gen one up (every session
    // so far over) but keep_session (store.h cb_user_row), and the operator's reset
    // mark cleared (user_must_reset): the person knew the one-time password and chose a new one.
    int (*user_set_password)(cb_store *s, const char *id, const char *password_hash, const char *keep_session);
    // session_gen one up, none kept (a global sign-out).
    int (*user_end_sessions)(cb_store *s, const char *id);
    int (*user_touch_sign_in)(cb_store *s, const char *id, int64_t at);
    // Deletes the user and their refresh tokens, identities and passkeys, and what the product hangs
    // off the account (cb_store_app delete_keys and delete_txn), the cascade
    // auth.admin.deleteUser had. The product has already redacted what it
    // keeps of the user elsewhere.
    int (*user_delete)(cb_store *s, const char *id);
    // Admin: users whose email or username contains `search` ("" for all),
    // newest first, from `offset`.
    int (*users_list)(cb_store *s, const char *search, int offset, int limit, cb_user_fn fn, void *ud);

    // failed sign-ins (auth.h): CB_E_NOT_FOUND when none are counted (or the
    // count has expired); put replaces the count, clear removes it (CB_OK
    // when there was none). Last writer wins: two failures at the same moment
    // may count once, which only ever errs by one.
    int (*signin_fails_get)(cb_store *s, const char *email, int64_t now_ms, cb_signin_fails *out);
    int (*signin_fails_put)(cb_store *s, const char *email, const cb_signin_fails *f, int64_t now_ms);
    int (*signin_fails_clear)(cb_store *s, const char *email);

    // refresh tokens
    int (*refresh_put)(cb_store *s, const cb_refresh_row *r);
    // Rotation: atomically marks the token revoked, stamps revoked_at = now_ms
    // unless a take already stamped it, moves its expires_at to now_ms +
    // spent_ms (a spent token is kept only that long, for reuse detection),
    // and returns its row as it was before. CB_E_NOT_FOUND for an unknown (or
    // expired) hash; a row with revoked = true was already used.
    int (*refresh_take)(cb_store *s, const char *token_hash, int64_t now_ms, int64_t spent_ms, cb_refresh_row *out);
    // Undoes the FIRST take of a token (a refusal that came after the rotation must not burn the token):
    // when the row is spent and its revoked_at is exactly spent_at (the now_ms that take was given), it is
    // unspent again (revoked false, revoked_at 0) and its expires_at is set to the one the take returned
    // (when that is 0, a row with no end of its own, the end the take set stays).
    // CB_OK when it was; CB_E_NOT_FOUND when no row matches (gone, never spent, or spent by a take at another
    // time, which this does not touch). put is fresh, so it cannot do this: it refuses a hash that is stored.
    int (*refresh_unspend)(cb_store *s, const char *token_hash, int64_t spent_at, int64_t expires_at);

    // sessions (cb_session_row). get: CB_E_NOT_FOUND when there is none or it
    // has expired, read strongly consistent. put: the row as given. revoke:
    // ended, in one write; a session with no row yet (one begun before
    // sessions were stored) gets one, revoked, for user_id until expires_at.
    int (*session_put)(cb_store *s, const cb_session_row *r);
    int (*session_get)(cb_store *s, const char *id, int64_t now_ms, cb_session_row *out);
    int (*session_revoke)(cb_store *s, const char *id, const char *user_id, int64_t expires_at);

    // admin console: list the collections, browse one in pages, and run one
    // read-only statement (SQL for SQLite, PartiQL for DynamoDB; writes only
    // with allow_write: CB_E_FORBIDDEN otherwise). Collections are SQLite's
    // tables, or DynamoDB's key families ("USER", "EMAIL", ...). browse's
    // `prefix`: NULL or "" for every row; on SQLite "column=value" is an eq
    // filter and any other text matches the start of the first column; on
    // DynamoDB it matches the pk after "<FAMILY>#". `cursor` is "" for the
    // first page and next_cursor comes back "" after the last. A value is
    // text, a blob "\x" hex, SQL NULL a NULL pointer. fn may be NULL.
    // A product's console name for one of its families (cb_store_app
    // family_aliases: SQLite's table of that name, the item layout's family)
    // names the same thing on both backends, so a product's panel needs no
    // per-backend knowledge.
    int (*admin_collections)(cb_store *s, cb_name_fn fn, void *ud);
    int (*admin_browse)(cb_store *s, const char *collection, const char *prefix, const char *cursor, int limit,
                        cb_admin_row_fn fn, void *ud, char *next_cursor, size_t next_cap);
    int (*admin_query)(cb_store *s, const char *statement, bool allow_write, cb_admin_row_fn fn, void *ud);

    // identities (cb_identity_row). get: CB_E_NOT_FOUND for none. put: fresh refuses an identity
    // already there (CB_E_CONFLICT), else replaces it. of: a user's, in no set order.
    // user_create_identity: user_create and the identity's fresh put in ONE transaction, so an
    // account made by a sign-in never stands without its identity, nor an identity without its
    // account; CB_E_CONFLICT when the email (the name) or the identity is taken, CB_E_CLOSED as user_create.
    int (*identity_get)(cb_store *s, int idp, const char *subject, cb_identity_row *out);
    int (*identity_put)(cb_store *s, const cb_identity_row *r, bool fresh);
    int (*identities_of)(cb_store *s, const char *user_id, cb_identity_fn fn, void *ud);
    int (*user_create_identity)(cb_store *s, const cb_user_row *u, const cb_identity_row *r);
    // A one-time key (a provider token's hash, oidc.h): CB_OK the first time, CB_E_CONFLICT while a
    // claim of it stands (until its expires_at; after it the key may be claimed again, and the row
    // may go).
    int (*once_claim)(cb_store *s, const char *key, int64_t expires_at, int64_t now_ms);

    // The OAuth server's rows (cb_oauth_*_row). Each put refuses a row with a malformed key, a
    // non-positive expires_at or a field past its size with CB_E_INVALID, and writes nothing.
    // client: put replaces; get is CB_E_NOT_FOUND when absent or past expires_at (now_ms); touch moves
    // expires_at (CB_E_NOT_FOUND when the client is gone).
    int (*oauth_client_put)(cb_store *s, const cb_oauth_client_row *r);
    int (*oauth_client_get)(cb_store *s, const char *client_id, int64_t now_ms, cb_oauth_client_row *out);
    int (*oauth_client_touch)(cb_store *s, const char *client_id, int64_t expires_at);
    // code: put is fresh (CB_E_CONFLICT when the hash is stored). take is ATOMIC: it marks the row
    // used in the write that reads it and returns the row as it was before, so of any number of takes
    // at once exactly one sees used = false; a later take sees used = true (the caller checks used and
    // valid_until). CB_E_NOT_FOUND for an unknown hash or one past expires_at (now_ms), which no take
    // marks. bind sets session_id (CB_E_NOT_FOUND when the row is gone).
    int (*oauth_code_put)(cb_store *s, const cb_oauth_code_row *r);
    int (*oauth_code_take)(cb_store *s, const char *code_hash, int64_t now_ms, cb_oauth_code_row *out);
    int (*oauth_code_bind)(cb_store *s, const char *code_hash, const char *session_id);
    // grant: put replaces; get is CB_E_NOT_FOUND when absent or past expires_at (now_ms).
    int (*oauth_grant_put)(cb_store *s, const cb_oauth_grant_row *r);
    int (*oauth_grant_get)(cb_store *s, const char *session_id, int64_t now_ms, cb_oauth_grant_row *out);

    // The passkeys (cb_passkey_row, cb_passkey_challenge_row). A backend that keeps them sets all six; the item
    // layout leaves them NULL (CB_E_NOTIMPL), and the OAuth routes refuse to start with CBASE_OAUTH_PASSKEYS=1 on a
    // store without them (oauth_http.c). Each put refuses a row its rule refuses with CB_E_INVALID.
    // challenge_put: fresh (CB_E_CONFLICT for a hash that is stored); it first removes every challenge past its
    // expires_at by the new row's created_at. challenge_take is ATOMIC: it removes the row in the write that reads
    // it and returns it, so of any number of takes exactly one gets it; CB_E_NOT_FOUND for an unknown hash or a
    // row past expires_at (now_ms), which goes too.
    int (*passkey_challenge_put)(cb_store *s, const cb_passkey_challenge_row *r);
    int (*passkey_challenge_take)(cb_store *s, const uint8_t challenge_hash[32], int64_t now_ms, cb_passkey_challenge_row *out);
    // passkey_put: fresh (CB_E_CONFLICT when the credential id is registered, to any account). get: by credential
    // id, CB_E_NOT_FOUND for none. use: the sign-in moves the counter and the backup state on, ONLY when the stored
    // counter is still old_count (a compare and set: CB_E_CONFLICT when another sign-in moved it first, CB_E_NOT_FOUND
    // when the passkey is gone). count: how many passkeys the account has.
    int (*passkey_put)(cb_store *s, const cb_passkey_row *r);
    int (*passkey_get)(cb_store *s, const uint8_t *cred_id, size_t len, cb_passkey_row *out);
    int (*passkey_use)(cb_store *s, const uint8_t *cred_id, size_t len, int64_t old_count, int64_t new_count, bool backup_state,
                       int64_t now_ms);
    int (*passkey_count)(cb_store *s, const char *user_id, int64_t *out);

    // SIGN-UP GATES AND ACCOUNT RECOVERY (schema 14; docs/OAUTH.md "Invites, the account cap, recovery codes and
    // the operator's reset"). A backend that keeps them sets all eight; the item layout leaves them NULL
    // (CB_E_NOTIMPL), and boot refuses CBASE_SIGNUP_INVITES, CBASE_MAX_ACCOUNTS and CBASE_RECOVERY_CODES on a
    // store without them (auth.c cb_auth_features_check), judged by the entries, never by the store's name.
    // Every secret is kept as its hash (CB_SECRET_HASH bytes, auth/codes.h), never as itself.
    //
    // user_create_with: user_create (u, r NULL) or user_create_identity (u, r), and in the same transaction what
    // x asks: the invite x->invite taken (CB_E_FORBIDDEN, nothing written, when no invite of that hash is unused
    // and unexpired at x->now), and x->n_codes recovery codes kept for the account. The order is the rule: the
    // one-account read, then the invite, then the cap (cb_store max_accounts), then the insert, so a wrong
    // invite is refused before the name is looked at and never says whether the name is taken, and a taken name
    // (CB_E_CONFLICT) rolls the invite back, unspent.
    int (*user_create_with)(cb_store *s, const cb_user_row *u, const cb_identity_row *r, const cb_signup_extra *x);
    // invite_put: a fresh invite (CB_E_CONFLICT when the hash is stored); it first removes every invite past its
    // expires_at by created_at. invites_count: the invites still unused and unexpired at now_ms.
    int (*invite_put)(cb_store *s, const uint8_t hash[CB_SECRET_HASH], int64_t created_at, int64_t expires_at);
    int (*invites_count)(cb_store *s, int64_t now_ms, int64_t *out);
    // recovery_codes_set: the account's codes replaced by these n (0: none left), in one write; CB_E_NOT_FOUND
    // when the account is gone. recovery_codes_count: how many the account has unused.
    int (*recovery_codes_set)(cb_store *s, const char *user_id, const uint8_t (*hashes)[CB_SECRET_HASH], int n, int64_t now_ms);
    int (*recovery_codes_count)(cb_store *s, const char *user_id, int64_t *out);
    // user_recover: in ONE write, the code `code` taken (NULL: none asked; CB_E_NOT_FOUND, nothing written, when
    // the account holds no such unused code), the new password hash set, every session ended (session_gen one
    // up, none kept) and the operator's reset mark cleared. CB_E_NOT_FOUND when the account is gone.
    int (*user_recover)(cb_store *s, const char *user_id, const uint8_t code[CB_SECRET_HASH], const char *password_hash);
    // user_reset (the operator's reset): in ONE write, the password hash set, every session ended, every passkey
    // and recovery code deleted, and the account marked so that its next password sign-in must choose a new
    // password first (user_must_reset). CB_E_NOT_FOUND when the account is gone.
    int (*user_reset)(cb_store *s, const char *user_id, const char *password_hash, int64_t now_ms);
    // 1 when the account carries the operator's reset mark, 0 when not (or gone), < 0 the store's failure.
    int (*user_must_reset)(cb_store *s, const char *user_id);

    // migration (a product's importer): the user as given, insert
    // or replace, with no side effects: unlike user_create, no product items.
    int (*user_import)(cb_store *s, const cb_user_row *u);

    // THE ITEM LAYER (items.h): DynamoDB's only (rows_auth.c, the product's
    // item rows, and cbase-export's walk of a table). NULL on SQLite.
    int (*item_get)(cb_store *s, cb_ikey key, bool consistent, cb_item *out);
    int (*item_write)(cb_store *s, const cb_iwrite *w, cb_item *old);
    int (*item_txn)(cb_store *s, const cb_iwrite *w, int n, int *failed, bool *failed_had_item);
    int (*item_query)(cb_store *s, const cb_iquery *q, cb_item_fn fn, void *ud);
    int (*item_batch_get)(cb_store *s, const cb_ikey *keys, int n, const char *const *proj, int n_proj,
                          cb_item_at_fn fn, void *ud);
    // The items at keys[0..n) deleted, unconditionally and not atomically
    // (DynamoDB: BatchWriteItem, 25 a request, again while some are left).
    int (*item_batch_delete)(cb_store *s, const cb_ikey *keys, int n);
    // Every item's pk and sk, consistently, in no set order: an export walk
    // (DynamoDB: a keys-only Scan in pages of 100, paced in bulk mode). fn
    // answers false to stop; it may call the store.
    int (*item_keys)(cb_store *s, cb_ikey_fn fn, void *ud);
    // The product's schema version applied to the store (cb_store_app_version): 0 for none.
    // The SQL store only; NULL elsewhere (CB_E_NOTIMPL).
    int (*app_version)(cb_store *s, int64_t *out);
} cb_store_ops;

// WHAT A PRODUCT ADDS TO EVERY STORE (docs/PLATFORM.md 2.2 and 2.5): its own
// rows, and its part of an account. The product's app names it
// (cbase/app.h cb_app store), and every backend installs it at open
// (cb_store_init), so a store opened anywhere (serve, the Lambda, a tool, a
// test) holds the product's rows; a test double installs its own. Any hook
// may be NULL.
// A product's key family on the item layout, and a console name for one (cb_store_app families).
typedef struct {
    const char *name;    // "ORDER": its items' pk is "ORDER#<id>"
    bool        whole;   // the family is one partition: its pk is the name itself
} cb_store_family;
typedef struct {
    const char *alias;   // the console's name: "orders" (a SQLite table of that name)
    const char *family;  // "ORDER"
} cb_store_alias;

// One of a product's numbered schema steps (cb_store_app sql_migrations): exactly one of sql and fn.
typedef struct {
    int         version;          // 1, 2, 3, ...: contiguous, ascending, from 1
    const char *sql;              // statements run as one script, or NULL
    int (*fn)(struct cb_sql *x);  // or a function (store_sql.h); an error rolls the open back
} cb_sql_migration;

typedef struct cb_store_app {
    // The product's operations table, opaque here: the product's own call
    // macro reads it.
    const void *rows;
    // Signup: acct[0..n) are the account's writes (EMAIL, PROFILE, then the identity's and the
    // one-account item's when there are those); the hook
    // sends them in ONE transaction with the product's own after them, as
    // item_txn does (*failed the refused write's index). NULL: the account's
    // alone.
    int (*signup_txn)(cb_store *s, const cb_user_row *u, const cb_iwrite *acct, int n, int *failed);
    // Delete, first: every item of the product's that hangs off the user,
    // each handed to key(it, ud) (it carries pk and sk), for the batch delete
    // the account's refresh tokens go in.
    int (*delete_keys)(cb_store *s, const char *user_id, cb_item_fn key, void *ud);
    // Delete, last: acct[0..n) are the account's deletes (PROFILE, EMAIL, and the one-account item);
    // the hook sends them in ONE transaction with the product's own. NULL:
    // the account's alone.
    int (*delete_txn)(cb_store *s, const cb_user_row *u, const cb_iwrite *acct, int n);
    // The product's seed data, written when the store has none: at open by a
    // backend that seeds itself (SQLite), and by a deploy's import tool
    // (DynamoDB). The number written, 0 when there was some, or a CB_E_*.
    int (*seed)(cb_store *s);

    // ON THE SQL STORE (store_sql.h): the product's rows table there (what
    // cb_rows_of answers for a SQLite store), its tables (applied after the
    // platform's, in the same transaction, at every open), and its prepared
    // statements by index (cb_sql_stmt). The REFERENCES of sql_schema are enforced (ON DELETE
    // CASCADE and SET NULL work; a write that breaks one answers CB_E_CONFLICT), a migration may
    // rebuild a referenced table, and an open finds a database whose rows break a reference and
    // refuses it, naming the first of them.
    const void         *sql_rows;
    const char         *sql_schema;
    const char *const  *sql_stmts;
    int                 n_sql_stmts;
    // Signup: the product's rows of a new account, in the account's
    // transaction (an error rolls the account back). Delete: every row of the
    // product's that hangs off the user, in the delete's transaction.
    int (*sql_signup)(struct cb_sql *x, const cb_user_row *u);
    int (*sql_delete)(struct cb_sql *x, const char *user_id);
    // The product's own steps from an older schema that are not idempotent (a column
    // added, rows converted, a table dropped): called in the schema's transaction,
    // after the product's tables, with the user_version the database had (never 0, a
    // new database, nor CB_SCHEMA_VERSION). An error rolls the open back. NULL: none.
    int (*sql_upgrade)(struct cb_sql *x, int64_t from_version);
    // The product's steps BEFORE the schemas, for a database at an older version: what a new
    // schema of its replaces wholesale (its old tables dropped, children first; the platform's own
    // go after, so a product's table that referred to one is gone first). Called in the schema's
    // transaction with the user_version the database had (never 0 nor CB_SCHEMA_VERSION). An
    // error rolls the open back. NULL: none.
    int (*sql_before)(struct cb_sql *x, int64_t from_version);
    // THE PRODUCT'S OWN NUMBERED MIGRATIONS, which keep a schema version of the product's own (the
    // platform's user_version stays CB_SCHEMA_VERSION's, and the product borrows none of it).
    // sql_migrations[0..n) are versions 1, 2, ... n, contiguous and ascending from 1, each with
    // exactly one of sql and fn; a table that is not is refused at open, before the database is
    // touched. At every open, in the open's one transaction, after the platform's schema and the
    // product's sql_schema and sql_upgrade, each migration newer than the version stored in the
    // platform table cb_app_schema (none: 0) runs in order, then the version n is stored (nothing
    // is written when it already is). A migration that fails rolls the whole open back, and the
    // open fails naming it ("app migration 3 failed: ..."). A database stored at a version newer
    // than n is refused. Before migrating a database that has a version stored (1 to n-1; not
    // ":memory:") its copy is kept beside it as "<db>.pre-app<n>", as the platform's upgrade keeps
    // ".pre-schema<N>". NULL or 0: none, and nothing is written. The version applied:
    // cb_store_app_version. The item-layout backend ignores these fields.
    const cb_sql_migration *sql_migrations;
    int                     n_sql_migrations;

    // ON THE ITEM LAYOUT (items.h): the product's key families, after the platform's USER, EMAIL and
    // REFRESH (the console's collections, a browse's pk prefix "<FAMILY>#"); a family marked whole
    // is one partition, browsed as the pk itself. And the console names it gives one (a browse of
    // "<alias>" is of that family), so one name serves both backends.
    const cb_store_family *families;
    int                    n_families;
    const cb_store_alias  *family_aliases;
    int                    n_family_aliases;
    // The shapes of its keys, per key attribute (pk, sk, gsi1pk, gsi1sk, gsi2pk, gsi2sk), each list
    // NULL-terminated or NULL: '#'-separated slots, a literal word or "{}" for a value ("ORDER#{}"),
    // which the DynamoDB backend's key capture normalizes a key to (aws_json.h dw_shape).
    const char *const     *key_templates[6];
} cb_store_app;

// A file a write-behind layer keeps beside the store's file: its path is the database's
// path followed by `suffix` (the backup uploads it under its key followed by the same).
typedef struct {
    char    suffix[64];
    int64_t size;
} cb_store_file;

// The marker a restore leaves beside the database it put in place (the database's path
// followed by this): a write-behind layer replaying its files onto that copy may find a
// row the copy holds at an older version than its files continue from (a write made
// between the copy and the files' end that went to the database), and skips it then.
#define CB_STORE_RESTORED_SUFFIX "-restored"

struct cb_store {
    const cb_store_ops *ops;
    void *impl;
    const cb_store_app *app;   // the product's (cb_store_init), NULL for none
    // The product serves one person (cb_app one_account, set at cb_store_init from the linked app, as
    // `app` is): the account creations refuse a second account (cb_store_ops user_create). The store
    // holds it because the store decides it; a test sets it on the store it opened.
    bool one_account;
    // THE ACCOUNT CAP (config.h max_accounts, set by boot from CBASE_MAX_ACCOUNTS): > 0, the account creations
    // refuse an account past this many with CB_E_FULL, counted in the insert's own transaction as one_account
    // is read, so creations racing at the cap make no more than it; 0: no cap. user_import is not refused.
    int64_t max_accounts;
    // A product layer that holds acknowledged writes in front of the store (a product's
    // move journal under `cbase serve`): its state, and how to make every write it
    // acknowledged readable from the store's own file (cb_store_settle). NULL: none.
    void *app_state;
    int (*app_settle)(struct cb_store *s);
    // The backup's view of that layer (store/backup.c); NULL: none.
    // backup_mark: the mark of what a copy of the store's file taken from now on needs
    //   beside it to hold every acknowledged write. The first call pins the layer's files:
    //   from then on none at or after the last released mark is deleted.
    // backup_files: the layer's files from `mark` on, oldest first (*out malloc'd).
    // backup_release: a copy and the files from `mark` on are uploaded; older ones may go.
    int (*app_backup_mark)(struct cb_store *s, uint64_t *mark);
    int (*app_backup_files)(struct cb_store *s, uint64_t mark, cb_store_file **out, int *n);
    void (*app_backup_release)(struct cb_store *s, uint64_t mark);
    // Runs fn with every write the layer acknowledged in the store's file and none
    // acknowledged until fn returned, and forgets what the layer held (fn may have changed
    // any of it): an admin's write (cb_store_admin_query). NULL: fn runs as it is.
    int (*app_exclusive)(struct cb_store *s, int (*fn)(void *ud), void *ud);
};

// Every write acknowledged so far is in the store's file: what a copy of the file
// (a backup) and a reader of the file behind the product's back (the admin's SQL)
// must call first. CB_OK when nothing holds writes in front of the store.
int cb_store_settle(cb_store *s);

// The admin console's statement: a read settles first; a write runs inside the
// write-behind layer's exclusive section, so nothing the layer held before it can later
// overwrite what it wrote. THE ADMIN RULE's one owner.
int cb_store_admin_query(cb_store *s, const char *statement, bool allow_write, cb_admin_row_fn fn, void *ud);

// A backend's open: ops and impl, and the linked product's cb_store_app.
void cb_store_init(cb_store *s, const cb_store_ops *ops, void *impl);

// Opens SQLite at `path`, applying providers/local/sql/schema.sql (embedded) under a
// PRAGMA user_version check. CB_OK and *out, or a CB_E_*.
int cb_store_open_sqlite(const char *path, cb_store **out);
// The same with `app` as the product's cb_store_app in place of the linked one (a test of a product's
// own tables and migrations, which cannot change the app its program links).
int cb_store_open_sql_app(const char *path, const cb_store_app *app, cb_store **out);
// Gives back what the calling thread's local store keeps between requests (write-scratch items) and
// what the process-wide block pools hold. Nothing is needed for correctness; a leak-counting test
// calls it after a request, and a process may at exit.
void cb_store_local_drain(void);
// Finalizes the prepared statements a local store keeps (they are re-prepared on first use) and has
// the library give back its cached memory. A statement holds its compiled program and the library re-compiles a
// cached one whenever a bound value changes its plan, so what it keeps is neither a leak nor a
// constant: a leak-counting test calls this after a request. No-op for another backend.
void cb_store_local_release(cb_store *s);
// The bytes of page cache the local store's database holds (0 for another backend). A row written may
// take a new page, which the library allocates and keeps for as long as the data lives: a leak-counting test
// allows the blocks that growth explains (a page and its header), and not one more.
long cb_store_local_cache_bytes(cb_store *s);
// The blocks the local store's database library holds now, and in *fresh the ones handed out since the last
// cb_store_local_mark. A test marks when it arms the failing allocator: the allocator's own count then
// splits into the library's (page cache churn included) and the code under test's.
void cb_store_local_mark(void);
// Transactions the local store has committed since it opened (0 for another backend): a backup compares two
// readings to know whether anything changed.
unsigned long cb_store_local_changes(cb_store *s);
// WAL frames (a page and a 24-byte header each) the local store has appended since it opened (0 for another
// backend or a database without a WAL): the bytes a write costs on disk before any checkpoint.
unsigned long cb_store_local_wal_frames(cb_store *s);
long cb_store_local_blocks(long *fresh);
// THE COPY BEFORE AN UPGRADE: opening a database at an older schema first writes a consistent
// copy of it (the database library's online backup) to this path beside it, synced, and kept: the
// server never deletes it. A copy that cannot be made refuses the open with the database untouched.
// The path is "<db_path>.pre-schema<CB_SCHEMA_VERSION>"; false when it does not fit `cap`.
bool cb_store_local_pre_upgrade_path(const char *db_path, char *out, size_t cap);
// Opens the DynamoDB table `table` in the region and with the credentials the
// Lambda environment provides (aws/sigv4.h cb_aws_creds_from_env).
int cb_store_open_dynamo(const char *table, cb_store **out);
// A STORE BACKEND: a provider's store, by the name CBASE_STORE and a provider's
// default (cbase/provider.h store) call it. open takes the settings either kind
// reads (a file's path, a table's name) and uses its own.
typedef struct {
    const char *name;
    int (*open)(const char *db_path, const char *table, cb_store **out);
} cb_store_backend;
// The backends this binary links, NULL-terminated: written by cbase.mk
// (build/gen/cbase_links.c) from the providers the build links, so a store is
// in the binary because its provider is, and core names none of them.
extern const cb_store_backend *const cb_store_backends[];
// The store CBASE_STORE names, or `fallback` when it names none: what each
// provider's store_open is (cbase/provider.h). The return of the opener it
// picked; CB_E_NOTIMPL when no linked backend has that name.
int cb_store_open_named(const char *store, const char *fallback, const char *db_path, const char *table, cb_store **out);
void cb_store_close(cb_store *s);

// Throttling (DynamoDB; DESIGN.md "The free tier, provisioned"). The table's
// capacity is provisioned, so a burst past it is throttled rather than
// billed: a request answered ProvisionedThroughputExceededException,
// ThrottlingException or RequestLimitExceeded, a transaction cancelled for
// throttling, and a batch left partly unprocessed are sent again after a
// jittered exponential pause, while the calling thread's deadline allows.
// The deadline is the Lambda invocation's (main_lambda.c sets it around each
// invocation); with none, each request gets CB_STORE_RETRY_WALL_MS of pauses.
// A request still throttled at its deadline fails as CB_E_BUSY: the HTTP
// routes answer it 503 with Retry-After (ASK_WHY_BUSY), and the clients send a
// read again (netclient.h nc_retry_ms). The backend marks the give-up on the
// calling thread (cb_store_mark_busy) and CB_STORE_CALL turns the store
// function's CB_E_DB into CB_E_BUSY, so no backend function maps it itself.
#define CB_STORE_RETRY_WALL_MS 5000
void cb_store_set_deadline(int64_t deadline_ms);   // epoch ms; 0: none
int64_t cb_store_deadline(void);                    // this thread's, as set

// Two independent reads at once (a route that needs both and neither needs
// the other's answer): cb_store_side_start runs fn(ud) on a thread of its own,
// with this thread's store deadline, while the caller makes its own read;
// cb_store_side_join waits for it. A thread that cannot be started runs fn at
// once, in the caller: the same answers, one after the other. fn must touch
// only what ud gives it, and the store, which is safe from any thread.
typedef struct {
    pthread_t th;
    bool      started;
    void    (*fn)(void *ud);
    void     *ud;
    int64_t   deadline;
} cb_store_side;
void cb_store_side_start(cb_store_side *s, void (*fn)(void *ud), void *ud);
void cb_store_side_join(cb_store_side *s);
// This process's throttling since it started (the admin overview shows it;
// under Lambda it is the warm container's, and every throttle is also a WARN
// in the log): responses that were throttled, and requests given up on.
typedef struct {
    uint64_t throttled, gave_up;
} cb_store_throttles;
void cb_store_throttles_get(cb_store_throttles *out);
// A backend counts a throttled response, and a request it gave up on still throttled.
void cb_store_throttle_note(bool gave_up);

// The SQLite schema version this binary applies (store_sqlite.c), and the
// embedded schema text (build/gen/schema_sql.c, from providers/local/sql/schema.sql).
// 10: the product's own upgrade step from 9 (cb_store_app sql_upgrade).
// 11: the OAuth server's tables (oauth_clients, oauth_codes, oauth_grants).
// 12: cb_app_schema, the version of the product's own numbered migrations (cb_store_app sql_migrations).
// 13: the OAuth login page's passkeys (passkeys, passkey_challenges).
// 14: sign-up invites, recovery codes and the operator's reset mark (invites, recovery_codes, password_resets).
#define CB_SCHEMA_VERSION 14
extern const char cbase_schema_sql[];
extern const unsigned long cbase_schema_sql_len;

// The product's schema version applied to s (cb_store_app sql_migrations): 0 for a fresh database
// or a product with no migrations. CB_E_NOTIMPL on a store that is not the SQL store.
int cb_store_app_version(cb_store *s, int64_t *out);

// ---- wrappers: call these, not s->ops->... ------------------------------------------
//
//   int rc = CB_STORE_CALL(ctx->store, user_get, id, &row);
//
// A backend that leaves an entry NULL answers CB_E_NOTIMPL for it.
#define CB_STORE_CALL(s, fn, ...) \
    (cb_store_begin_(), cb_store_end_((s)->ops->fn ? (s)->ops->fn((s), __VA_ARGS__) : CB_E_NOTIMPL))

// CB_STORE_CALL's two halves (store.c), the comma sequencing begin before the
// call: the outermost begin clears this thread's busy mark, and end answers
// rc, or CB_E_BUSY for a CB_E_DB that came with the mark (a store function
// that calls another through CB_STORE_CALL nests; the mark stays until the
// outermost call ends). cb_store_mark_busy is the backend's: store_dynamo.c
// calls it when it gives up on a throttled request.
void cb_store_begin_(void);
int  cb_store_end_(int rc);
void cb_store_mark_busy(void);

#endif
