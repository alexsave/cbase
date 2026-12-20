// auth.c - accounts and sessions (auth.h): what a hosted auth service does.
//
// A session is a session_id (a UUID minted at sign-up or sign-in) plus a chain
// of refresh tokens. Each refresh token is 32 CSPRNG bytes in base64url; only
// its SHA-256 (lowercase hex) is stored. A refresh consumes the token it was
// given (store refresh_take marks it revoked atomically) and issues a new pair
// in the same session. Presenting a consumed token again within
// CB_AUTH_REUSE_GRACE_MS of its first use is a retry of a refresh whose
// response was lost (a phone changing networks), and is answered with another
// new pair in the same session, as GoTrue's 10 s reuse interval does (GoTrue
// answers the same child; a hash-only store cannot, so this is a sibling).
// Later, it is reuse: the whole session is revoked, so a stolen token and its
// legitimate holder are both signed out.
//
// The session itself is a row (store.h cb_session_row) that every refresh
// reads strongly consistent before anything else: ending a session (a
// logout, a detected reuse) is one write to it, and ending all of a user's
// but one (a global sign-out, a password change) is one write to the user
// (session_gen one up, kept_session). Nothing is listed through an index to be
// revoked, so revocation is complete the moment it is written (findings M2,
// M3). Each session has an absolute end (CB_AUTH_SESSION_MS), and each token
// row a TTL: the session's end while live, CB_AUTH_SPENT_TOKEN_MS once spent.
//
// An access token is verified against its signature and then against its
// session (cb_auth_verify_token): a signed-out, revoked or password-changed
// session's token stops working at once, not at its expiry, and its open
// sockets are closed (realtime.h cb_rt_end_sessions) by the same calls that
// end the session.
#include "auth.h"
#include "net/loop.h"

#include "oidc.h"
#include "oauth/oauth.h"
#include "cbase/auth_wire.h"

#include "bcrypt.h"
#include "names.h"
#include "b64/b64.h"
#include "util/clock.h"
#include "util/err.h"
#include "hex/hex.h"
#include "util/log.h"
#include "util/str.h"
#include "util/uuid.h"
#include "realtime/realtime.h"

#include <openssl/crypto.h>
#include <pthread.h>
#include <openssl/sha.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define REFRESH_RAW 32
#define REFRESH_B64 43   // base64url of 32 bytes, unpadded
#define PASSWORD_MAX 72  // bcrypt reads no further

int64_t (*cb_auth_now)(void) = cb_now_ms;

// The live sessions (cb_auth_hold_sessions): a session found live by a token check, with its user and
// its end. Under serve one process makes every write to the sessions and the accounts, so this table is
// the authority between two writes: a check that finds the session here reads nothing. Every write that
// ends a session or an account (logout, global logout, password change, reuse, delete, an admin write)
// takes its entries out first-hand, and bumps `epoch`, so a check that read the store before that
// write and adds its answer after it is refused (the stale "live" never lands).
#define LIVE_BUCKETS 1024
#define LIVE_MAX     (64 * 1024)   // past it the table starts over (each entry is refilled by one read)
typedef struct live_sess {
    struct live_sess *next;
    int64_t           ends_ms;   // the session's end (session row expires_at)
    cb_uuid           id, user_id;
} live_sess;

// One name with no account, as the table counts it. The key is the email the name derives, so two
// names never share a slot. email[0] == 0: the slot is free.
typedef struct {
    char             email[CB_EMAIL_MAX + 1];
    cb_signin_fails  f;
} unk_slot;

struct cb_auth {
    cb_ctx *ctx;        // for ctx->rt: ending a session closes its sockets
    cb_store *store;    // NULL while the store is not built: only verification works
    char secret[sizeof ((cb_config *)0)->jwt_secret];
    int  ttl_s;
    bool            hold;       // cb_auth_hold_sessions
    pthread_mutex_t live_mu;
    live_sess      *live[LIVE_BUCKETS];
    int             n_live;
    uint64_t        epoch;      // under live_mu: bumped by every write that ends a session
    cb_oidc        *oidc;       // the identity providers (oidc.h); never NULL once made
    pthread_mutex_t unk_mu;     // guards unk
    unk_slot        unk[CB_AUTH_UNKNOWN_SLOTS];   // failed sign-ins at names with no account (auth.h)
    bool            invites;    // config.h CBASE_SIGNUP_INVITES
    bool            recovery;   // config.h CBASE_RECOVERY_CODES
};

int cb_auth_new(cb_ctx *ctx, cb_auth **out) {
    *out = NULL;
    const cb_config *cfg = ctx->cfg;
    if (!cfg->jwt_secret[0]) return CB_E_INVALID;
    cb_auth *a = calloc(1, sizeof *a);
    if (!a) return CB_E_NOMEM;
    a->ctx = ctx;
    a->store = ctx->store;
    cb_strlcpy(a->secret, cfg->jwt_secret, sizeof a->secret);
    a->ttl_s = cfg->jwt_ttl_s > 0 ? cfg->jwt_ttl_s : 3600;
    a->invites = cfg->signup_invites;
    a->recovery = cfg->recovery_codes;
    pthread_mutex_init(&a->live_mu, NULL);
    pthread_mutex_init(&a->unk_mu, NULL);
    char err[256];
    int rc = cb_oidc_new(cfg, &a->oidc, err, sizeof err);
    if (rc != CB_OK) {
        CB_ERROR("auth", "identity providers: %s", rc == CB_E_INVALID ? err : cb_strerror(rc));
        pthread_mutex_destroy(&a->live_mu);
        pthread_mutex_destroy(&a->unk_mu);
        OPENSSL_cleanse(a->secret, sizeof a->secret);
        free(a);
        return rc;
    }
    *out = a;
    return CB_OK;
}

struct cb_oidc *cb_auth_oidc_of(cb_auth *a) { return a ? a->oidc : NULL; }

static void live_clear_locked(cb_auth *a) {
    for (int b = 0; b < LIVE_BUCKETS; b++) {
        for (live_sess *e = a->live[b], *next; e; e = next) {
            next = e->next;
            free(e);
        }
        a->live[b] = NULL;
    }
    a->n_live = 0;
}

void cb_auth_free(cb_auth *a) {
    if (!a) return;
    live_clear_locked(a);
    pthread_mutex_destroy(&a->live_mu);
    pthread_mutex_destroy(&a->unk_mu);
    cb_oidc_free(a->oidc);
    OPENSSL_cleanse(a->secret, sizeof a->secret);
    free(a);
}

// ---- the live sessions -----------------------------------------------------------

void cb_auth_hold_sessions(cb_auth *a) { a->hold = true; }

static unsigned live_bucket(const char *id) {
    unsigned h = 2166136261u;
    for (const char *p = id; *p; p++) h = (h ^ (unsigned char)*p) * 16777619u;
    return h % LIVE_BUCKETS;
}

// Is session `id` of `user_id` held live? An entry past its session's end goes.
static bool live_find(cb_auth *a, const char *id, const char *user_id, int64_t now) {
    bool ok = false;
    pthread_mutex_lock(&a->live_mu);
    for (live_sess **pp = &a->live[live_bucket(id)]; *pp; pp = &(*pp)->next) {
        live_sess *e = *pp;
        if (strcmp(e->id, id) != 0) continue;
        if (e->ends_ms <= now) {
            *pp = e->next;
            free(e);
            a->n_live--;
        } else {
            ok = strcmp(e->user_id, user_id) == 0;
        }
        break;
    }
    pthread_mutex_unlock(&a->live_mu);
    return ok;
}

// Adds what a check read, unless a write ended something since it began (epoch moved).
static void live_add(cb_auth *a, const char *id, const char *user_id, int64_t ends_ms, uint64_t epoch) {
    pthread_mutex_lock(&a->live_mu);
    if (a->epoch == epoch) {
        if (a->n_live >= LIVE_MAX) live_clear_locked(a);
        live_sess *e = calloc(1, sizeof *e);
        if (e) {
            unsigned b = live_bucket(id);
            cb_strlcpy(e->id, id, sizeof e->id);
            cb_strlcpy(e->user_id, user_id, sizeof e->user_id);
            e->ends_ms = ends_ms;
            e->next = a->live[b];
            a->live[b] = e;
            a->n_live++;
        }
    }
    pthread_mutex_unlock(&a->live_mu);
}

// Takes out session `id` (NULL: every session) of `user_id` (NULL: of every user), but `keep`.
// One session id lives in one bucket (live_bucket, the index live_find and live_add use), so ending
// one id walks that bucket alone: live_find takes live_mu on every authenticated request, and a
// sign-out must not hold it across all LIVE_BUCKETS. Ending every session of a user has no id to
// hash, so it walks them all.
static void live_end(cb_auth *a, const char *user_id, const char *id, const char *keep) {
    pthread_mutex_lock(&a->live_mu);
    a->epoch++;
    unsigned first = id ? live_bucket(id) : 0;
    unsigned last = id ? first + 1 : LIVE_BUCKETS;
    for (unsigned b = first; b < last; b++) {
        for (live_sess **pp = &a->live[b]; *pp;) {
            live_sess *e = *pp;
            bool end = (!user_id || strcmp(e->user_id, user_id) == 0) && (!id || strcmp(e->id, id) == 0) &&
                       !(keep && strcmp(e->id, keep) == 0);
            if (end) {
                *pp = e->next;
                free(e);
                a->n_live--;
            } else {
                pp = &e->next;
            }
        }
    }
    pthread_mutex_unlock(&a->live_mu);
}

void cb_auth_forget_sessions(cb_auth *a) {
    if (!a) return;
    pthread_mutex_lock(&a->live_mu);
    a->epoch++;
    live_clear_locked(a);
    pthread_mutex_unlock(&a->live_mu);
}

// Ends sessions in the table and closes their sockets: the one place a write that ended sessions
// reports it.
static void ended(cb_auth *a, const char *user_id, const char *id, const char *keep) {
    live_end(a, user_id, id, keep);
    cb_rt_end_sessions(a->ctx->rt, user_id, id, keep);
}

// ---- verification ----------------------------------------------------------------

static bool session_over(const cb_session_row *s, const cb_user_row *u);

// THE AUDIENCE RULE, one owner (jwt.h: a first-party token has an empty aud, an OAuth token a
// non-empty one): a token is accepted by the first-party entries (cb_auth_verify_token and
// _bearer) only with an empty aud, and by the OAuth entries (cb_auth_verify_oauth_token and
// _bearer) only with a non-empty one. Every verification of a token or a socket's user goes
// through verify_as, so no path takes a token of the wrong kind.
static int verify_as(cb_auth *a, const char *jwt, bool oauth, cb_user *out) {
    if (!a || !jwt) return CB_E_AUTH;
    cb_jwt_claims c;
    int rc = cb_jwt_verify(a->secret, jwt, cb_auth_now() / 1000, &c);
    if (rc != CB_OK) return rc == CB_E_NOMEM ? rc : CB_E_AUTH;
    if ((c.aud[0] != 0) != oauth) return CB_E_AUTH;
    memset(out, 0, sizeof *out);
    memcpy(out->id, c.sub, sizeof out->id);
    memcpy(out->email, c.email, sizeof out->email);
    memcpy(out->username, c.username, sizeof out->username);
    memcpy(out->session_id, c.session_id, sizeof out->session_id);
    memcpy(out->aud, c.aud, sizeof out->aud);
    memcpy(out->scope, c.scope, sizeof out->scope);
    out->expires_at = c.exp;
    return cb_auth_session_live(a, out);
}

int cb_auth_verify_token(cb_auth *a, const char *jwt, cb_user *out) { return verify_as(a, jwt, false, out); }
int cb_auth_verify_oauth_token(cb_auth *a, const char *jwt, cb_user *out) { return verify_as(a, jwt, true, out); }

int cb_auth_session_live(cb_auth *a, const cb_user *u) {
    if (!a->store) return CB_OK;   // only verification works (cb_auth_new before the store)
    // The token names a session and a user: both must still stand. The session
    // row is gone when it ended (past its end session_get answers none), the
    // user row when the account was deleted, and session_over is a revocation
    // or a generation moved on by a global sign-out or a password change.
    int64_t now = cb_auth_now();
    if (a->hold && live_find(a, u->session_id, u->id, now)) return CB_OK;
    // On the network loop's thread (an inline request, net/server.h) the store is not read: the
    // request runs again on the pool (CB_E_WOULD_BLOCK, http.h to_pool), whose read holds the
    // session live for the next one.
    if (a->ctx && a->ctx->loop && cb_loop_on_thread(a->ctx->loop)) return CB_E_WOULD_BLOCK;
    uint64_t epoch = 0;
    if (a->hold) {
        pthread_mutex_lock(&a->live_mu);
        epoch = a->epoch;
        pthread_mutex_unlock(&a->live_mu);
    }
    cb_session_row sess;
    int rc = CB_STORE_CALL(a->store, session_get, u->session_id, now, &sess);
    if (rc == CB_E_NOT_FOUND) return CB_E_AUTH;
    if (rc != CB_OK) return rc;
    cb_user_row row;
    rc = CB_STORE_CALL(a->store, user_get, u->id, &row);
    if (rc == CB_E_NOT_FOUND) return CB_E_AUTH;
    if (rc != CB_OK) return rc;
    if (session_over(&sess, &row) || strcmp(sess.user_id, u->id) != 0) return CB_E_AUTH;
    if (a->hold) live_add(a, sess.id, u->id, sess.expires_at, epoch);
    return CB_OK;
}

static int bearer_as(cb_auth *a, const cb_http_req *req, bool oauth, cb_user *out) {
    if (req->auth_user) {   // a socket's request: authenticated at HELLO, ended with its session
        // A socket's user is first-party (its aud is empty), so only the first-party entry takes it.
        const cb_user *u = req->auth_user;
        if ((u->aud[0] != 0) != oauth) return CB_E_AUTH;
        *out = *u;
        return CB_OK;
    }
    const char *tok = cb_http_bearer(req);
    if (!tok || !tok[0]) return CB_E_AUTH;
    return verify_as(a, tok, oauth, out);
}

int cb_auth_verify_bearer(cb_auth *a, const cb_http_req *req, cb_user *out) { return bearer_as(a, req, false, out); }
int cb_auth_verify_oauth_bearer(cb_auth *a, const cb_http_req *req, cb_user *out) { return bearer_as(a, req, true, out); }

// ---- rules -----------------------------------------------------------------------

// Lowercased into out. A plain shape check, as GoTrue's: one '@' with
// something on both sides, a dot in the domain, no blanks or control bytes.
static int normalize_email(const char *in, char out[CB_EMAIL_MAX + 1]) {
    if (!in) return CB_AUTH_E_BAD_EMAIL;
    size_t n = strlen(in);
    if (n == 0 || n > CB_EMAIL_MAX) return CB_AUTH_E_BAD_EMAIL;
    int at = -1;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c <= ' ' || c == 0x7f) return CB_AUTH_E_BAD_EMAIL;
        if (c == '@') {
            if (at >= 0) return CB_AUTH_E_BAD_EMAIL;
            at = (int)i;
        }
        out[i] = (char)(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c);
    }
    out[n] = 0;
    if (at <= 0 || (size_t)at == n - 1) return CB_AUTH_E_BAD_EMAIL;
    const char *dot = strchr(out + at + 1, '.');
    if (!dot || dot == out + at + 1 || dot[1] == 0) return CB_AUTH_E_BAD_EMAIL;
    return CB_OK;
}

// auth.h "Passwords". `username` NULL: not compared (a change has the stored one).
static int check_password(const char *pw, const char *username) {
    if (!pw) return CB_AUTH_E_WEAK_PASSWORD;
    size_t n = strlen(pw);
    if (n > PASSWORD_MAX) return CB_AUTH_E_LONG_PASSWORD;
    // Characters, not bytes: a UTF-8 continuation byte is not one.
    size_t chars = 0;
    for (size_t i = 0; i < n; i++) chars += ((unsigned char)pw[i] & 0xC0) != 0x80;
    if (chars < CB_AUTH_PASSWORD_MIN || cb_auth_password_common(pw)) return CB_AUTH_E_WEAK_PASSWORD;
    if (username && strcasecmp(pw, username) == 0) return CB_AUTH_E_WEAK_PASSWORD;
    return CB_OK;
}

// A new name's rule (names.h; '%', a reserved prefix, among it).
static int check_username(const char *u) { return u ? cb_name_check(u, strlen(u)) : CB_AUTH_E_BAD_USERNAME; }

static void token_hash(const char *token, char out[65]) {
    unsigned char d[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char *)token, strlen(token), d);
    hex_encode(d, sizeof d, out, 65);
}

// ---- sessions --------------------------------------------------------------------

// The prefix of a refresh token the OAuth endpoint issued (auth.h): "o1." and the usual 43 characters,
// hashed whole. A first-party refresh token is the 43 characters alone, so the two kinds differ in length
// and in prefix, and each entry takes only its own (token_kind).
#define OAUTH_REFRESH_PREFIX "o1."
#define OAUTH_REFRESH_PREFIX_LEN 3

// 1: a first-party refresh token's shape, 2: an OAuth one's, 0: neither. The one place the kinds are told apart.
static int token_kind(const char *t) {
    if (!t) return 0;
    size_t n = strlen(t);
    if (n == REFRESH_B64) return 1;
    if (n == OAUTH_REFRESH_PREFIX_LEN + REFRESH_B64 && memcmp(t, OAUTH_REFRESH_PREFIX, OAUTH_REFRESH_PREFIX_LEN) == 0) return 2;
    return 0;
}

// Mints an access token and a fresh refresh token for `u` in session `sess`,
// storing the refresh token's hash, kept until the session's end. CB_OK and *out.
// `grant` NULL: the first-party pair (a version 1 token, a plain refresh token). Else the OAuth pair for
// that grant: a version 2 token with the grant's resource as its audience and `scope` (the grant's, or a
// narrower one a refresh asked for) and a refresh token with the "o1." prefix.
static int issue_as(cb_auth *a, const cb_user_row *u, const cb_session_row *sess, const cb_oauth_grant_row *grant,
                    const char *scope, cb_session *out) {
    const char *session_id = sess->id;
    memset(out, 0, sizeof *out);
    int64_t now_s = cb_auth_now() / 1000;
    cb_jwt_claims c;
    memset(&c, 0, sizeof c);
    memcpy(c.sub, u->id, sizeof c.sub);
    memcpy(c.email, u->email, sizeof c.email);
    memcpy(c.username, u->username, sizeof c.username);
    cb_strlcpy(c.session_id, session_id, sizeof c.session_id);
    if (grant) {
        cb_strlcpy(c.aud, grant->resource, sizeof c.aud);
        cb_strlcpy(c.scope, scope, sizeof c.scope);
    }
    c.iat = now_s;
    c.exp = now_s + a->ttl_s;
    int n = cb_jwt_mint(a->secret, &c, out->access_token, sizeof out->access_token);
    if (n < 0) return n;

    uint8_t raw[REFRESH_RAW];
    cb_random_bytes(raw, sizeof raw);
    char *body = out->refresh_token;
    if (grant) {
        memcpy(body, OAUTH_REFRESH_PREFIX, OAUTH_REFRESH_PREFIX_LEN);
        body += OAUTH_REFRESH_PREFIX_LEN;
    }
    b64url_encode(raw, sizeof raw, body, sizeof out->refresh_token - (size_t)(body - out->refresh_token));
    OPENSSL_cleanse(raw, sizeof raw);
    cb_refresh_row r;
    memset(&r, 0, sizeof r);
    token_hash(out->refresh_token, r.token_hash);
    memcpy(r.user_id, u->id, sizeof r.user_id);
    cb_strlcpy(r.session_id, session_id, sizeof r.session_id);
    r.created_at = cb_auth_now();
    r.expires_at = sess->expires_at;
    int rc = CB_STORE_CALL(a->store, refresh_put, &r);
    if (rc != CB_OK) { memset(out, 0, sizeof *out); return rc; }

    out->expires_in = a->ttl_s;
    out->expires_at = c.exp;
    memcpy(out->user.id, u->id, sizeof out->user.id);
    memcpy(out->user.email, u->email, sizeof out->user.email);
    memcpy(out->user.username, u->username, sizeof out->user.username);
    cb_strlcpy(out->user.session_id, session_id, sizeof out->user.session_id);
    memcpy(out->user.aud, c.aud, sizeof out->user.aud);
    memcpy(out->user.scope, c.scope, sizeof out->user.scope);
    out->user_created_at = u->created_at;
    out->last_sign_in_at = u->last_sign_in_at;
    return CB_OK;
}

static int issue(cb_auth *a, const cb_user_row *u, const cb_session_row *sess, cb_session *out) {
    return issue_as(a, u, sess, NULL, NULL, out);
}

// A new session for `u`, stored (with the OAuth grant row when `grant` is given), then its first pair.
static int begin_session_as(cb_auth *a, const cb_user_row *u, cb_oauth_grant_row *grant, cb_session *out) {
    cb_session_row sess;
    memset(&sess, 0, sizeof sess);
    cb_uuid_v4(sess.id);
    memcpy(sess.user_id, u->id, sizeof sess.user_id);
    sess.created_at = cb_auth_now();
    sess.expires_at = sess.created_at + CB_AUTH_SESSION_MS;
    sess.gen = u->session_gen;
    int rc = CB_STORE_CALL(a->store, session_put, &sess);
    if (rc != CB_OK) return rc;
    if (grant) {
        memcpy(grant->session_id, sess.id, sizeof grant->session_id);
        grant->created_at = sess.created_at;
        grant->expires_at = sess.expires_at;   // the grant ends with its session
        if ((rc = CB_STORE_CALL(a->store, oauth_grant_put, grant)) != CB_OK) return rc;
    }
    return issue_as(a, u, &sess, grant, grant ? grant->scope : NULL, out);
}

static int begin_session(cb_auth *a, const cb_user_row *u, cb_session *out) { return begin_session_as(a, u, NULL, out); }

int cb_auth_oauth_begin(cb_auth *a, const cb_user_row *u, const char *client_id, const char *resource, const char *scope,
                        cb_session *out) {
    if (!a->store) return CB_E_STATE;
    if (!client_id || !client_id[0] || !resource || !resource[0] || !scope) return CB_E_INVALID;
    cb_oauth_grant_row g;
    memset(&g, 0, sizeof g);
    if (strlen(client_id) >= sizeof g.client_id || strlen(resource) >= sizeof g.resource || strlen(scope) >= sizeof g.scope)
        return CB_E_INVALID;
    cb_strlcpy(g.client_id, client_id, sizeof g.client_id);
    cb_strlcpy(g.resource, resource, sizeof g.resource);
    cb_strlcpy(g.scope, scope, sizeof g.scope);
    // The person signed in to a client: the account's last sign-in moves, as cb_auth_signin's does
    // (cb_auth_check_password, the page's check, left it for here, where the person has consented).
    cb_user_row row = *u;
    int64_t now = cb_auth_now();
    int rc = CB_STORE_CALL(a->store, user_touch_sign_in, row.id, now);
    if (rc != CB_OK) return rc;
    row.last_sign_in_at = now;
    return begin_session_as(a, &row, &g, out);
}

int cb_auth_signup(cb_auth *a, const char *email, const char *password, const char *username, cb_session *out) {
    return cb_auth_signup_with(a, email, password, username, NULL, out);
}

// ---- sign-up and recovery (auth.h) --------------------------------------------------------------

bool cb_auth_invites_on(const cb_auth *a) { return a && a->invites; }
bool cb_auth_recovery_on(const cb_auth *a) { return a && a->recovery; }

// Does the store keep invites, recovery codes and the reset mark (store.h, the eight entries)? Judged by its
// entries, never by its name.
static bool store_keeps_gates(const cb_store *s) {
    const cb_store_ops *o = s ? s->ops : NULL;
    return o && o->user_create_with && o->invite_put && o->invites_count && o->recovery_codes_set && o->recovery_codes_count &&
           o->user_recover && o->user_reset && o->user_must_reset;
}

int cb_auth_features_check(cb_ctx *ctx, char *err, size_t cap) {
    const cb_config *cfg = ctx->cfg;
    cb_store *s = ctx->store;
    if (!cfg || !s) return CB_OK;
    const char *on = cfg->signup_invites ? "CBASE_SIGNUP_INVITES=1"
                   : cfg->recovery_codes ? "CBASE_RECOVERY_CODES=1"
                   : cfg->max_accounts > 0 ? "CBASE_MAX_ACCOUNTS" : NULL;
    if (on && !store_keeps_gates(s)) {
        snprintf(err, cap, "%s is set (or the app's default), but the store (%s) keeps no invites, account cap or recovery codes: "
                 "turn it off, or use the SQL store (cbase serve)", on, s->ops && s->ops->name ? s->ops->name : "none");
        return CB_E_INVALID;
    }
    s->max_accounts = cfg->max_accounts;
    return CB_OK;
}

// The store's refusals of an account's creation, as auth's.
static int creation_refused(int rc) {
    return rc == CB_E_CONFLICT ? CB_AUTH_E_EXISTS
         : rc == CB_E_CLOSED   ? CB_AUTH_E_CLOSED
         : rc == CB_E_FULL     ? CB_AUTH_E_FULL
         : rc == CB_E_FORBIDDEN ? CB_AUTH_E_INVITE
                               : rc;
}

// A new set of codes as shown into set, and their hashes for the account `user_id` into h.
static void codes_make(const char *user_id, cb_recovery_set *set, uint8_t h[CB_RECOVERY_CODES][CB_SECRET_HASH]) {
    set->n = CB_RECOVERY_CODES;
    for (int i = 0; i < CB_RECOVERY_CODES; i++) {
        char norm[CB_CODE_CHARS + 1];
        cb_code_new(set->code[i]);
        (void)cb_code_norm(set->code[i], norm);   // a new code is always one
        cb_code_hash(CB_CODE_RECOVERY, user_id, norm, h[i]);
        OPENSSL_cleanse(norm, sizeof norm);
    }
}

int cb_auth_signup_with(cb_auth *a, const char *email, const char *password, const char *username, const cb_signup_opts *o,
                        cb_session *out) {
    if (!a->store) return CB_E_STATE;
    if (o && o->codes) o->codes->n = 0;
    cb_user_row u;
    memset(&u, 0, sizeof u);
    int rc = normalize_email(email, u.email);
    if (rc == CB_OK) rc = check_username(username);
    if (rc == CB_OK) rc = check_password(password, username);
    if (rc != CB_OK) return rc;
    // The invite's form before any cost; whether it is one is the store's, in the account's own write.
    uint8_t invite[CB_SECRET_HASH];
    const char *typed = o ? o->invite : NULL;
    if (a->invites) {
        char norm[CB_CODE_CHARS + 1];
        if (!typed || cb_code_norm(typed, norm) != 0) return CB_AUTH_E_INVITE;
        cb_code_hash(CB_CODE_INVITE, "", norm, invite);
        OPENSSL_cleanse(norm, sizeof norm);
    }
    cb_strlcpy(u.username, username, sizeof u.username);
    if ((rc = cb_bcrypt_hash(password, CB_BCRYPT_COST, u.password_hash)) != CB_OK) return rc;
    cb_uuid_v4(u.id);
    u.created_at = u.last_sign_in_at = cb_auth_now();   // confirmations are off: signed in at once
    const bool codes = a->recovery && o && o->codes;
    if (!a->invites && !codes) {
        rc = CB_STORE_CALL(a->store, user_create, &u);   // as before these settings
    } else {
        uint8_t h[CB_RECOVERY_CODES][CB_SECRET_HASH];
        if (codes) codes_make(u.id, o->codes, h);
        cb_signup_extra x = { .invite = a->invites ? invite : NULL, .now = u.created_at,
                              .codes = (const uint8_t (*)[CB_SECRET_HASH])h, .n_codes = codes ? CB_RECOVERY_CODES : 0 };
        rc = CB_STORE_CALL(a->store, user_create_with, &u, NULL, &x);
        OPENSSL_cleanse(h, sizeof h);
        if (rc != CB_OK && codes) OPENSSL_cleanse(o->codes, sizeof *o->codes);   // no account: no codes to show
    }
    OPENSSL_cleanse(invite, sizeof invite);
    if (rc != CB_OK) return creation_refused(rc);
    if (o && o->row) *o->row = u;
    return out ? begin_session(a, &u, out) : CB_OK;
}

static bool any_user(const cb_user_row *r, void *ud) {
    (void)r;
    (void)ud;
    return false;
}

bool cb_auth_signup_offered(cb_auth *a) {
    if (!a->store || !a->store->one_account) return true;
    // One account looked for: a count >= 1 is the account the store holds. A store that cannot say is
    // offered the form, and its own creation answers then.
    return CB_STORE_CALL(a->store, users_list, "", 0, 1, any_user, NULL) < 1;
}

// Spent on an unknown email, so a miss costs what a wrong password does. A
// hash of a random password nobody kept (htpasswd -B, respelled $2b$).
static const char DUMMY_HASH[] = "$2b$10$OJvZ7hLjzyMHI.C85EGMDOs4pIvjMhJwQ1XaHEDVepxMCI.baQEUO";

// The count after one more failure at `now` (auth.h CB_AUTH_FAIL_*).
static void count_failure(cb_signin_fails *f, int64_t now) {
    if (f->n <= 0 || now - f->last_at > CB_AUTH_FAIL_WINDOW_MS) {
        f->n = 0;
        f->locked_until = 0;
    }
    f->n++;
    f->last_at = now;
    if (f->n > CB_AUTH_FAIL_FREE) {
        int over = f->n - CB_AUTH_FAIL_FREE - 1;   // 0 for the first failure past the free ones
        int64_t lock = CB_AUTH_LOCK_BASE_MS << (over < 20 ? over : 20);   // the shift bounded, the cap is the rule
        if (lock > CB_AUTH_LOCK_MAX_MS) lock = CB_AUTH_LOCK_MAX_MS;
        f->locked_until = now + lock;
    }
}

// The whole seconds a lock has left, at least 1: the Retry-After of a refused sign-in.
static int lock_retry_s(int64_t left_ms) {
    int64_t s = (left_ms + 999) / 1000;
    return s < 1 ? 1 : s > 86400 ? 86400 : (int)s;
}

// ---- names with no account ------------------------------------------------------------
// A name with no account is counted by the same rule as one with an account (count_failure and
// CB_AUTH_FAIL_*), so a refused sign-in is the same answer for every name, in the same time: the
// answer never says which names exist. The count has nothing to protect, so it is kept in memory,
// in a table of CB_AUTH_UNKNOWN_SLOTS names. A name that is new when the table is full takes the
// slot of the name heard from longest ago, so any number of random names uses the same memory.

// If `email` is locked at `now`: true, and *retry_s is the seconds left.
static bool unknown_locked(cb_auth *a, const char *email, int64_t now, int *retry_s) {
    bool locked = false;
    pthread_mutex_lock(&a->unk_mu);
    for (int i = 0; i < CB_AUTH_UNKNOWN_SLOTS; i++) {
        unk_slot *s = &a->unk[i];
        if (s->email[0] && strcmp(s->email, email) == 0) {
            if (s->f.n > 0 && s->f.locked_until > now) {
                locked = true;
                if (retry_s) *retry_s = lock_retry_s(s->f.locked_until - now);
            }
            break;
        }
    }
    pthread_mutex_unlock(&a->unk_mu);
    return locked;
}

// One more failure at `email`, at `now`.
static void unknown_count(cb_auth *a, const char *email, int64_t now) {
    pthread_mutex_lock(&a->unk_mu);
    unk_slot *at = NULL, *free_slot = NULL, *oldest = NULL;
    for (int i = 0; i < CB_AUTH_UNKNOWN_SLOTS; i++) {
        unk_slot *s = &a->unk[i];
        if (!s->email[0]) { if (!free_slot) free_slot = s; continue; }
        if (strcmp(s->email, email) == 0) { at = s; break; }
        if (!oldest || s->f.last_at < oldest->f.last_at) oldest = s;
    }
    if (!at) {
        at = free_slot ? free_slot : oldest;   // the table is never empty of both
        memset(at, 0, sizeof *at);
        cb_strlcpy(at->email, email, sizeof at->email);
    }
    count_failure(&at->f, now);
    pthread_mutex_unlock(&a->unk_mu);
}

// Tests only (auth.h): the count of a name with no account, with no bcrypt, and the slots in use.
void cb_auth_test_unknown_fail(cb_auth *a, const char *email, int64_t now) { unknown_count(a, email, now); }
int cb_auth_test_unknown_used(cb_auth *a) {
    int n = 0;
    pthread_mutex_lock(&a->unk_mu);
    for (int i = 0; i < CB_AUTH_UNKNOWN_SLOTS; i++) n += a->unk[i].email[0] != 0;
    pthread_mutex_unlock(&a->unk_mu);
    return n;
}

// The password checked against u's hash, counted (auth.h CB_AUTH_FAIL_*):
// CB_OK, CB_AUTH_E_BAD_LOGIN, CB_AUTH_E_TOO_MANY (locked: not even checked),
// or a store error. A sign-in and a password change's current password both
// come through here, so a stolen access token cannot guess the password
// faster than a sign-in can.
static int verify_counted(cb_auth *a, const cb_user_row *u, const char *password, int64_t now, int *retry_s) {
    cb_signin_fails f;
    memset(&f, 0, sizeof f);
    int rc = CB_STORE_CALL(a->store, signin_fails_get, u->email, now, &f);
    if (rc != CB_OK && rc != CB_E_NOT_FOUND) return rc;
    bool counted = rc == CB_OK && f.n > 0;
    if (counted && f.locked_until > now) {   // no bcrypt, no write
        if (retry_s) *retry_s = lock_retry_s(f.locked_until - now);
        return CB_AUTH_E_TOO_MANY;
    }
    if (!u->password_hash[0]) {
        // An account made by an identity provider has no password: no guess can be right, so none
        // is counted, and the bcrypt is spent anyway so the answer takes a wrong password's time.
        (void)cb_bcrypt_verify(password, DUMMY_HASH);
        return CB_AUTH_E_BAD_LOGIN;
    }
    int ok = cb_bcrypt_verify(password, u->password_hash);
    if (ok < 0) CB_WARN("auth", "user %s: stored hash does not parse as bcrypt", u->id);
    if (ok != 1) {
        count_failure(&f, now);
        if (f.locked_until) CB_WARN("auth", "user %s: %d failed sign-ins; locked for %lld s", u->id, f.n,
                                    (long long)((f.locked_until - now) / 1000));
        rc = CB_STORE_CALL(a->store, signin_fails_put, u->email, &f, now);
        if (rc != CB_OK) CB_WARN("auth", "user %s: the failed sign-in was not counted: %s", u->id, cb_strerror(rc));
        return CB_AUTH_E_BAD_LOGIN;
    }
    if (counted && (rc = CB_STORE_CALL(a->store, signin_fails_clear, u->email)) != CB_OK)
        CB_WARN("auth", "user %s: the failed sign-ins were not cleared: %s", u->id, cb_strerror(rc));
    return CB_OK;
}

static int check_password_at(cb_auth *a, const char *email, const char *password, int64_t now, cb_user_row *out,
                             int *retry_s) {
    if (!a->store) return CB_E_STATE;
    char em[CB_EMAIL_MAX + 1];
    if (!password || normalize_email(email, em) != CB_OK) return CB_AUTH_E_BAD_LOGIN;
    cb_user_row u;
    int rc = CB_STORE_CALL(a->store, user_by_email, em, &u);
    if (rc == CB_E_NOT_FOUND) {
        // As an account's: locked at once with no bcrypt, else a bcrypt and one more failure.
        if (unknown_locked(a, em, now, retry_s)) return CB_AUTH_E_TOO_MANY;
        (void)cb_bcrypt_verify(password, DUMMY_HASH);
        unknown_count(a, em, now);
        return CB_AUTH_E_BAD_LOGIN;
    }
    if (rc != CB_OK) return rc;
    if ((rc = verify_counted(a, &u, password, now, retry_s)) != CB_OK) return rc;
    *out = u;
    // The right password, and the operator's one-time one: a new password first (cb_auth_recover). Only now, so
    // the mark says nothing to whoever does not hold the password.
    rc = CB_STORE_CALL(a->store, user_must_reset, u.id);
    if (rc == 1) return CB_AUTH_E_MUST_RESET;
    return rc < 0 && rc != CB_E_NOTIMPL ? rc : CB_OK;   // a store with no reset marks has none
}

int cb_auth_check_password(cb_auth *a, const char *email, const char *password, cb_user_row *out) {
    return cb_auth_check_password_r(a, email, password, out, NULL);
}

int cb_auth_check_password_r(cb_auth *a, const char *email, const char *password, cb_user_row *out, int *retry_s) {
    return check_password_at(a, email, password, cb_auth_now(), out, retry_s);
}

int cb_auth_signin(cb_auth *a, const char *email, const char *password, cb_session *out) {
    return cb_auth_signin_r(a, email, password, out, NULL);
}

int cb_auth_signin_r(cb_auth *a, const char *email, const char *password, cb_session *out, int *retry_s) {
    cb_user_row u;
    int64_t now = cb_auth_now();   // one reading for the count and the sign-in's time
    int rc = check_password_at(a, email, password, now, &u, retry_s);
    if (rc != CB_OK) return rc;
    if ((rc = CB_STORE_CALL(a->store, user_touch_sign_in, u.id, now)) != CB_OK) return rc;
    u.last_sign_in_at = now;
    return begin_session(a, &u, out);
}

// ---- recovery (auth.h cb_auth_recover) ------------------------------------------------------------

// The count of wrong recovery codes at a name: the sign-in table's row, under a key of its own, so a name's
// password and its codes are counted apart. For every name, one with no account too: the answer is the same.
static void recover_key(const char *email, char out[CB_EMAIL_MAX + 16]) { snprintf(out, CB_EMAIL_MAX + 16, "recovery %s", email); }

// One more wrong code at `key`: CB_AUTH_RECOVER_FAILS in the hour since the first locks the codes for
// CB_AUTH_RECOVER_LOCK_MS.
static void recover_count(cb_auth *a, const char *key, cb_signin_fails *f, int64_t now) {
    if (f->n <= 0 || now - f->last_at > CB_AUTH_RECOVER_LOCK_MS) memset(f, 0, sizeof *f);
    f->n++;
    f->last_at = now;
    if (f->n >= CB_AUTH_RECOVER_FAILS) f->locked_until = now + CB_AUTH_RECOVER_LOCK_MS;
    int rc = CB_STORE_CALL(a->store, signin_fails_put, key, f, now);
    if (rc != CB_OK) CB_WARN("auth", "a wrong recovery code was not counted: %s", cb_strerror(rc));
}

// The account is in again, by a new password: every session it had is over (the store wrote it), the held ones
// and their sockets too, its counts are cleared, and a session begins when one is wanted.
static int recovered(cb_auth *a, cb_user_row *u, const char *key, cb_user_row *row, cb_session *out) {
    ended(a, u->id, NULL, NULL);
    (void)CB_STORE_CALL(a->store, signin_fails_clear, u->email);
    if (key) (void)CB_STORE_CALL(a->store, signin_fails_clear, key);
    int64_t now = cb_auth_now();
    int rc = CB_STORE_CALL(a->store, user_get, u->id, u);   // the new generation, for the session's
    if (rc == CB_OK) rc = CB_STORE_CALL(a->store, user_touch_sign_in, u->id, now);
    if (rc != CB_OK) return rc;
    u->last_sign_in_at = now;
    if (row) *row = *u;
    return out ? begin_session(a, u, out) : CB_OK;
}

static int recover_code(cb_auth *a, const char *email, const char *secret, const char *new_password, cb_user_row *row,
                        cb_session *out, int *retry_s) {
    char key[CB_EMAIL_MAX + 16];
    recover_key(email, key);
    int64_t now = cb_auth_now();
    cb_signin_fails f;
    memset(&f, 0, sizeof f);
    int rc = CB_STORE_CALL(a->store, signin_fails_get, key, now, &f);
    if (rc != CB_OK && rc != CB_E_NOT_FOUND) return rc;
    if (rc == CB_OK && f.n > 0 && f.locked_until > now) {   // no bcrypt, no write
        if (retry_s) *retry_s = lock_retry_s(f.locked_until - now);
        return CB_AUTH_E_TOO_MANY;
    }
    // The new password's hash before the code is looked at: it goes in the same write that uses the code, and
    // every name and code costs the same bcrypt, so the time says nothing of either.
    char hash[CB_BCRYPT_HASH_LEN + 1];
    if ((rc = cb_bcrypt_hash(new_password, CB_BCRYPT_COST, hash)) != CB_OK) return rc;
    cb_user_row u;
    char norm[CB_CODE_CHARS + 1];
    rc = CB_STORE_CALL(a->store, user_by_email, email, &u);
    if (rc != CB_OK && rc != CB_E_NOT_FOUND) goto out;
    if (rc == CB_OK && cb_code_norm(secret, norm) == 0) {
        uint8_t h[CB_SECRET_HASH];
        cb_code_hash(CB_CODE_RECOVERY, u.id, norm, h);
        rc = CB_STORE_CALL(a->store, user_recover, u.id, h, hash);
        OPENSSL_cleanse(h, sizeof h);
        if (rc == CB_OK) {
            CB_INFO("auth", "user %s: signed in with a recovery code; every session ended", u.id);
            rc = recovered(a, &u, key, row, out);
            goto out;
        }
        if (rc != CB_E_NOT_FOUND) goto out;
    }
    recover_count(a, key, &f, now);
    rc = CB_AUTH_E_BAD_LOGIN;
out:
    OPENSSL_cleanse(norm, sizeof norm);
    OPENSSL_cleanse(hash, sizeof hash);
    return rc;
}

// The one-time password, checked as a sign-in's (counted, locked), and the new password in the write that clears
// the mark. An account with no mark is refused as a wrong password is, after the same check.
static int recover_reset(cb_auth *a, const char *email, const char *secret, const char *new_password, cb_user_row *row,
                         cb_session *out, int *retry_s) {
    cb_user_row u;
    int rc = check_password_at(a, email, secret, cb_auth_now(), &u, retry_s);
    if (rc == CB_OK) return CB_AUTH_E_BAD_LOGIN;   // right, but no reset: this is no way to change a password
    if (rc != CB_AUTH_E_MUST_RESET) return rc;
    if ((rc = check_password(new_password, u.username)) != CB_OK) return rc;
    if (strcmp(secret, new_password) == 0) return CB_AUTH_E_SAME_PASSWORD;
    char hash[CB_BCRYPT_HASH_LEN + 1];
    if ((rc = cb_bcrypt_hash(new_password, CB_BCRYPT_COST, hash)) != CB_OK) return rc;
    rc = CB_STORE_CALL(a->store, user_recover, u.id, NULL, hash);
    if (rc == CB_OK) {
        CB_INFO("auth", "user %s: a new password after the operator's reset; every session ended", u.id);
        rc = recovered(a, &u, NULL, row, out);
    }
    OPENSSL_cleanse(hash, sizeof hash);
    return rc;
}

int cb_auth_recover(cb_auth *a, int how, const char *email, const char *username, const char *secret, const char *new_password,
                    cb_user_row *row, cb_session *out, int *retry_s) {
    if (!a->store || (how == CB_RECOVER_CODE && !a->recovery)) return CB_E_STATE;
    if (how != CB_RECOVER_CODE && how != CB_RECOVER_RESET) return CB_E_INVALID;
    char em[CB_EMAIL_MAX + 1];
    if (!secret || normalize_email(email, em) != CB_OK) return CB_AUTH_E_BAD_LOGIN;
    // The new password's rules first: they read nothing, so they say nothing of the name.
    int rc = check_password(new_password, username);
    if (rc != CB_OK) return rc;
    return how == CB_RECOVER_CODE ? recover_code(a, em, secret, new_password, row, out, retry_s)
                                  : recover_reset(a, em, secret, new_password, row, out, retry_s);
}

int cb_auth_reset_finish(cb_auth *a, const char *user_id, const char *new_password, cb_user_row *row) {
    if (!a->store) return CB_E_STATE;
    cb_user_row u;
    int rc = CB_STORE_CALL(a->store, user_get, user_id, &u);
    if (rc != CB_OK) return rc == CB_E_NOT_FOUND ? CB_AUTH_E_BAD_LOGIN : rc;
    rc = CB_STORE_CALL(a->store, user_must_reset, u.id);
    if (rc < 0) return rc;
    if (rc != 1) return CB_AUTH_E_BAD_LOGIN;   // reset finished already (a second tab), or never
    if ((rc = check_password(new_password, u.username)) != CB_OK) return rc;
    if (u.password_hash[0] && cb_bcrypt_verify(new_password, u.password_hash) == 1) return CB_AUTH_E_SAME_PASSWORD;
    char hash[CB_BCRYPT_HASH_LEN + 1];
    if ((rc = cb_bcrypt_hash(new_password, CB_BCRYPT_COST, hash)) != CB_OK) return rc;
    rc = CB_STORE_CALL(a->store, user_recover, u.id, NULL, hash);
    if (rc == CB_OK) {
        CB_INFO("auth", "user %s: a new password after the operator's reset; every session ended", u.id);
        rc = recovered(a, &u, NULL, row, NULL);
    }
    OPENSSL_cleanse(hash, sizeof hash);
    return rc;
}

int cb_auth_new_codes(cb_auth *a, const cb_user *u, const char *current, cb_recovery_set *out, int *retry_s) {
    out->n = 0;
    if (!a->store || !a->recovery) return CB_E_STATE;
    if (!current) return CB_AUTH_E_BAD_LOGIN;
    cb_user_row row;
    int rc = CB_STORE_CALL(a->store, user_get, u->id, &row);
    if (rc != CB_OK) return rc;
    int64_t now = cb_auth_now();
    if ((rc = verify_counted(a, &row, current, now, retry_s)) != CB_OK) return rc;
    uint8_t h[CB_RECOVERY_CODES][CB_SECRET_HASH];
    codes_make(row.id, out, h);
    rc = CB_STORE_CALL(a->store, recovery_codes_set, row.id, (const uint8_t (*)[CB_SECRET_HASH])h, CB_RECOVERY_CODES, now);
    OPENSSL_cleanse(h, sizeof h);
    if (rc != CB_OK) OPENSSL_cleanse(out, sizeof *out);
    else CB_INFO("auth", "user %s: a new set of recovery codes; the old set is void", row.id);
    return rc;
}

int cb_auth_store_reset(cb_store *s, const char *user_id, char one_time[CB_CODE_TEXT]) {
    one_time[0] = 0;
    char pw[CB_CODE_TEXT], hash[CB_BCRYPT_HASH_LEN + 1];
    cb_code_new(pw);
    int rc = cb_bcrypt_hash(pw, CB_BCRYPT_COST, hash);
    if (rc == CB_OK) rc = CB_STORE_CALL(s, user_reset, user_id, hash, cb_auth_now());
    if (rc == CB_OK) {
        memcpy(one_time, pw, sizeof pw);
        CB_INFO("auth", "user %s: reset by the operator: a one-time password, every session ended, passkeys and recovery codes deleted",
                user_id);
    }
    OPENSSL_cleanse(pw, sizeof pw);
    OPENSSL_cleanse(hash, sizeof hash);
    return rc;
}

int cb_auth_operator_reset(cb_auth *a, const char *user_id, char one_time[CB_CODE_TEXT]) {
    if (!a->store) return CB_E_STATE;
    int rc = cb_auth_store_reset(a->store, user_id, one_time);
    if (rc == CB_OK) ended(a, user_id, NULL, NULL);
    return rc;
}

int cb_auth_invites_make(cb_store *s, int n, int64_t now_ms, char (*out)[CB_CODE_TEXT]) {
    if (n < 1 || n > CB_INVITES_MAX) return CB_E_INVALID;
    if (!s || !s->ops->invite_put) return CB_E_NOTIMPL;
    for (int i = 0; i < n; i++) {
        char norm[CB_CODE_CHARS + 1];
        uint8_t h[CB_SECRET_HASH];
        cb_code_new(out[i]);
        (void)cb_code_norm(out[i], norm);
        cb_code_hash(CB_CODE_INVITE, "", norm, h);
        int rc = CB_STORE_CALL(s, invite_put, h, now_ms, now_ms + CB_INVITE_TTL_MS);
        OPENSSL_cleanse(norm, sizeof norm);
        if (rc != CB_OK) {
            OPENSSL_cleanse(out, (size_t)n * sizeof *out);
            return rc;
        }
    }
    return CB_OK;
}

// Is the session over for u (auth.h): revoked, or begun at a generation the
// user has since ended (all but kept_session). Its end needs no check here:
// session_get answers none past it, and a token never outlives its session.
static bool session_over(const cb_session_row *s, const cb_user_row *u) {
    if (s->revoked) return true;
    return s->gen < u->session_gen && strcmp(s->id, u->kept_session) != 0;
}

// What an OAuth refresh asks of its grant (cb_auth_oauth_refresh); NULL for the first-party entry.
typedef struct {
    const char *client_id;
    const char *resource;   // NULL: not asked
    const char *scope;      // NULL: the grant's
} oauth_ask;

// Gives back the token this rotation just spent (store.h refresh_unspend), when this rotation was the one that spent
// it: `r` is the row the take returned, so a token that was already spent (a retry inside the grace) is left as it was.
// A store failure is logged and leaves the token spent, as a refusal did before; the caller's refusal stands either way.
static void unspend(cb_auth *a, const char *hash, const cb_refresh_row *r, int64_t now) {
    if (r->revoked) return;
    int rc = CB_STORE_CALL(a->store, refresh_unspend, hash, now, r->expires_at);
    if (rc != CB_OK) CB_WARN("auth", "session %s: a refused refresh token could not be given back: %s", r->session_id, cb_strerror(rc));
}

// THE ONE ROTATION (rotation, the grace, reuse detection, the session checks), for both kinds of refresh
// token: `ask` NULL is cb_auth_refresh (a first-party token only), else cb_auth_oauth_refresh (an "o1."
// token only, then its grant's checks). A token of the other kind is refused before any row is read.
static int refresh_as(cb_auth *a, const char *refresh_token, const oauth_ask *ask, cb_session *out) {
    if (!a->store) return CB_E_STATE;
    if (token_kind(refresh_token) != (ask ? 2 : 1)) return CB_AUTH_E_BAD_REFRESH;
    char h[65];
    token_hash(refresh_token, h);
    cb_refresh_row r;
    int64_t now = cb_auth_now();
    int rc = CB_STORE_CALL(a->store, refresh_take, h, now, CB_AUTH_SPENT_TOKEN_MS, &r);
    if (rc == CB_E_NOT_FOUND) return CB_AUTH_E_BAD_REFRESH;
    if (rc != CB_OK) return rc;
    cb_user_row u;
    rc = CB_STORE_CALL(a->store, user_get, r.user_id, &u);
    if (rc == CB_E_NOT_FOUND) return CB_AUTH_E_BAD_REFRESH;
    if (rc != CB_OK) return rc;
    // The session decides first, read strongly consistent (finding M3): a
    // session ended by a logout, a global sign-out, a password change or a
    // detected reuse never refreshes again, whatever its tokens say.
    cb_session_row sess;
    rc = CB_STORE_CALL(a->store, session_get, r.session_id, now, &sess);
    if (rc == CB_E_NOT_FOUND) {
        // A session begun before sessions were stored: its row is made now,
        // from the token, at generation 0 (it began before any generation
        // was ended), so it can be ended like any other. One past its end
        // never gets here with a live token, but an old token that carries no
        // end of its own does: refused by its session's end.
        memset(&sess, 0, sizeof sess);
        cb_strlcpy(sess.id, r.session_id, sizeof sess.id);
        memcpy(sess.user_id, r.user_id, sizeof sess.user_id);
        sess.created_at = r.created_at;
        sess.expires_at = r.created_at + CB_AUTH_SESSION_MS;
        if (sess.expires_at <= now) return CB_AUTH_E_BAD_REFRESH;
        if ((rc = CB_STORE_CALL(a->store, session_put, &sess)) != CB_OK) return rc;
    } else if (rc != CB_OK) {
        return rc;
    }
    if (session_over(&sess, &u)) return CB_AUTH_E_REFRESH_USED;
    if (r.revoked && now - r.revoked_at <= CB_AUTH_REUSE_GRACE_MS) {
        CB_INFO("auth", "session %s: a refresh token used %lld ms ago was presented again; within the grace, a new pair",
                r.session_id, (long long)(now - r.revoked_at));
    } else if (r.revoked) {
        // Reuse: end the whole session, so a stolen token and its legitimate
        // holder are both signed out. One write.
        CB_WARN("auth", "session %s: a consumed refresh token was presented; session revoked", r.session_id);
        rc = CB_STORE_CALL(a->store, session_revoke, r.session_id, r.user_id, sess.expires_at);
        if (rc == CB_OK) ended(a, r.user_id, r.session_id, NULL);
        return rc == CB_OK ? CB_AUTH_E_REFRESH_USED : rc;
    }
    if (!ask) return issue(a, &u, &sess, out);

    // An OAuth session: what it was issued for (the grant row) decides what this refresh may be.
    cb_oauth_grant_row g;
    rc = CB_STORE_CALL(a->store, oauth_grant_get, r.session_id, now, &g);
    if (rc == CB_E_NOT_FOUND) {
        // An "o1." token whose session has no grant: it cannot say what it is for, so it is no token, and
        // the session goes with it.
        CB_WARN("auth", "session %s: an OAuth refresh token whose session has no grant; session revoked", r.session_id);
        rc = CB_STORE_CALL(a->store, session_revoke, r.session_id, r.user_id, sess.expires_at);
        if (rc == CB_OK) ended(a, r.user_id, r.session_id, NULL);
        return rc == CB_OK ? CB_AUTH_E_BAD_REFRESH : rc;
    }
    if (rc != CB_OK) return rc;
    // The three refusals below are the ask's fault, not the token's, and the rotation above has already spent it:
    // give it back (unspend), or a wrong client_id from a stranger holding a stolen token would burn the owner's, and
    // the owner's retry past the grace would read as reuse and revoke the whole session.
    if (strcmp(g.client_id, ask->client_id) != 0) {
        // Another client's token: refused, the session and the token left alone.
        CB_WARN("auth", "session %s: a refresh token presented by client %s, issued to another", r.session_id, ask->client_id);
        unspend(a, h, &r, now);
        return CB_AUTH_E_BAD_REFRESH;
    }
    if (ask->resource && strcmp(g.resource, ask->resource) != 0) { unspend(a, h, &r, now); return CB_AUTH_E_BAD_RESOURCE; }
    const char *scope = g.scope;
    if (ask->scope) {
        if (!cb_oauth_scope_has_all(g.scope, ask->scope)) { unspend(a, h, &r, now); return CB_AUTH_E_BAD_SCOPE; }   // narrowing only
        scope = ask->scope;
    }
    return issue_as(a, &u, &sess, &g, scope, out);
}

int cb_auth_refresh(cb_auth *a, const char *refresh_token, cb_session *out) { return refresh_as(a, refresh_token, NULL, out); }

int cb_auth_oauth_refresh(cb_auth *a, const char *refresh_token, const char *client_id, const char *resource,
                          const char *scope, cb_session *out) {
    if (!client_id) return CB_AUTH_E_BAD_REFRESH;
    oauth_ask ask = { .client_id = client_id, .resource = resource, .scope = scope };
    return refresh_as(a, refresh_token, &ask, out);
}

// One session ended (a logout, an OAuth revocation): the write, then the table and its sockets.
static int end_session(cb_auth *a, const char *session_id, const char *user_id) {
    int rc = CB_STORE_CALL(a->store, session_revoke, session_id, user_id, cb_auth_now() + CB_AUTH_SESSION_MS);
    if (rc == CB_OK) ended(a, user_id, session_id, NULL);
    return rc;
}

int cb_auth_oauth_revoke_session(cb_auth *a, const char *session_id, const char *user_id) {
    if (!a->store) return CB_E_STATE;
    if (!session_id || !user_id) return CB_E_INVALID;
    return end_session(a, session_id, user_id);
}

// Does the session belong to `client_id` (its grant row says so)? NULL `client_id` is every client's. A session with
// no grant belongs to none.
static int session_of_client(cb_auth *a, const char *session_id, const char *client_id, bool *yes) {
    *yes = true;
    if (!client_id) return CB_OK;
    cb_oauth_grant_row g;
    int rc = CB_STORE_CALL(a->store, oauth_grant_get, session_id, cb_auth_now(), &g);
    if (rc == CB_E_NOT_FOUND) { *yes = false; return CB_OK; }
    if (rc != CB_OK) return rc;
    *yes = strcmp(g.client_id, client_id) == 0;
    return CB_OK;
}

int cb_auth_oauth_revoke_token(cb_auth *a, const char *token, const char *client_id) {
    if (!a->store) return CB_E_STATE;
    if (!token) return CB_OK;
    bool mine;
    if (token_kind(token) == 2) {
        // A refresh token: its row names the session. Taking it marks it spent, which a revoked session makes
        // no difference to. An unknown (or expired) one is no row: nothing to revoke.
        char h[65];
        token_hash(token, h);
        cb_refresh_row r;
        int64_t now = cb_auth_now();
        int rc = CB_STORE_CALL(a->store, refresh_take, h, now, CB_AUTH_SPENT_TOKEN_MS, &r);
        if (rc == CB_E_NOT_FOUND) return CB_OK;
        if (rc != CB_OK) return rc;
        rc = session_of_client(a, r.session_id, client_id, &mine);
        if (rc != CB_OK) return rc;
        if (!mine) {
            // Another client's token: not this one's to end, and not to be spent by asking.
            unspend(a, h, &r, now);
            return CB_OK;
        }
        return end_session(a, r.session_id, r.user_id);
    }
    // An access token (the OAuth verification only: a first-party token, a bad one, one of an ended session
    // is none of ours to revoke).
    cb_user u;
    int rc = cb_auth_verify_oauth_token(a, token, &u);
    if (rc == CB_E_AUTH) return CB_OK;
    if (rc != CB_OK) return rc;
    rc = session_of_client(a, u.session_id, client_id, &mine);
    if (rc != CB_OK) return rc;
    return mine ? end_session(a, u.session_id, u.id) : CB_OK;
}

int cb_auth_logout(cb_auth *a, const cb_user *u, cb_logout_scope scope) {
    if (!a->store) return CB_E_STATE;
    if (scope != CB_LOGOUT_GLOBAL) return end_session(a, u->session_id, u->id);
    int rc = CB_STORE_CALL(a->store, user_end_sessions, u->id);
    if (rc == CB_OK) ended(a, u->id, NULL, NULL);
    return rc;
}

int cb_auth_change_password(cb_auth *a, const cb_user *u, const char *current, const char *new_password) {
    return cb_auth_change_password_r(a, u, current, new_password, NULL);
}

int cb_auth_change_password_r(cb_auth *a, const cb_user *u, const char *current, const char *new_password, int *retry_s) {
    if (!a->store) return CB_E_STATE;
    if (!current) return CB_AUTH_E_BAD_LOGIN;
    cb_user_row row;
    int rc = CB_STORE_CALL(a->store, user_get, u->id, &row);
    if (rc != CB_OK) return rc;
    int64_t now = cb_auth_now();
    // The current password first (finding M1): an access token alone does
    // not prove the caller owns the account.
    if ((rc = verify_counted(a, &row, current, now, retry_s)) != CB_OK) return rc;
    if ((rc = check_password(new_password, row.username)) != CB_OK) return rc;
    if (strcmp(current, new_password) == 0) return CB_AUTH_E_SAME_PASSWORD;
    char hash[CB_BCRYPT_HASH_LEN + 1];
    if ((rc = cb_bcrypt_hash(new_password, CB_BCRYPT_COST, hash)) != CB_OK) return rc;
    // The new hash and the end of every other session, in one write: whoever
    // held a stolen session is out, the caller stays in.
    rc = CB_STORE_CALL(a->store, user_set_password, u->id, hash, u->session_id);
    if (rc == CB_OK) ended(a, u->id, NULL, u->session_id);   // every other session, and its sockets
    return rc;
}

// ---- the account's delete, and its providers' grants ----------------------------------------

static _Atomic int64_t g_revoke_failures;
int64_t cb_auth_revoke_failures(void) { return g_revoke_failures; }

#define GRANTS_MAX 16
typedef struct {
    struct { int idp; char client_id[CB_IDENTITY_CLIENT_MAX + 1]; char grant[CB_IDENTITY_GRANT_MAX]; } g[GRANTS_MAX];
    int n;
} grants;

static bool grant_of(const cb_identity_row *r, void *ud) {
    grants *gs = ud;
    if (!r->grant[0]) return true;
    gs->g[gs->n].idp = r->idp;
    cb_strlcpy(gs->g[gs->n].client_id, r->client_id, sizeof gs->g[0].client_id);
    cb_strlcpy(gs->g[gs->n].grant, r->grant, sizeof gs->g[0].grant);
    return ++gs->n < GRANTS_MAX;
}

// Every grant of user_id's identities revoked at its provider (auth.h cb_auth_delete_user).
static int revoke_grants(cb_auth *a, const char *user_id) {
    grants *gs = calloc(1, sizeof *gs);
    if (!gs) return CB_E_NOMEM;
    int rc = CB_STORE_CALL(a->store, identities_of, user_id, grant_of, gs);
    if (rc < 0 && rc != CB_E_NOTIMPL) {
        // Not read, so not revoked: the delete fails, and its retry revokes them.
        free(gs);
        return rc;
    }
    for (int i = 0; i < gs->n; i++) {
        char refresh[CB_OIDC_REFRESH_MAX + 1];
        int r = cb_oidc_open(a->oidc, gs->g[i].grant, refresh, sizeof refresh) < 0 ? CB_E_AUTH : CB_E_IO;
        for (int t = 0; r == CB_E_IO && t < 2; t++) r = cb_oidc_revoke(a->oidc, gs->g[i].idp, gs->g[i].client_id, refresh, cb_auth_now());
        OPENSSL_cleanse(refresh, sizeof refresh);
        if (r != CB_OK) {
            g_revoke_failures++;
            CB_ERROR("auth", "user %s: the grant at provider %d was not revoked (%s); the account is deleted all the same",
                     user_id, gs->g[i].idp, r == CB_E_AUTH ? "refused, or it does not open" : cb_strerror(r));
        }
    }
    OPENSSL_cleanse(gs, sizeof *gs);
    free(gs);
    return CB_OK;
}

int cb_auth_delete_user(cb_auth *a, const char *user_id) {
    if (!a->store) return CB_E_STATE;
    int rc = revoke_grants(a, user_id);
    if (rc != CB_OK) return rc;
    rc = CB_STORE_CALL(a->store, user_delete, user_id);
    if (rc == CB_OK) ended(a, user_id, NULL, NULL);
    return rc;
}

// ---- sign-in with an identity provider (auth.h) ---------------------------------------------

// The ask's token verified: CB_OK and *id, or the refusal as auth.h says.
static int oidc_verified(cb_auth *a, const cb_oidc_ask *q, cb_oidc_identity *id) {
    if (!a->store) return CB_E_STATE;
    if (!q) return CB_AUTH_E_NO_PROVIDER;   // a provider that is off is the verifier's CB_E_NOT_FOUND
    int rc = cb_oidc_verify(a->oidc, q->idp, q->id_token, q->id_token_len, q->nonce, q->nonce_len, cb_auth_now(), id);
    if (rc == CB_E_NOT_FOUND) return CB_AUTH_E_NO_PROVIDER;
    if (rc == CB_E_AUTH) return CB_AUTH_E_BAD_IDENTITY;
    if (rc == CB_E_IO) return CB_E_BUSY;   // the provider's keys: a moment's outage, sent again
    return rc;
}

// The token's one use (auth.h): CB_OK, CB_AUTH_E_BAD_IDENTITY for a second, or the store's failure.
static int oidc_claim(cb_auth *a, const cb_oidc_identity *id) {
    int64_t until = (id->exp + CB_OIDC_SKEW_S) * 1000 + 1000;
    int rc = CB_STORE_CALL(a->store, once_claim, id->key, until, cb_auth_now());
    if (rc == CB_E_CONFLICT) {
        CB_WARN("auth", "an identity token was presented a second time (subject %.8s...)", id->sub);
        return CB_AUTH_E_BAD_IDENTITY;
    }
    return rc;
}

// The grant for an identity that holds none, sealed into out ("" when there is no code, no key, or
// the exchange failed: logged, the sign-in goes on).
static void oidc_grant(cb_auth *a, const cb_oidc_ask *q, const cb_oidc_identity *id, char out[CB_IDENTITY_GRANT_MAX]) {
    out[0] = 0;
    if (!q->code || !q->code_len || !cb_oidc_can_exchange(a->oidc, q->idp)) return;
    char refresh[CB_OIDC_REFRESH_MAX + 1];
    int rc = cb_oidc_exchange(a->oidc, q->idp, id->client_id, id->sub, q->code, q->code_len, cb_auth_now(), refresh, sizeof refresh);
    if (rc == CB_OK && cb_oidc_seal(a->oidc, refresh, out, CB_IDENTITY_GRANT_MAX) < 0) {
        out[0] = 0;
        rc = CB_E_NOMEM;
    }
    OPENSSL_cleanse(refresh, sizeof refresh);
    if (rc != CB_OK) CB_WARN("auth", "provider %d: the code was not exchanged (%s); the identity holds no grant yet", q->idp, cb_strerror(rc));
}

// The identity row a verified token makes, for user_id.
static void identity_from(cb_identity_row *r, const cb_oidc_ask *q, const cb_oidc_identity *id, const char *user_id, int64_t now) {
    memset(r, 0, sizeof *r);
    r->idp = q->idp;
    cb_strlcpy(r->subject, id->sub, sizeof r->subject);
    cb_strlcpy(r->user_id, user_id, sizeof r->user_id);
    cb_strlcpy(r->client_id, id->client_id, sizeof r->client_id);
    cb_strlcpy(r->email, id->email, sizeof r->email);
    r->email_verified = id->email_verified;
    r->private_email = id->private_email;
    r->created_at = r->updated_at = now;
}

// A known identity, kept up to date: the provider's email when it says one (it may change: a relay
// address turned off), and a grant when it holds none and a code came. Its write failing is logged
// only: the sign-in it rides on is not the identity's bookkeeping.
static void identity_refresh(cb_auth *a, cb_identity_row *r, const cb_oidc_ask *q, const cb_oidc_identity *id) {
    bool changed = false;
    if (id->email[0] && (strcmp(r->email, id->email) != 0 || r->email_verified != id->email_verified ||
                         r->private_email != id->private_email)) {
        cb_strlcpy(r->email, id->email, sizeof r->email);
        r->email_verified = id->email_verified;
        r->private_email = id->private_email;
        changed = true;
    }
    if (!r->grant[0]) {
        oidc_grant(a, q, id, r->grant);
        if (r->grant[0]) {
            cb_strlcpy(r->client_id, id->client_id, sizeof r->client_id);
            changed = true;
        }
    }
    if (!changed) return;
    r->updated_at = cb_auth_now();
    int rc = CB_STORE_CALL(a->store, identity_put, r, false);
    if (rc != CB_OK) CB_WARN("auth", "user %s: the identity was not updated: %s", r->user_id, cb_strerror(rc));
}

// A session for the account behind identity r.
static int identity_session(cb_auth *a, cb_identity_row *r, const cb_oidc_ask *q, const cb_oidc_identity *id, cb_session *out) {
    cb_user_row u;
    int rc = CB_STORE_CALL(a->store, user_get, r->user_id, &u);
    if (rc == CB_E_NOT_FOUND) {
        // An identity whose account is gone (a delete is not atomic across its writes on every
        // store): it names no one now.
        CB_WARN("auth", "identity of a deleted account %s presented", r->user_id);
        return CB_AUTH_E_BAD_IDENTITY;
    }
    if (rc != CB_OK) return rc;
    identity_refresh(a, r, q, id);
    int64_t now = cb_auth_now();
    if ((rc = CB_STORE_CALL(a->store, user_touch_sign_in, u.id, now)) != CB_OK) return rc;
    u.last_sign_in_at = now;
    return begin_session(a, &u, out);
}

int cb_auth_oidc(cb_auth *a, const cb_oidc_ask *q, cb_session *out) {
    cb_oidc_identity id;
    int rc = oidc_verified(a, q, &id);
    if (rc != CB_OK) return rc;
    cb_identity_row r;
    rc = CB_STORE_CALL(a->store, identity_get, q->idp, id.sub, &r);
    if (rc == CB_OK) {
        if ((rc = oidc_claim(a, &id)) != CB_OK) return rc;
        return identity_session(a, &r, q, &id, out);
    }
    if (rc != CB_E_NOT_FOUND) return rc;
    // With invites on, an identity no account has makes none: the provider's sign-in carries no invite.
    if (a->invites) return CB_AUTH_E_INVITE;
    // A new account: its name first (spending nothing without one: the client asks and sends again).
    if (!q->name || !q->name[0]) return CB_AUTH_E_NEEDS_NAME;
    cb_user_row u;
    memset(&u, 0, sizeof u);
    if ((rc = check_username(q->name)) != CB_OK) return rc;
    if (!q->email) return CB_AUTH_E_BAD_EMAIL;
    if ((rc = normalize_email(q->email, u.email)) != CB_OK) return rc;
    // A name already taken is refused before the token is spent, so the client asks for another
    // and sends the same token again (a race lost after this read is CB_AUTH_E_EXISTS spent).
    cb_user_row taken;
    rc = CB_STORE_CALL(a->store, user_by_email, u.email, &taken);
    if (rc == CB_OK) return CB_AUTH_E_EXISTS;
    if (rc != CB_E_NOT_FOUND) return rc;
    if ((rc = oidc_claim(a, &id)) != CB_OK) return rc;
    cb_strlcpy(u.username, q->name, sizeof u.username);
    cb_uuid_v4(u.id);
    u.created_at = u.last_sign_in_at = cb_auth_now();   // no password_hash: none can sign in by password
    identity_from(&r, q, &id, u.id, u.created_at);
    oidc_grant(a, q, &id, r.grant);
    rc = CB_STORE_CALL(a->store, user_create_identity, &u, &r);
    if (rc == CB_E_CLOSED) return CB_AUTH_E_CLOSED;   // the product serves one person, who has their account
    if (rc == CB_E_FULL) return CB_AUTH_E_FULL;       // the account cap
    if (rc == CB_E_CONFLICT) {
        // The name is taken, or the same identity was made a moment ago (a second tap): that account.
        cb_identity_row now;
        int got = CB_STORE_CALL(a->store, identity_get, q->idp, id.sub, &now);
        if (got == CB_OK) return identity_session(a, &now, q, &id, out);
        return CB_AUTH_E_EXISTS;
    }
    if (rc != CB_OK) return rc;
    return begin_session(a, &u, out);
}

int cb_auth_oidc_link(cb_auth *a, const cb_user *u, const cb_oidc_ask *q) {
    cb_oidc_identity id;
    int rc = oidc_verified(a, q, &id);
    if (rc != CB_OK) return rc;
    cb_identity_row r;
    rc = CB_STORE_CALL(a->store, identity_get, q->idp, id.sub, &r);
    if (rc == CB_OK) {
        if (strcmp(r.user_id, u->id) != 0) return CB_AUTH_E_LINKED;
        if ((rc = oidc_claim(a, &id)) != CB_OK) return rc;
        identity_refresh(a, &r, q, &id);   // linked already: a grant it lacked, an email that moved
        return CB_OK;
    }
    if (rc != CB_E_NOT_FOUND) return rc;
    if ((rc = oidc_claim(a, &id)) != CB_OK) return rc;
    identity_from(&r, q, &id, u->id, cb_auth_now());
    oidc_grant(a, q, &id, r.grant);
    rc = CB_STORE_CALL(a->store, identity_put, &r, true);
    if (rc == CB_E_CONFLICT) {
        cb_identity_row now;
        int got = CB_STORE_CALL(a->store, identity_get, q->idp, id.sub, &now);
        if (got != CB_OK) return got;
        return strcmp(now.user_id, u->id) == 0 ? CB_OK : CB_AUTH_E_LINKED;
    }
    return rc;
}

int cb_auth_user_row(cb_auth *a, const char *user_id, cb_user_row *out) {
    if (!a->store) return CB_E_STATE;
    return CB_STORE_CALL(a->store, user_get, user_id, out);
}
