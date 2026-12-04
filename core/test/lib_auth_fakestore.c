// lib_auth_fakestore.c - the auth tests' in-RAM store (lib_auth_fakestore.h).
#include "lib_auth_fakestore.h"

#include "util/str.h"

#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define FAKE_USERS  64
#define FAKE_TOKENS 256
#define FAKE_SESSIONS 128
#define FAKE_CLIENTS  32
#define FAKE_GRANTS   64
#define FAKE_CODES    64
#define FAKE_PASSKEYS 32
#define FAKE_CHALLENGES 64

typedef struct {
    pthread_mutex_t mu;
    cb_user_row users[FAKE_USERS];
    bool user_live[FAKE_USERS];
    cb_refresh_row tokens[FAKE_TOKENS];
    int n_tokens;
    char fail_email[FAKE_USERS][CB_EMAIL_MAX + 1];
    cb_signin_fails fails[FAKE_USERS];
    int64_t fail_expires[FAKE_USERS];
    int fail_puts, fail_reads;
    cb_session_row sessions[FAKE_SESSIONS];
    int n_sessions;
    cb_oauth_client_row clients[FAKE_CLIENTS];
    int n_clients;
    cb_oauth_grant_row grants[FAKE_GRANTS];
    int n_grants;
    cb_oauth_code_row codes[FAKE_CODES];
    int n_codes;
    int takes;   // refresh_take calls
    cb_passkey_row passkeys[FAKE_PASSKEYS];
    int n_passkeys;
    cb_passkey_challenge_row challenges[FAKE_CHALLENGES];
    int n_challenges;
} fake;

static fake *F(cb_store *s) { return (fake *)s->impl; }

static int find_user(fake *f, const char *id) {
    for (int i = 0; i < FAKE_USERS; i++)
        if (f->user_live[i] && strcmp(f->users[i].id, id) == 0) return i;
    return -1;
}

static int f_user_get(cb_store *s, const char *id, cb_user_row *out) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int i = find_user(f, id);
    if (i >= 0) *out = f->users[i];
    pthread_mutex_unlock(&f->mu);
    return i >= 0 ? CB_OK : CB_E_NOT_FOUND;
}

static int f_user_by_email(cb_store *s, const char *email, cb_user_row *out) {
    fake *f = F(s);
    int rc = CB_E_NOT_FOUND;
    pthread_mutex_lock(&f->mu);
    for (int i = 0; i < FAKE_USERS; i++)
        if (f->user_live[i] && strcmp(f->users[i].email, email) == 0) { *out = f->users[i]; rc = CB_OK; break; }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_user_create(cb_store *s, const cb_user_row *u) {
    fake *f = F(s);
    int rc = CB_E_FULL;
    pthread_mutex_lock(&f->mu);
    for (int i = 0; i < FAKE_USERS; i++)
        if (f->user_live[i] && (strcmp(f->users[i].email, u->email) == 0 || strcmp(f->users[i].id, u->id) == 0)) {
            rc = CB_E_CONFLICT;
            goto out;
        }
    for (int i = 0; i < FAKE_USERS; i++)
        if (!f->user_live[i]) { f->users[i] = *u; f->user_live[i] = true; rc = CB_OK; break; }
out:
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_user_set_password(cb_store *s, const char *id, const char *hash, const char *keep) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int i = find_user(f, id);
    if (i >= 0) {
        cb_strlcpy(f->users[i].password_hash, hash, sizeof f->users[i].password_hash);
        f->users[i].session_gen++;
        cb_strlcpy(f->users[i].kept_session, keep ? keep : "", sizeof f->users[i].kept_session);
    }
    pthread_mutex_unlock(&f->mu);
    return i >= 0 ? CB_OK : CB_E_NOT_FOUND;
}

static int f_user_end_sessions(cb_store *s, const char *id) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int i = find_user(f, id);
    if (i >= 0) {
        f->users[i].session_gen++;
        f->users[i].kept_session[0] = 0;
    }
    pthread_mutex_unlock(&f->mu);
    return i >= 0 ? CB_OK : CB_E_NOT_FOUND;
}

static int session_find(fake *f, const char *id) {
    for (int i = 0; i < f->n_sessions; i++)
        if (strcmp(f->sessions[i].id, id) == 0) return i;
    return -1;
}

static int f_session_put(cb_store *s, const cb_session_row *r) {
    fake *f = F(s);
    int rc = CB_OK;
    pthread_mutex_lock(&f->mu);
    int i = session_find(f, r->id);
    if (i < 0 && f->n_sessions == FAKE_SESSIONS) rc = CB_E_FULL;
    else f->sessions[i >= 0 ? i : f->n_sessions++] = *r;
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_session_get(cb_store *s, const char *id, int64_t now, cb_session_row *out) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int i = session_find(f, id);
    bool ok = i >= 0 && f->sessions[i].expires_at > now;
    if (ok) *out = f->sessions[i];
    pthread_mutex_unlock(&f->mu);
    return ok ? CB_OK : CB_E_NOT_FOUND;
}

static int f_session_revoke(cb_store *s, const char *id, const char *uid, int64_t expires) {
    fake *f = F(s);
    int rc = CB_OK;
    pthread_mutex_lock(&f->mu);
    int i = session_find(f, id);
    if (i < 0 && f->n_sessions == FAKE_SESSIONS) rc = CB_E_FULL;
    else if (i < 0) {
        cb_session_row *r = &f->sessions[f->n_sessions++];
        memset(r, 0, sizeof *r);
        cb_strlcpy(r->id, id, sizeof r->id);
        cb_strlcpy(r->user_id, uid, sizeof r->user_id);
        r->expires_at = expires;
        r->revoked = true;
    } else f->sessions[i].revoked = true;
    pthread_mutex_unlock(&f->mu);
    return rc;
}

int auth_fakestore_session_rows(cb_store *s) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int n = f->n_sessions;
    pthread_mutex_unlock(&f->mu);
    return n;
}

void auth_fakestore_token_expires(cb_store *s, const char *session_id, int64_t *min_out, int64_t *max_out) {
    fake *f = F(s);
    *min_out = INT64_MAX;
    *max_out = 0;
    pthread_mutex_lock(&f->mu);
    for (int j = 0; j < f->n_tokens; j++)
        if (strcmp(f->tokens[j].session_id, session_id) == 0) {
            if (f->tokens[j].expires_at < *min_out) *min_out = f->tokens[j].expires_at;
            if (f->tokens[j].expires_at > *max_out) *max_out = f->tokens[j].expires_at;
        }
    pthread_mutex_unlock(&f->mu);
}

static int f_user_touch(cb_store *s, const char *id, int64_t at) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int i = find_user(f, id);
    if (i >= 0) f->users[i].last_sign_in_at = at;
    pthread_mutex_unlock(&f->mu);
    return i >= 0 ? CB_OK : CB_E_NOT_FOUND;
}

static int f_user_delete(cb_store *s, const char *id) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int i = find_user(f, id);
    if (i >= 0) {
        f->user_live[i] = false;
        int k = 0;
        for (int j = 0; j < f->n_tokens; j++)
            if (strcmp(f->tokens[j].user_id, id) != 0) f->tokens[k++] = f->tokens[j];
        f->n_tokens = k;
        // The SQL store's user_delete takes the account's passkeys too.
        k = 0;
        for (int j = 0; j < f->n_passkeys; j++)
            if (strcmp(f->passkeys[j].user_id, id) != 0) f->passkeys[k++] = f->passkeys[j];
        f->n_passkeys = k;
    }
    pthread_mutex_unlock(&f->mu);
    return i >= 0 ? CB_OK : CB_E_NOT_FOUND;
}

static int f_refresh_put(cb_store *s, const cb_refresh_row *r) {
    fake *f = F(s);
    int rc = CB_OK;
    pthread_mutex_lock(&f->mu);
    for (int j = 0; j < f->n_tokens; j++)
        if (strcmp(f->tokens[j].token_hash, r->token_hash) == 0) rc = CB_E_CONFLICT;
    if (rc == CB_OK && f->n_tokens == FAKE_TOKENS) rc = CB_E_FULL;
    if (rc == CB_OK) f->tokens[f->n_tokens++] = *r;
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_refresh_take(cb_store *s, const char *hash, int64_t now_ms, int64_t spent_ms, cb_refresh_row *out) {
    fake *f = F(s);
    f->takes++;
    int rc = CB_E_NOT_FOUND;
    pthread_mutex_lock(&f->mu);
    for (int j = 0; j < f->n_tokens; j++)
        if (strcmp(f->tokens[j].token_hash, hash) == 0) {
            if (f->tokens[j].expires_at && f->tokens[j].expires_at <= now_ms) break;   // gone with its TTL
            *out = f->tokens[j];
            if (!f->tokens[j].revoked) f->tokens[j].revoked_at = now_ms;
            f->tokens[j].revoked = true;
            f->tokens[j].expires_at = now_ms + spent_ms;
            rc = CB_OK;
            break;
        }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_refresh_unspend(cb_store *s, const char *hash, int64_t spent_at, int64_t expires_at) {
    fake *f = F(s);
    int rc = CB_E_NOT_FOUND;
    pthread_mutex_lock(&f->mu);
    for (int j = 0; j < f->n_tokens; j++)
        if (strcmp(f->tokens[j].token_hash, hash) == 0) {
            if (spent_at > 0 && f->tokens[j].revoked && f->tokens[j].revoked_at == spent_at) {
                f->tokens[j].revoked = false;
                f->tokens[j].revoked_at = 0;
                if (expires_at > 0) f->tokens[j].expires_at = expires_at;
                rc = CB_OK;
            }
            break;
        }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int fail_find(fake *f, const char *email) {
    for (int i = 0; i < FAKE_USERS; i++)
        if (f->fail_email[i][0] && strcmp(f->fail_email[i], email) == 0) return i;
    return -1;
}

static int f_fails_get(cb_store *s, const char *email, int64_t now, cb_signin_fails *out) {
    fake *f = F(s);
    memset(out, 0, sizeof *out);
    pthread_mutex_lock(&f->mu);
    f->fail_reads++;
    int i = fail_find(f, email);
    bool ok = i >= 0 && f->fail_expires[i] > now;
    if (ok) *out = f->fails[i];
    pthread_mutex_unlock(&f->mu);
    return ok ? CB_OK : CB_E_NOT_FOUND;
}

static int f_fails_put(cb_store *s, const char *email, const cb_signin_fails *in, int64_t now) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    f->fail_puts++;
    int i = fail_find(f, email);
    for (int j = 0; i < 0 && j < FAKE_USERS; j++)
        if (!f->fail_email[j][0]) { i = j; cb_strlcpy(f->fail_email[j], email, sizeof f->fail_email[j]); }
    if (i >= 0) { f->fails[i] = *in; f->fail_expires[i] = now + 3600 * 1000LL; }
    pthread_mutex_unlock(&f->mu);
    return i >= 0 ? CB_OK : CB_E_FULL;
}

static int f_fails_clear(cb_store *s, const char *email) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int i = fail_find(f, email);
    if (i >= 0) f->fail_email[i][0] = 0;
    pthread_mutex_unlock(&f->mu);
    return CB_OK;
}

int auth_fakestore_fail_writes(cb_store *s) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int n = f->fail_puts;
    pthread_mutex_unlock(&f->mu);
    return n;
}

// ---- the OAuth server's client and grant rows (store.h): only what the auth tests read ----

static int f_oauth_client_put(cb_store *s, const cb_oauth_client_row *r) {
    fake *f = F(s);
    int rc = CB_OK;
    pthread_mutex_lock(&f->mu);
    int i = 0;
    while (i < f->n_clients && strcmp(f->clients[i].client_id, r->client_id) != 0) i++;
    if (i == f->n_clients && f->n_clients == FAKE_CLIENTS) rc = CB_E_FULL;
    else {
        f->clients[i] = *r;
        if (i == f->n_clients) f->n_clients++;
    }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_oauth_client_get(cb_store *s, const char *id, int64_t now, cb_oauth_client_row *out) {
    fake *f = F(s);
    int rc = CB_E_NOT_FOUND;
    pthread_mutex_lock(&f->mu);
    for (int i = 0; i < f->n_clients; i++)
        if (strcmp(f->clients[i].client_id, id) == 0 && f->clients[i].expires_at > now) { *out = f->clients[i]; rc = CB_OK; }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_oauth_client_touch(cb_store *s, const char *id, int64_t expires_at) {
    fake *f = F(s);
    int rc = CB_E_NOT_FOUND;
    pthread_mutex_lock(&f->mu);
    for (int i = 0; i < f->n_clients; i++)
        if (strcmp(f->clients[i].client_id, id) == 0) { f->clients[i].expires_at = expires_at; rc = CB_OK; }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_oauth_grant_put(cb_store *s, const cb_oauth_grant_row *r) {
    fake *f = F(s);
    int rc = CB_OK;
    pthread_mutex_lock(&f->mu);
    int i = 0;
    while (i < f->n_grants && strcmp(f->grants[i].session_id, r->session_id) != 0) i++;
    if (i == f->n_grants && f->n_grants == FAKE_GRANTS) rc = CB_E_FULL;
    else {
        f->grants[i] = *r;
        if (i == f->n_grants) f->n_grants++;
    }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_oauth_grant_get(cb_store *s, const char *session_id, int64_t now, cb_oauth_grant_row *out) {
    fake *f = F(s);
    int rc = CB_E_NOT_FOUND;
    pthread_mutex_lock(&f->mu);
    for (int i = 0; i < f->n_grants; i++)
        if (strcmp(f->grants[i].session_id, session_id) == 0 && f->grants[i].expires_at > now) { *out = f->grants[i]; rc = CB_OK; }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int code_find(fake *f, const char *hash) {
    for (int i = 0; i < f->n_codes; i++)
        if (strcmp(f->codes[i].code_hash, hash) == 0) return i;
    return -1;
}

static int f_oauth_code_put(cb_store *s, const cb_oauth_code_row *r) {
    fake *f = F(s);
    int rc = CB_OK;
    pthread_mutex_lock(&f->mu);
    if (code_find(f, r->code_hash) >= 0) rc = CB_E_CONFLICT;
    else if (f->n_codes == FAKE_CODES) rc = CB_E_FULL;
    else f->codes[f->n_codes++] = *r;
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_oauth_code_take(cb_store *s, const char *hash, int64_t now, cb_oauth_code_row *out) {
    fake *f = F(s);
    int rc = CB_E_NOT_FOUND;
    pthread_mutex_lock(&f->mu);
    int i = code_find(f, hash);
    if (i >= 0 && f->codes[i].expires_at > now) {
        *out = f->codes[i];
        f->codes[i].used = true;
        rc = CB_OK;
    }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_oauth_code_bind(cb_store *s, const char *hash, const char *session_id) {
    fake *f = F(s);
    int rc = CB_E_NOT_FOUND;
    pthread_mutex_lock(&f->mu);
    int i = code_find(f, hash);
    if (i >= 0) { cb_strlcpy(f->codes[i].session_id, session_id, sizeof f->codes[i].session_id); rc = CB_OK; }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

int auth_fakestore_code(cb_store *s, const char *hash, cb_oauth_code_row *out) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int i = code_find(f, hash);
    if (i >= 0) *out = f->codes[i];
    pthread_mutex_unlock(&f->mu);
    return i >= 0 ? CB_OK : CB_E_NOT_FOUND;
}

void auth_fakestore_drop_grant(cb_store *s, const char *session_id) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    for (int i = 0; i < f->n_grants; i++)
        if (strcmp(f->grants[i].session_id, session_id) == 0) f->grants[i] = f->grants[--f->n_grants];
    pthread_mutex_unlock(&f->mu);
}

int auth_fakestore_takes(cb_store *s) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int n = f->takes;
    pthread_mutex_unlock(&f->mu);
    return n;
}

int auth_fakestore_clients(cb_store *s) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int n = f->n_clients;
    pthread_mutex_unlock(&f->mu);
    return n;
}

// ---- the passkeys (store.h passkey_*), with the SQL store's rules ----------------------------------

static int f_challenge_put(cb_store *s, const cb_passkey_challenge_row *r) {
    if (!cb_passkey_challenge_ok(r)) return CB_E_INVALID;
    fake *f = F(s);
    int rc = CB_OK;
    pthread_mutex_lock(&f->mu);
    for (int i = 0; i < f->n_challenges;)   // the sweep: every row past its time by the new row's clock
        if (f->challenges[i].expires_at <= r->created_at) f->challenges[i] = f->challenges[--f->n_challenges];
        else i++;
    for (int i = 0; i < f->n_challenges; i++)
        if (memcmp(f->challenges[i].challenge_hash, r->challenge_hash, 32) == 0) rc = CB_E_CONFLICT;
    if (rc == CB_OK && f->n_challenges >= FAKE_CHALLENGES) rc = CB_E_DB;
    if (rc == CB_OK) f->challenges[f->n_challenges++] = *r;
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_challenge_take(cb_store *s, const uint8_t hash[32], int64_t now, cb_passkey_challenge_row *out) {
    fake *f = F(s);
    int rc = CB_E_NOT_FOUND;
    memset(out, 0, sizeof *out);
    pthread_mutex_lock(&f->mu);
    for (int i = 0; i < f->n_challenges; i++) {
        if (memcmp(f->challenges[i].challenge_hash, hash, 32) != 0) continue;
        if (f->challenges[i].expires_at > now) { *out = f->challenges[i]; rc = CB_OK; }
        f->challenges[i] = f->challenges[--f->n_challenges];   // taken, or past its time: gone either way
        break;
    }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int pk_find(fake *f, const uint8_t *id, size_t len) {
    for (int i = 0; i < f->n_passkeys; i++)
        if (f->passkeys[i].cred_id_len == len && memcmp(f->passkeys[i].cred_id, id, len) == 0) return i;
    return -1;
}

static int f_passkey_put(cb_store *s, const cb_passkey_row *r) {
    if (!cb_passkey_row_ok(r)) return CB_E_INVALID;
    fake *f = F(s);
    int rc = CB_OK;
    pthread_mutex_lock(&f->mu);
    if (pk_find(f, r->cred_id, r->cred_id_len) >= 0) rc = CB_E_CONFLICT;
    else if (f->n_passkeys >= FAKE_PASSKEYS) rc = CB_E_DB;
    else f->passkeys[f->n_passkeys++] = *r;
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_passkey_get(cb_store *s, const uint8_t *id, size_t len, cb_passkey_row *out) {
    fake *f = F(s);
    memset(out, 0, sizeof *out);
    pthread_mutex_lock(&f->mu);
    int i = pk_find(f, id, len);
    if (i >= 0) *out = f->passkeys[i];
    pthread_mutex_unlock(&f->mu);
    return i >= 0 ? CB_OK : CB_E_NOT_FOUND;
}

static int f_passkey_use(cb_store *s, const uint8_t *id, size_t len, int64_t old_count, int64_t new_count, bool bs, int64_t now) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int i = pk_find(f, id, len), rc = CB_E_NOT_FOUND;
    if (i >= 0 && f->passkeys[i].sign_count != old_count) rc = CB_E_CONFLICT;
    else if (i >= 0) {
        f->passkeys[i].sign_count = new_count;
        f->passkeys[i].backup_state = bs;
        f->passkeys[i].last_used_at = now;
        rc = CB_OK;
    }
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static int f_passkey_count(cb_store *s, const char *user_id, int64_t *out) {
    fake *f = F(s);
    int64_t n = 0;
    pthread_mutex_lock(&f->mu);
    for (int i = 0; i < f->n_passkeys; i++) n += strcmp(f->passkeys[i].user_id, user_id) == 0;
    pthread_mutex_unlock(&f->mu);
    *out = n;
    return CB_OK;
}

int auth_fakestore_challenges(cb_store *s) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int n = f->n_challenges;
    pthread_mutex_unlock(&f->mu);
    return n;
}

int auth_fakestore_passkey_at(cb_store *s, int i, cb_passkey_row *out) {
    fake *f = F(s);
    pthread_mutex_lock(&f->mu);
    int rc = i >= 0 && i < f->n_passkeys ? CB_OK : CB_E_NOT_FOUND;
    if (rc == CB_OK) *out = f->passkeys[i];
    pthread_mutex_unlock(&f->mu);
    return rc;
}

static void f_close(cb_store *s) { auth_fakestore_free(s); }

static const cb_store_ops FAKE_OPS = {
    .name = "auth-fake",
    .close = f_close,
    .user_get = f_user_get,
    .user_by_email = f_user_by_email,
    .user_create = f_user_create,
    .user_set_password = f_user_set_password,
    .user_touch_sign_in = f_user_touch,
    .signin_fails_get = f_fails_get,
    .signin_fails_put = f_fails_put,
    .signin_fails_clear = f_fails_clear,
    .user_delete = f_user_delete,
    .refresh_put = f_refresh_put,
    .refresh_take = f_refresh_take,
    .refresh_unspend = f_refresh_unspend,
    .session_put = f_session_put,
    .session_get = f_session_get,
    .session_revoke = f_session_revoke,
    .user_end_sessions = f_user_end_sessions,
    .oauth_client_put = f_oauth_client_put,
    .oauth_client_get = f_oauth_client_get,
    .oauth_client_touch = f_oauth_client_touch,
    .oauth_code_put = f_oauth_code_put,
    .oauth_code_take = f_oauth_code_take,
    .oauth_code_bind = f_oauth_code_bind,
    .oauth_grant_put = f_oauth_grant_put,
    .oauth_grant_get = f_oauth_grant_get,
    .passkey_challenge_put = f_challenge_put,
    .passkey_challenge_take = f_challenge_take,
    .passkey_put = f_passkey_put,
    .passkey_get = f_passkey_get,
    .passkey_use = f_passkey_use,
    .passkey_count = f_passkey_count,
};

// The same store with the passkey entries left NULL, as the item layout leaves them.
static cb_store_ops g_no_passkey_ops;

void auth_fakestore_drop_passkey_ops(cb_store *s) {
    g_no_passkey_ops = FAKE_OPS;
    g_no_passkey_ops.passkey_challenge_put = NULL;
    g_no_passkey_ops.passkey_challenge_take = NULL;
    g_no_passkey_ops.passkey_put = NULL;
    g_no_passkey_ops.passkey_get = NULL;
    g_no_passkey_ops.passkey_use = NULL;
    g_no_passkey_ops.passkey_count = NULL;
    s->ops = &g_no_passkey_ops;
}

cb_store *auth_fakestore_new(void) {
    cb_store *s = calloc(1, sizeof *s);
    fake *f = calloc(1, sizeof *f);
    if (!s || !f) { free(s); free(f); return NULL; }
    pthread_mutex_init(&f->mu, NULL);
    s->ops = &FAKE_OPS;
    s->impl = f;
    return s;
}

void auth_fakestore_free(cb_store *s) {
    if (!s) return;
    fake *f = F(s);
    pthread_mutex_destroy(&f->mu);
    free(f);
    free(s);
}

int auth_fakestore_session_tokens(cb_store *s, const char *session_id, int *revoked) {
    fake *f = F(s);
    int n = 0, r = 0;
    pthread_mutex_lock(&f->mu);
    for (int j = 0; j < f->n_tokens; j++)
        if (strcmp(f->tokens[j].session_id, session_id) == 0) { n++; r += f->tokens[j].revoked; }
    pthread_mutex_unlock(&f->mu);
    *revoked = r;
    return n;
}
