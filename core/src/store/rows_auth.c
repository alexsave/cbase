// rows_auth.c - the accounts and the auth rows over the item layer
// (rows_auth.h). An account's product items join its signup and its delete
// through the store's cb_store_app (store.h).
#include "rows_auth.h"

#include "store_priv.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FAILS_TTL_MS (3600LL * 1000)   // store.h cb_signin_fails: an hour after the last write
#define KEY_MAX 400

// A client's redirect_uris are list strings (a client row's redirect_uris
// attribute): each must fit what the item layer's decoders hold and its write
// check lets through, or a client with a long URI would write and never read.
_Static_assert(CB_ITEM_LIST_STR_MAX >= CB_OAUTH_URI_MAX, "an OAuth redirect URI must be a list string the item layer can read back");

static const char *key(char *out, size_t cap, const char *prefix, const char *id) {
    snprintf(out, cap, "%s%s", prefix, id ? id : "");
    return out;
}

static int put(cb_store *s, cb_ikey k, const cb_av *a, int n, int64_t ttl_ms, bool absent) {
    cb_iwrite w = { .op = CB_IW_PUT, .key = k, .attrs = a, .n_attrs = n, .ttl_ms = ttl_ms };
    if (absent) w.cond[w.n_cond++] = CB_IF_ABSENT;
    return s->ops->item_write(s, &w, NULL);
}

// A time-ordered sort key: the ms, 15 digits, then the id.
static const char *tsk(char *out, size_t cap, int64_t ms, const char *id) {
    snprintf(out, cap, "%015" PRId64 "#%s", ms < 0 ? (int64_t)0 : ms, id ? id : "");
    return out;
}

// ---- accounts ------------------------------------------------------------------------------

bool cb_rows_user_of(const cb_item *it, cb_user_row *u) {
    memset(u, 0, sizeof *u);
    if (!cb_item_s(it, "id", u->id, sizeof u->id) || !cb_item_s(it, "email", u->email, sizeof u->email) ||
        !cb_item_s(it, "password_hash", u->password_hash, sizeof u->password_hash))
        return false;
    cb_item_s(it, "username", u->username, sizeof u->username);
    u->created_at = cb_item_n_or(it, "created_at", 0);
    u->last_sign_in_at = cb_item_n_or(it, "last_sign_in_at", 0);
    u->session_gen = cb_item_n_or(it, "session_gen", 0);
    cb_item_s(it, "kept_session", u->kept_session, sizeof u->kept_session);
    return true;
}

// The account's two items, as a signup (fresh: each must be absent) or an
// import writes them: EMAIL#<email> USER (the id; signup's uniqueness is
// the condition on it), and USER#<id> PROFILE (listed on GSI2 USERS by
// creation). The strings they point at live in `a`.
typedef struct {
    char  pk[2][KEY_MAX], gsk[KEY_MAX];
    cb_av email[1], profile[10];
} acct_items;

static void acct_writes(cb_iwrite w[2], acct_items *a, const cb_user_row *u, bool fresh) {
    a->email[0] = CB_AVS("user_id", u->id);
    w[0] = (cb_iwrite){ .op = CB_IW_PUT, .key = { key(a->pk[0], KEY_MAX, "EMAIL#", u->email), "USER" }, .attrs = a->email,
                        .n_attrs = 1 };
    int n = 0;
    a->profile[n++] = CB_AVS("gsi2pk", "USERS");
    a->profile[n++] = CB_AVS("gsi2sk", tsk(a->gsk, sizeof a->gsk, u->created_at, u->id));
    a->profile[n++] = CB_AVS("id", u->id);
    a->profile[n++] = CB_AVS("email", u->email);
    a->profile[n++] = CB_AVS("password_hash", u->password_hash);
    if (u->username[0]) a->profile[n++] = CB_AVS("username", u->username);
    a->profile[n++] = CB_AVN("created_at", u->created_at);
    if (u->last_sign_in_at) a->profile[n++] = CB_AVN("last_sign_in_at", u->last_sign_in_at);
    if (u->session_gen) a->profile[n++] = CB_AVN("session_gen", u->session_gen);
    if (u->kept_session[0]) a->profile[n++] = CB_AVS("kept_session", u->kept_session);
    w[1] = (cb_iwrite){ .op = CB_IW_PUT, .key = { key(a->pk[1], KEY_MAX, "USER#", u->id), "PROFILE" }, .attrs = a->profile,
                        .n_attrs = n };
    if (fresh) {
        w[0].cond[w[0].n_cond++] = CB_IF_ABSENT;
        w[1].cond[w[1].n_cond++] = CB_IF_ABSENT;
    }
}

int cb_rows_user_get(cb_store *s, const char *id, cb_user_row *out) {
    char pk[KEY_MAX];
    cb_item it;
    cb_item_init(&it);
    int rc = s->ops->item_get(s, (cb_ikey){ key(pk, sizeof pk, "USER#", id), "PROFILE" }, true, &it);
    if (rc == CB_OK && !cb_rows_user_of(&it, out)) rc = CB_E_DB;
    cb_item_free(&it);
    return rc;
}

int cb_rows_user_by_email(cb_store *s, const char *email, cb_user_row *out) {
    char pk[KEY_MAX];
    cb_uuid id;
    cb_item it;
    cb_item_init(&it);
    int rc = s->ops->item_get(s, (cb_ikey){ key(pk, sizeof pk, "EMAIL#", email), "USER" }, true, &it);
    if (rc == CB_OK && !cb_item_s(&it, "user_id", id, sizeof id)) rc = CB_E_DB;
    cb_item_free(&it);
    return rc == CB_OK ? cb_rows_user_get(s, id, out) : rc;
}

// ---- THE ONE-ACCOUNT RULE (store.h user_create) ---------------------------------------------
//
// A store that serves one person (cb_store one_account) holds one item more, ACCOUNT#ONE ONE (user_id:
// the account's), written by the account's creation in the creation's own transaction under the
// condition that it is absent. Of two creations racing on an empty store, the transaction that commits
// second finds the item there and is refused whole: the second account is never made, and no read
// that could go stale is between the decision and the write. The account's delete takes the item in
// its own last transaction, as the SQL store's rule ("an account exists") reopens when the account goes.
//
// A store that held accounts before its product set one_account holds no item: the first creation
// after it finds them (one_account_existing) and writes the item for the account it found before
// refusing, so from then on the condition alone decides. That read is not the rule (a creation that
// races it is still refused by the item); it only carries the rule over to a store made without it.
#define ONE_PK "ACCOUNT#ONE"
#define ONE_SK "ONE"

typedef struct {
    cb_store *s;
    cb_uuid   id;   // an account the store holds, "" for none
    int       rc;
} one_seen;

// An account on GSI2 USERS whose profile a consistent read still finds (the index lags a delete).
static bool one_seen_step(const cb_item *it, void *ud) {
    one_seen *o = ud;
    cb_uuid id;
    if (!cb_item_s(it, "id", id, sizeof id)) return true;
    cb_user_row u;
    int rc = cb_rows_user_get(o->s, id, &u);
    if (rc == CB_E_NOT_FOUND) return true;
    if (rc != CB_OK) { o->rc = rc; return false; }
    memcpy(o->id, id, sizeof o->id);
    return false;
}

// CB_OK when the store holds no account; CB_E_CLOSED (and the item written for the one it holds) when it
// does; or the store's failure.
static int one_account_existing(cb_store *s) {
    one_seen o = { s, "", CB_OK };
    cb_iquery q = { .index = 2, .pk = "USERS" };
    int rc = s->ops->item_query(s, &q, one_seen_step, &o);
    if (rc == CB_OK) rc = o.rc;
    if (rc != CB_OK || !o.id[0]) return rc;
    const cb_av a[] = { CB_AVS("user_id", o.id) };
    rc = put(s, (cb_ikey){ ONE_PK, ONE_SK }, a, 1, 0, true);
    return rc == CB_OK || rc == CB_E_CONFLICT ? CB_E_CLOSED : rc;
}

// The item's write at w (absent: the condition that decides), when the store serves one person; the
// number of writes it added (0 or 1).
static int one_account_write(cb_store *s, cb_iwrite *w, cb_av *attr, const cb_user_row *u) {
    if (!s->one_account) return 0;
    *attr = CB_AVS("user_id", u->id);
    *w = (cb_iwrite){ .op = CB_IW_PUT, .key = { ONE_PK, ONE_SK }, .attrs = attr, .n_attrs = 1 };
    w->cond[w->n_cond++] = CB_IF_ABSENT;
    return 1;
}

// One transaction: the account's two items, the one-account item (one_account_write), and the product's after them.
int cb_rows_user_create(cb_store *s, const cb_user_row *u) {
    if (s->one_account) {
        int rc = one_account_existing(s);
        if (rc != CB_OK) return rc;
    }
    cb_iwrite w[3];
    cb_av one;
    acct_items *a = calloc(1, sizeof *a);
    if (!a) return CB_E_NOMEM;
    acct_writes(w, a, u, true);
    int n = 2 + one_account_write(s, &w[2], &one, u);
    int failed = -1;
    int rc = s->app && s->app->signup_txn ? s->app->signup_txn(s, u, w, n, &failed)
                                          : s->ops->item_txn(s, w, n, &failed, NULL);
    free(a);
    // A refused account item is the email taken (or the id, a UUID: never); a refused one-account item
    // is the account the store already has; a refused product item is the store's inconsistency.
    if (rc != CB_E_CONFLICT) return rc;
    return failed == 0 || failed == 1 ? CB_E_CONFLICT : failed == 2 && n == 3 ? CB_E_CLOSED : CB_E_DB;
}

// The profile is replaced whole, so an existing user's session_gen and
// kept_session are carried over: re-importing must not turn a global sign-out
// back into live sessions (a lower generation passes the check again). The
// larger of the stored and the imported generation wins (an import never
// lowers it; a row exported after more sign-outs raises it), and kept_session
// goes with the generation that won. Read then write, not atomic: the import
// is a one-shot admin tool run against a quiet store.
//
// The email is the account's own or no one's (as the local store's unique email
// refuses it): the EMAIL# item is written only when it is absent or already
// this account's, so an import never takes another account's email (whose
// sign-in it would then answer). An account imported with a changed email
// gives its old one up in the same transaction, so the old email signs in to
// nothing. CB_E_INVALID for an id that is not a canonical UUID, with nothing
// written; CB_E_DB for an email that is another account's.
int cb_rows_user_import(cb_store *s, const cb_user_row *u_in) {
    unsigned char b[CB_UUID_BYTES];
    if (!cb_uuid_pack(u_in->id, b)) return CB_E_INVALID;
    cb_user_row u = *u_in, old;
    int rc = cb_rows_user_get(s, u.id, &old);
    if (rc != CB_OK && rc != CB_E_NOT_FOUND) return rc;
    bool had = rc == CB_OK;
    if (had && old.session_gen >= u.session_gen) {
        u.session_gen = old.session_gen;
        memcpy(u.kept_session, old.kept_session, sizeof u.kept_session);
    }
    cb_iwrite w[3];
    acct_items *a = calloc(1, sizeof *a);
    if (!a) return CB_E_NOMEM;
    acct_writes(w, a, &u, false);
    const cb_iclause mine = { CB_C_ABSENT_OR_EQ, CB_AVS("user_id", u.id) };
    w[0].cond[w[0].n_cond++] = mine;
    int n = 2;
    char opk[KEY_MAX];
    if (had && strcmp(old.email, u.email) != 0) {
        w[n] = (cb_iwrite){ .op = CB_IW_DELETE, .key = { key(opk, sizeof opk, "EMAIL#", old.email), "USER" } };
        w[n].cond[w[n].n_cond++] = mine;
        n++;
    }
    rc = s->ops->item_txn(s, w, n, NULL, NULL);
    free(a);
    return rc == CB_E_CONFLICT ? CB_E_DB : rc;
}

// A present-only update of the profile (CB_E_NOT_FOUND when the user is gone).
static int profile_update(cb_store *s, const char *id, const cb_iset *st, int n) {
    char pk[KEY_MAX];
    cb_iwrite w = { .op = CB_IW_UPDATE, .key = { key(pk, sizeof pk, "USER#", id), "PROFILE" }, .sets = st, .n_sets = n,
                    .cond = { CB_IF_EXISTS }, .n_cond = 1 };
    int rc = s->ops->item_write(s, &w, NULL);
    return rc == CB_E_CONFLICT ? CB_E_NOT_FOUND : rc;
}

// The new hash and, in the same write, every session so far ended but `keep`
// (session_gen one up; a missing one counts as 0).
int cb_rows_user_set_password(cb_store *s, const char *id, const char *hash, const char *keep_session) {
    const cb_iset st[] = {
        { CB_AVS("password_hash", hash), CB_SET_TO },
        { CB_AVN("session_gen", 1), CB_SET_INCR },
        { CB_AVS("kept_session", keep_session ? keep_session : ""), CB_SET_TO },
    };
    return profile_update(s, id, st, 3);
}

int cb_rows_user_end_sessions(cb_store *s, const char *id) {
    const cb_iset st[] = { { CB_AVN("session_gen", 1), CB_SET_INCR }, { CB_AVS("kept_session", ""), CB_SET_TO } };
    return profile_update(s, id, st, 2);
}

int cb_rows_user_touch_sign_in(cb_store *s, const char *id, int64_t at) {
    const cb_iset st[] = { { CB_AVN("last_sign_in_at", at), CB_SET_TO } };
    return profile_update(s, id, st, 1);
}

// Keys collected from a query, for a batch delete.
typedef struct {
    cb_ikey *keys;
    char   (*text)[2][KEY_MAX];
    int      n, cap;
    bool     oom;
} keylist;

static bool collect_key(const cb_item *it, void *ud) {
    keylist *l = ud;
    if (l->n == l->cap) {
        int cap = l->cap ? l->cap * 2 : 16;
        char (*t)[2][KEY_MAX] = realloc(l->text, (size_t)cap * sizeof *t);
        if (!t) { l->oom = true; return false; }
        l->text = t;
        l->cap = cap;
    }
    if (!cb_item_s(it, CB_ITEM_PK, l->text[l->n][0], KEY_MAX) || !cb_item_s(it, CB_ITEM_SK, l->text[l->n][1], KEY_MAX))
        return true;
    l->n++;
    return true;
}

// The cascade auth.admin.deleteUser had, by hand: what the product hangs off
// the account and the account's refresh tokens and identities (found through GSI1), in one
// batch delete; then the account itself with the product's own account
// items, in one transaction. Not atomic across the two: a crash between
// them leaves orphans no reader can reach, and a retry finishes the job.
int cb_rows_user_delete(cb_store *s, const char *id) {
    cb_user_row u;
    int rc = cb_rows_user_get(s, id, &u);
    if (rc != CB_OK) return rc;
    keylist keys = { 0 };
    char g1[KEY_MAX];
    if (s->app && s->app->delete_keys) rc = s->app->delete_keys(s, id, collect_key, &keys);
    if (rc == CB_OK) {
        cb_iquery q = { .index = 1, .pk = key(g1, sizeof g1, "USERREFRESH#", id), .forward = true, .keys_only = true };
        rc = s->ops->item_query(s, &q, collect_key, &keys);
    }
    if (rc == CB_OK) {
        cb_iquery q = { .index = 1, .pk = key(g1, sizeof g1, "USERIDENT#", id), .forward = true, .keys_only = true };
        rc = s->ops->item_query(s, &q, collect_key, &keys);
    }
    if (rc == CB_OK && keys.oom) rc = CB_E_NOMEM;
    if (rc == CB_OK && keys.n) {
        keys.keys = malloc((size_t)keys.n * sizeof *keys.keys);
        if (!keys.keys) rc = CB_E_NOMEM;
        for (int i = 0; rc == CB_OK && i < keys.n; i++) keys.keys[i] = (cb_ikey){ keys.text[i][0], keys.text[i][1] };
        if (rc == CB_OK) rc = s->ops->item_batch_delete(s, keys.keys, keys.n);
    }
    free(keys.keys);
    free(keys.text);
    if (rc != CB_OK) return rc;
    char pk[KEY_MAX], epk[KEY_MAX];
    const cb_iwrite w[3] = {
        { .op = CB_IW_DELETE, .key = { key(pk, sizeof pk, "USER#", u.id), "PROFILE" } },
        { .op = CB_IW_DELETE, .key = { key(epk, sizeof epk, "EMAIL#", u.email), "USER" } },
        { .op = CB_IW_DELETE, .key = { ONE_PK, ONE_SK } },   // the one-account item, when the store serves one person
    };
    int n = s->one_account ? 3 : 2;
    rc = s->app && s->app->delete_txn ? s->app->delete_txn(s, &u, w, n) : s->ops->item_txn(s, w, n, NULL, NULL);
    return rc == CB_E_CONFLICT ? CB_E_DB : rc;
}

typedef struct {
    const char *search;
    int         skip, limit, n;
    cb_user_fn  fn;
    void       *ud;
} users_walk;

static bool users_step(const cb_item *it, void *ud) {
    users_walk *w = ud;
    cb_user_row u;
    if (!cb_rows_user_of(it, &u)) return true;
    if (!cb_store_user_matches(&u, w->search)) return true;
    if (w->skip > 0) { w->skip--; return true; }
    w->n++;
    if (!w->fn(&u, w->ud)) return false;
    return w->limit <= 0 || w->n < w->limit;
}

// Newest first (GSI2 USERS by creation).
int cb_rows_users_list(cb_store *s, const char *search, int offset, int limit, cb_user_fn fn, void *ud) {
    users_walk w = { .search = search, .skip = offset > 0 ? offset : 0, .limit = limit, .fn = fn, .ud = ud };
    cb_iquery q = { .index = 2, .pk = "USERS" };
    int rc = s->ops->item_query(s, &q, users_step, &w);
    return rc == CB_OK ? w.n : rc;
}

// ---- sessions --------------------------------------------------------------------------

int cb_rows_session_put(cb_store *s, const cb_session_row *r) {
    char pk[KEY_MAX];
    const cb_av a[] = {
        CB_AVS("id", r->id), CB_AVS("user_id", r->user_id), CB_AVN("created_at", r->created_at),
        CB_AVBOOL("revoked", r->revoked), CB_AVN("gen", r->gen),
    };
    return put(s, (cb_ikey){ key(pk, sizeof pk, "SESSION#", r->id), "SESSION" }, a, 5, r->expires_at, false);
}

int cb_rows_session_get(cb_store *s, const char *id, int64_t now_ms, cb_session_row *out) {
    char pk[KEY_MAX];
    memset(out, 0, sizeof *out);
    cb_item it;
    cb_item_init(&it);
    // Consistent: a revoke just written is seen.
    int rc = s->ops->item_get(s, (cb_ikey){ key(pk, sizeof pk, "SESSION#", id), "SESSION" }, true, &it);
    if (rc == CB_OK) {
        if (!cb_item_s(&it, "id", out->id, sizeof out->id)) rc = CB_E_NOT_FOUND;
        cb_item_s(&it, "user_id", out->user_id, sizeof out->user_id);
        out->created_at = cb_item_n_or(&it, "created_at", 0);
        out->expires_at = cb_item_n_or(&it, CB_ITEM_TTL_MS, 0);
        out->gen = cb_item_n_or(&it, "gen", 0);
        cb_item_bool(&it, "revoked", &out->revoked);
        if (out->expires_at <= now_ms) rc = CB_E_NOT_FOUND;   // TTL deletion lags by up to days
        if (rc != CB_OK) memset(out, 0, sizeof *out);
    }
    cb_item_free(&it);
    return rc;
}

// Ended in one write; a session with no item yet gets one (store.h session_revoke).
int cb_rows_session_revoke(cb_store *s, const char *id, const char *user_id, int64_t expires_at) {
    char pk[KEY_MAX];
    const cb_iset sets[] = {
        { CB_AVBOOL("revoked", true), CB_SET_TO },
        { CB_AVS("id", id), CB_SET_IF_ABSENT },
        { CB_AVS("user_id", user_id), CB_SET_IF_ABSENT },
    };
    cb_iwrite w = { .op = CB_IW_UPDATE, .key = { key(pk, sizeof pk, "SESSION#", id), "SESSION" }, .sets = sets,
                    .n_sets = 3, .ttl_ms = expires_at, .ttl_how = CB_SET_IF_ABSENT };
    int rc = s->ops->item_write(s, &w, NULL);
    return rc == CB_E_CONFLICT ? CB_E_DB : rc;
}

// ---- refresh tokens --------------------------------------------------------------------------

int cb_rows_refresh_put(cb_store *s, const cb_refresh_row *r) {
    char pk[KEY_MAX], g1[KEY_MAX];
    const cb_av a[] = {
        CB_AVS(CB_ITEM_GSI1PK, key(g1, sizeof g1, "USERREFRESH#", r->user_id)), CB_AVS(CB_ITEM_GSI1SK, r->token_hash),
        CB_AVS("token_hash", r->token_hash), CB_AVS("user_id", r->user_id), CB_AVS("session_id", r->session_id),
        CB_AVN("created_at", r->created_at), CB_AVBOOL("revoked", r->revoked),
    };
    return put(s, (cb_ikey){ key(pk, sizeof pk, "REFRESH#", r->token_hash), "TOKEN" }, a, 7,
               r->expires_at > 0 ? r->expires_at : 0, true);
}

int cb_rows_refresh_take(cb_store *s, const char *hash, int64_t now_ms, int64_t spent_ms, cb_refresh_row *out) {
    char pk[KEY_MAX];
    memset(out, 0, sizeof *out);
    // The first take spends it in one conditional write: the token exists,
    // was never taken (no revoked_at, or 0) and is not past its time; it is
    // stamped revoked_at and kept spent_ms more, for reuse detection, then the
    // TTL takes it. The token as it was comes back. Any other take changes
    // nothing (store.h cb_refresh_row: a later take neither moves revoked_at
    // nor keeps the row longer, and an expired row is never brought back to
    // life as a spent one): it reads the token, strongly consistent, and the
    // reader below tells a spent one from one gone or past its time.
    const cb_iset sets[] = {
        { CB_AVBOOL("revoked", true), CB_SET_TO },
        { CB_AVN("revoked_at", now_ms), CB_SET_TO },
    };
    cb_iwrite w = { .op = CB_IW_UPDATE, .key = { key(pk, sizeof pk, "REFRESH#", hash), "TOKEN" }, .sets = sets,
                    .n_sets = 2, .ttl_ms = now_ms + spent_ms, .ttl_how = CB_SET_TO,
                    .cond = { CB_IF_EXISTS, { CB_C_ABSENT_OR_EQ, CB_AVN("revoked_at", 0) },
                              { CB_C_ABSENT_OR_GT, CB_AVN(CB_ITEM_TTL_MS, now_ms) } },
                    .n_cond = 3 };
    cb_item old;
    cb_item_init(&old);
    int rc = s->ops->item_write(s, &w, &old);
    if (rc == CB_E_CONFLICT) {   // taken before (or none, or past its time)
        cb_item_reset(&old);
        rc = s->ops->item_get(s, w.key, true, &old);
    }
    if (rc == CB_OK) {
        if (!cb_item_s(&old, "token_hash", out->token_hash, sizeof out->token_hash) ||
            !cb_item_s(&old, "user_id", out->user_id, sizeof out->user_id))
            rc = CB_E_DB;
        cb_item_s(&old, "session_id", out->session_id, sizeof out->session_id);
        out->created_at = cb_item_n_or(&old, "created_at", 0);
        cb_item_bool(&old, "revoked", &out->revoked);
        out->revoked_at = cb_item_n_or(&old, "revoked_at", 0);
        out->expires_at = cb_item_n_or(&old, CB_ITEM_TTL_MS, 0);
        // Past its time but not yet swept by the TTL: as good as gone.
        if (rc == CB_OK && out->expires_at > 0 && out->expires_at <= now_ms) rc = CB_E_NOT_FOUND;
    }
    cb_item_free(&old);
    if (rc != CB_OK) memset(out, 0, sizeof *out);
    return rc;
}

// Un-spends the first take (store.h refresh_unspend): one conditional write, so a token spent at another time
// (or not at all) is left as it is.
int cb_rows_refresh_unspend(cb_store *s, const char *hash, int64_t spent_at, int64_t expires_at) {
    char pk[KEY_MAX];
    if (spent_at <= 0) return CB_E_NOT_FOUND;   // a take always stamps a time; 0 would match a token never taken
    const cb_iset sets[] = {
        { CB_AVBOOL("revoked", false), CB_SET_TO },
        { CB_AVN("revoked_at", 0), CB_SET_TO },
    };
    cb_iwrite w = { .op = CB_IW_UPDATE, .key = { key(pk, sizeof pk, "REFRESH#", hash), "TOKEN" }, .sets = sets,
                    .n_sets = 2, .ttl_ms = expires_at > 0 ? expires_at : 0, .ttl_how = CB_SET_TO,
                    .cond = { CB_IF_EXISTS, { CB_C_EQ, CB_AVN("revoked_at", spent_at) } }, .n_cond = 2 };
    int rc = s->ops->item_write(s, &w, NULL);
    return rc == CB_E_CONFLICT ? CB_E_NOT_FOUND : rc;
}

// ---- failed sign-ins ------------------------------------------------------------------------

int cb_rows_signin_fails_get(cb_store *s, const char *email, int64_t now_ms, cb_signin_fails *out) {
    char pk[KEY_MAX];
    memset(out, 0, sizeof *out);
    cb_item it;
    cb_item_init(&it);
    int rc = s->ops->item_get(s, (cb_ikey){ key(pk, sizeof pk, "AUTHFAIL#", email), "FAILS" }, true, &it);
    int64_t n, expires;
    // TTL deletion lags by up to days: a row past its time reads as none.
    if (rc == CB_OK && (!cb_item_n(&it, "n", &n) || !cb_item_n(&it, CB_ITEM_TTL_MS, &expires) || expires <= now_ms))
        rc = CB_E_NOT_FOUND;
    if (rc == CB_OK) {
        out->n = n < 0 ? 0 : n > INT32_MAX ? INT32_MAX : (int32_t)n;
        out->last_at = cb_item_n_or(&it, "last_at", 0);
        out->locked_until = cb_item_n_or(&it, "locked_until", 0);
    }
    cb_item_free(&it);
    return rc;
}

int cb_rows_signin_fails_put(cb_store *s, const char *email, const cb_signin_fails *f, int64_t now_ms) {
    char pk[KEY_MAX];
    const cb_av a[] = { CB_AVN("n", f->n), CB_AVN("last_at", f->last_at), CB_AVN("locked_until", f->locked_until) };
    int rc = put(s, (cb_ikey){ key(pk, sizeof pk, "AUTHFAIL#", email), "FAILS" }, a, 3, now_ms + FAILS_TTL_MS, false);
    return rc == CB_E_CONFLICT ? CB_E_DB : rc;
}

int cb_rows_signin_fails_clear(cb_store *s, const char *email) {
    char pk[KEY_MAX];
    cb_iwrite w = { .op = CB_IW_DELETE, .key = { key(pk, sizeof pk, "AUTHFAIL#", email), "FAILS" } };
    int rc = s->ops->item_write(s, &w, NULL);
    return rc == CB_E_CONFLICT ? CB_E_DB : rc;
}

// ---- identities ------------------------------------------------------------------------------

// IDENT#<idp>#<subject> IDENT, on GSI1 as USERIDENT#<user> / <idp>#<subject>.
typedef struct {
    char  pk[KEY_MAX], g1[KEY_MAX], g1sk[KEY_MAX];
    cb_av a[12];
    int   n;
} ident_item;

static void ident_attrs(ident_item *x, const cb_identity_row *r) {
    snprintf(x->pk, sizeof x->pk, "IDENT#%d#%s", r->idp, r->subject);
    key(x->g1, sizeof x->g1, "USERIDENT#", r->user_id);
    snprintf(x->g1sk, sizeof x->g1sk, "%d#%s", r->idp, r->subject);
    int n = 0;
    x->a[n++] = CB_AVS(CB_ITEM_GSI1PK, x->g1);
    x->a[n++] = CB_AVS(CB_ITEM_GSI1SK, x->g1sk);
    x->a[n++] = CB_AVN("idp", r->idp);
    x->a[n++] = CB_AVS("subject", r->subject);
    x->a[n++] = CB_AVS("user_id", r->user_id);
    x->a[n++] = CB_AVS("client_id", r->client_id);
    x->a[n++] = CB_AVS("email", r->email);
    x->a[n++] = CB_AVBOOL("email_verified", r->email_verified);
    x->a[n++] = CB_AVBOOL("private_email", r->private_email);
    x->a[n++] = CB_AVS("grant", r->grant);
    x->a[n++] = CB_AVN("created_at", r->created_at);
    x->a[n++] = CB_AVN("updated_at", r->updated_at);
    x->n = n;
}

static bool ident_of(const cb_item *it, cb_identity_row *r) {
    memset(r, 0, sizeof *r);
    int64_t idp = 0;
    if (!cb_item_n(it, "idp", &idp) || !cb_item_s(it, "subject", r->subject, sizeof r->subject) ||
        !cb_item_s(it, "user_id", r->user_id, sizeof r->user_id))
        return false;
    r->idp = (int)idp;
    cb_item_s(it, "client_id", r->client_id, sizeof r->client_id);
    cb_item_s(it, "email", r->email, sizeof r->email);
    cb_item_bool(it, "email_verified", &r->email_verified);
    cb_item_bool(it, "private_email", &r->private_email);
    cb_item_s(it, "grant", r->grant, sizeof r->grant);
    r->created_at = cb_item_n_or(it, "created_at", 0);
    r->updated_at = cb_item_n_or(it, "updated_at", 0);
    return true;
}

int cb_rows_identity_get(cb_store *s, int idp, const char *subject, cb_identity_row *out) {
    memset(out, 0, sizeof *out);
    if (!subject || !subject[0]) return CB_E_NOT_FOUND;
    char pk[KEY_MAX];
    snprintf(pk, sizeof pk, "IDENT#%d#%s", idp, subject);
    cb_item it;
    cb_item_init(&it);
    int rc = s->ops->item_get(s, (cb_ikey){ pk, "IDENT" }, true, &it);
    if (rc == CB_OK && !ident_of(&it, out)) rc = CB_E_DB;
    cb_item_free(&it);
    return rc;
}

int cb_rows_identity_put(cb_store *s, const cb_identity_row *r, bool fresh) {
    if (!r || !r->subject[0] || !cb_uuid_valid(r->user_id, strlen(r->user_id))) return CB_E_INVALID;
    ident_item *x = calloc(1, sizeof *x);
    if (!x) return CB_E_NOMEM;
    ident_attrs(x, r);
    int rc = put(s, (cb_ikey){ x->pk, "IDENT" }, x->a, x->n, 0, fresh);
    free(x);
    return rc;
}

// One transaction: the account's two items, the identity (absent), the one-account item (cb_rows_user_create),
// and the product's after them.
int cb_rows_user_create_identity(cb_store *s, const cb_user_row *u, const cb_identity_row *r) {
    if (!r || !r->subject[0] || strcmp(r->user_id, u->id) != 0) return CB_E_INVALID;
    if (s->one_account) {
        int rc = one_account_existing(s);
        if (rc != CB_OK) return rc;
    }
    cb_iwrite w[4];
    cb_av one;
    acct_items *a = calloc(1, sizeof *a);
    ident_item *x = calloc(1, sizeof *x);
    if (!a || !x) { free(a); free(x); return CB_E_NOMEM; }
    acct_writes(w, a, u, true);
    ident_attrs(x, r);
    w[2] = (cb_iwrite){ .op = CB_IW_PUT, .key = { x->pk, "IDENT" }, .attrs = x->a, .n_attrs = x->n };
    w[2].cond[w[2].n_cond++] = CB_IF_ABSENT;
    int n = 3 + one_account_write(s, &w[3], &one, u);
    int failed = -1;
    int rc = s->app && s->app->signup_txn ? s->app->signup_txn(s, u, w, n, &failed) : s->ops->item_txn(s, w, n, &failed, NULL);
    free(a);
    free(x);
    if (rc != CB_E_CONFLICT) return rc;
    return failed >= 0 && failed <= 2 ? CB_E_CONFLICT : failed == 3 && n == 4 ? CB_E_CLOSED : CB_E_DB;
}

typedef struct {
    cb_identity_fn fn;
    void          *ud;
    int            n;
    bool           stopped;
} ident_walk;

static bool ident_step(const cb_item *it, void *ud) {
    ident_walk *w = ud;
    cb_identity_row r;
    if (!ident_of(it, &r)) return true;
    w->n++;
    bool go = !w->fn || w->fn(&r, w->ud);
    memset(&r, 0, sizeof r);
    return go;
}

int cb_rows_identities_of(cb_store *s, const char *user_id, cb_identity_fn fn, void *ud) {
    if (!user_id || !cb_uuid_valid(user_id, strlen(user_id))) return CB_E_INVALID;
    char g1[KEY_MAX];
    ident_walk w = { fn, ud, 0, false };
    // GSI1 is eventually consistent; a link this request just wrote is not looked for by a reader of it.
    cb_iquery q = { .index = 1, .pk = key(g1, sizeof g1, "USERIDENT#", user_id), .forward = true };
    int rc = s->ops->item_query(s, &q, ident_step, &w);
    return rc == CB_OK ? w.n : rc;
}

// ONCE#<key> ONCE, its TTL the claim's end: a claim past it is taken over (the condition says so).
int cb_rows_once_claim(cb_store *s, const char *k, int64_t expires_at, int64_t now_ms) {
    if (!k || strlen(k) != 64) return CB_E_INVALID;
    char pk[KEY_MAX];
    const cb_av a[] = { CB_AVS("key", k) };
    cb_iwrite w = { .op = CB_IW_PUT, .key = { key(pk, sizeof pk, "ONCE#", k), "ONCE" }, .attrs = a, .n_attrs = 1,
                    .ttl_ms = expires_at };
    w.cond[w.n_cond++] = (cb_iclause){ .check = CB_C_ABSENT_OR_LT, .v = CB_AVN(CB_ITEM_TTL_MS, now_ms + 1) };
    return s->ops->item_write(s, &w, NULL);
}

// ---- the OAuth server's rows (store.h cb_oauth_*_row; store_priv.h is the one validity rule) -----------
//
// Hashes and ids are the only secrets-adjacent values stored (a client's secret and a code only as their
// SHA-256, the PKCE challenge being a hash itself), so the admin console may browse these families as they
// stand. A user's delete does not reach them: each carries its TTL (the row's expires_at).

// OAUTHCLIENT#<client_id> CLIENT; TTL the client's retention. A client in use is touched.
int cb_rows_oauth_client_put(cb_store *s, const cb_oauth_client_row *r) {
    if (!cb_oauth_client_ok(r)) return CB_E_INVALID;
    char pk[KEY_MAX];
    const char *uris[CB_OAUTH_REDIRECTS_MAX];
    for (int i = 0; i < r->n_redirects; i++) uris[i] = r->redirect_uris[i];
    cb_av a[11];
    int n = 0;
    a[n++] = CB_AVS("client_id", r->client_id);
    a[n++] = CB_AVS("secret_hash", r->secret_hash);
    a[n++] = CB_AVS("name", r->name);
    if (r->n_redirects > 0) a[n++] = CB_AVSL("redirect_uris", uris, r->n_redirects);
    a[n++] = CB_AVN("application_type", r->application_type);
    a[n++] = CB_AVN("auth_method", r->auth_method);
    a[n++] = CB_AVBOOL("refresh_token", r->refresh_token);
    a[n++] = CB_AVS("scope", r->scope);
    a[n++] = CB_AVN("created_at", r->created_at);
    return put(s, (cb_ikey){ key(pk, sizeof pk, "OAUTHCLIENT#", r->client_id), "CLIENT" }, a, n, r->expires_at, false);
}

int cb_rows_oauth_client_get(cb_store *s, const char *id, int64_t now_ms, cb_oauth_client_row *out) {
    memset(out, 0, sizeof *out);
    if (!cb_store_client_id_ok(id)) return CB_E_NOT_FOUND;
    char pk[KEY_MAX];
    cb_item it;
    cb_item_init(&it);
    int rc = s->ops->item_get(s, (cb_ikey){ key(pk, sizeof pk, "OAUTHCLIENT#", id), "CLIENT" }, true, &it);
    int64_t expires = 0;
    if (rc == CB_OK && (!cb_item_n(&it, CB_ITEM_TTL_MS, &expires) || !cb_item_s(&it, "client_id", out->client_id, sizeof out->client_id)))
        rc = CB_E_DB;
    if (rc == CB_OK && expires <= now_ms) rc = CB_E_NOT_FOUND;   // TTL deletion lags by up to days: past its time reads as none
    if (rc == CB_OK) {
        cb_item_s(&it, "secret_hash", out->secret_hash, sizeof out->secret_hash);
        cb_item_s(&it, "name", out->name, sizeof out->name);
        cb_av l;
        if (cb_item_get(&it, "redirect_uris", &l) && l.kind == CB_AV_SL)
            for (int i = 0; i < l.n_list && out->n_redirects < CB_OAUTH_REDIRECTS_MAX; i++)
                snprintf(out->redirect_uris[out->n_redirects++], CB_OAUTH_URI_MAX, "%s", l.list[i]);
        out->application_type = (int)cb_item_n_or(&it, "application_type", 0);
        out->auth_method = (int)cb_item_n_or(&it, "auth_method", 0);
        cb_item_bool(&it, "refresh_token", &out->refresh_token);
        cb_item_s(&it, "scope", out->scope, sizeof out->scope);
        out->created_at = cb_item_n_or(&it, "created_at", 0);
        out->expires_at = expires;
    }
    cb_item_free(&it);
    if (rc != CB_OK) memset(out, 0, sizeof *out);
    return rc;
}

// A present-only move of the TTL (CB_E_NOT_FOUND when the client is gone).
int cb_rows_oauth_client_touch(cb_store *s, const char *id, int64_t expires_at) {
    if (!cb_store_client_id_ok(id) || expires_at <= 0) return CB_E_INVALID;
    char pk[KEY_MAX];
    cb_iwrite w = { .op = CB_IW_UPDATE, .key = { key(pk, sizeof pk, "OAUTHCLIENT#", id), "CLIENT" }, .ttl_ms = expires_at,
                    .ttl_how = CB_SET_TO };
    w.cond[w.n_cond++] = CB_IF_EXISTS;
    int rc = s->ops->item_write(s, &w, NULL);
    return rc == CB_E_CONFLICT ? CB_E_NOT_FOUND : rc;
}

// OAUTHCODE#<code_hash> CODE; TTL the retention (valid_until and ten minutes).
int cb_rows_oauth_code_put(cb_store *s, const cb_oauth_code_row *r) {
    if (!cb_oauth_code_ok(r)) return CB_E_INVALID;
    char pk[KEY_MAX];
    cb_av a[11];
    int n = 0;
    a[n++] = CB_AVS("code_hash", r->code_hash);
    a[n++] = CB_AVS("client_id", r->client_id);
    a[n++] = CB_AVS("redirect_uri", r->redirect_uri);
    a[n++] = CB_AVS("challenge", r->challenge);
    a[n++] = CB_AVS("resource", r->resource);
    a[n++] = CB_AVS("scope", r->scope);
    a[n++] = CB_AVS("user_id", r->user_id);
    if (r->session_id[0]) a[n++] = CB_AVS("session_id", r->session_id);
    a[n++] = CB_AVN("created_at", r->created_at);
    a[n++] = CB_AVN("valid_until", r->valid_until);
    a[n++] = CB_AVBOOL("used", r->used);
    return put(s, (cb_ikey){ key(pk, sizeof pk, "OAUTHCODE#", r->code_hash), "CODE" }, a, n, r->expires_at, true);
}

// The row as it was, and used = true in the same write: ONE conditional UpdateItem (the item exists and is not
// past its retention) returning the old item, so of several takes at once exactly one reads used = false. A
// refusal is a row that is none or past its time, and nothing is changed.
int cb_rows_oauth_code_take(cb_store *s, const char *hash, int64_t now_ms, cb_oauth_code_row *out) {
    memset(out, 0, sizeof *out);
    if (!cb_store_hash_ok(hash)) return CB_E_NOT_FOUND;
    char pk[KEY_MAX];
    const cb_iset sets[] = { { CB_AVBOOL("used", true), CB_SET_TO } };
    cb_iwrite w = { .op = CB_IW_UPDATE, .key = { key(pk, sizeof pk, "OAUTHCODE#", hash), "CODE" }, .sets = sets, .n_sets = 1,
                    .cond = { CB_IF_EXISTS, { CB_C_ABSENT_OR_GT, CB_AVN(CB_ITEM_TTL_MS, now_ms) } }, .n_cond = 2 };
    cb_item old;
    cb_item_init(&old);
    int rc = s->ops->item_write(s, &w, &old);
    if (rc == CB_E_CONFLICT) rc = CB_E_NOT_FOUND;
    if (rc == CB_OK) {
        if (!cb_item_s(&old, "code_hash", out->code_hash, sizeof out->code_hash) ||
            !cb_item_s(&old, "client_id", out->client_id, sizeof out->client_id) ||
            !cb_item_s(&old, "user_id", out->user_id, sizeof out->user_id))
            rc = CB_E_DB;
        cb_item_s(&old, "redirect_uri", out->redirect_uri, sizeof out->redirect_uri);
        cb_item_s(&old, "challenge", out->challenge, sizeof out->challenge);
        cb_item_s(&old, "resource", out->resource, sizeof out->resource);
        cb_item_s(&old, "scope", out->scope, sizeof out->scope);
        cb_item_s(&old, "session_id", out->session_id, sizeof out->session_id);
        out->created_at = cb_item_n_or(&old, "created_at", 0);
        out->valid_until = cb_item_n_or(&old, "valid_until", 0);
        cb_item_bool(&old, "used", &out->used);
        out->expires_at = cb_item_n_or(&old, CB_ITEM_TTL_MS, 0);
    }
    cb_item_free(&old);
    if (rc != CB_OK) memset(out, 0, sizeof *out);
    return rc;
}

int cb_rows_oauth_code_bind(cb_store *s, const char *hash, const char *session_id) {
    unsigned char b[CB_UUID_BYTES];
    if (!cb_store_hash_ok(hash) || !session_id || !cb_uuid_pack(session_id, b)) return CB_E_INVALID;
    char pk[KEY_MAX];
    const cb_iset sets[] = { { CB_AVS("session_id", session_id), CB_SET_TO } };
    cb_iwrite w = { .op = CB_IW_UPDATE, .key = { key(pk, sizeof pk, "OAUTHCODE#", hash), "CODE" }, .sets = sets, .n_sets = 1 };
    w.cond[w.n_cond++] = CB_IF_EXISTS;
    int rc = s->ops->item_write(s, &w, NULL);
    return rc == CB_E_CONFLICT ? CB_E_NOT_FOUND : rc;
}

// OAUTHGRANT#<session_id> GRANT; TTL the session's end.
int cb_rows_oauth_grant_put(cb_store *s, const cb_oauth_grant_row *r) {
    if (!cb_oauth_grant_ok(r)) return CB_E_INVALID;
    char pk[KEY_MAX];
    const cb_av a[] = {
        CB_AVS("session_id", r->session_id), CB_AVS("client_id", r->client_id), CB_AVS("resource", r->resource),
        CB_AVS("scope", r->scope), CB_AVN("created_at", r->created_at),
    };
    return put(s, (cb_ikey){ key(pk, sizeof pk, "OAUTHGRANT#", r->session_id), "GRANT" }, a, 5, r->expires_at, false);
}

int cb_rows_oauth_grant_get(cb_store *s, const char *session_id, int64_t now_ms, cb_oauth_grant_row *out) {
    memset(out, 0, sizeof *out);
    unsigned char b[CB_UUID_BYTES];
    if (!session_id || !cb_uuid_pack(session_id, b)) return CB_E_NOT_FOUND;
    char pk[KEY_MAX];
    cb_item it;
    cb_item_init(&it);
    int rc = s->ops->item_get(s, (cb_ikey){ key(pk, sizeof pk, "OAUTHGRANT#", session_id), "GRANT" }, true, &it);
    int64_t expires = 0;
    if (rc == CB_OK && (!cb_item_n(&it, CB_ITEM_TTL_MS, &expires) || !cb_item_s(&it, "session_id", out->session_id, sizeof out->session_id)))
        rc = CB_E_DB;
    if (rc == CB_OK && expires <= now_ms) rc = CB_E_NOT_FOUND;   // TTL deletion lags: past its time reads as none
    if (rc == CB_OK) {
        cb_item_s(&it, "client_id", out->client_id, sizeof out->client_id);
        cb_item_s(&it, "resource", out->resource, sizeof out->resource);
        cb_item_s(&it, "scope", out->scope, sizeof out->scope);
        out->created_at = cb_item_n_or(&it, "created_at", 0);
        out->expires_at = expires;
    }
    cb_item_free(&it);
    if (rc != CB_OK) memset(out, 0, sizeof *out);
    return rc;
}
