// conformance/auth.c - the auth rows' conformance suite (conformance/auth.h).
#include "conformance/auth.h"

#include "t.h"

#include "util/err.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static cb_store *S;
static unsigned RUN;   // this run's tag: in every id, hash, email and name the suite writes
static unsigned SEQ;

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void pause_ms(int ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

// A fresh canonical id, and a fresh token hash (64 lowercase hex), each this run's own.
static void new_id(cb_uuid out) { snprintf(out, sizeof(cb_uuid), "%08x-0000-4000-8000-%012x", RUN, ++SEQ); }
static void new_hash(char out[65]) { snprintf(out, 65, "%08x%056x", RUN, ++SEQ); }

#define HASH0 "$2b$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234"
#define HASH1 "$2b$10$abcdefghijklmnopqrstuuzyxwvutsrqponmlkjihgfedcba98765"

// A new account, made through user_create: its email "<tag>@<run>.ca.example", its name "<TAG><run>".
static void new_user(cb_user_row *u, const char *tag, int64_t created_at) {
    memset(u, 0, sizeof *u);
    new_id(u->id);
    snprintf(u->email, sizeof u->email, "%s%u@ca%08x.example", tag, SEQ, RUN);
    snprintf(u->username, sizeof u->username, "%s%u", tag, SEQ);
    strcpy(u->password_hash, HASH0);
    u->created_at = created_at;
    T_EQ_INT(CB_STORE_CALL(S, user_create, u), CB_OK);
}

static void new_token(char hash[65], const cb_user_row *u, const char *session, int64_t created, int64_t expires) {
    new_hash(hash);
    cb_refresh_row r;
    memset(&r, 0, sizeof r);
    strcpy(r.token_hash, hash);
    strcpy(r.user_id, u->id);
    strcpy(r.session_id, session);
    r.created_at = created;
    r.expires_at = expires;
    T_EQ_INT(CB_STORE_CALL(S, refresh_put, &r), CB_OK);
}

static int take(const char *hash, int64_t now, int64_t spent, cb_refresh_row *out) {
    return CB_STORE_CALL(S, refresh_take, hash, now, spent, out);
}

// ---- refresh tokens (store.h refresh_take) -------------------------------------------------

#define SPENT 60000

static void refresh_is_taken_once(void) {
    int64_t t0 = now_ms();
    cb_user_row u;
    new_user(&u, "rot", t0);
    cb_uuid sess;
    new_id(sess);
    char h[65];
    new_token(h, &u, sess, t0, t0 + 3600000);
    cb_refresh_row r;
    // The first take: the token as it was, unspent, every field back.
    T_EQ_INT(take(h, t0 + 10, SPENT, &r), CB_OK);
    T_EQ_STR(r.token_hash, h);
    T_EQ_STR(r.user_id, u.id);
    T_EQ_STR(r.session_id, sess);
    T_EQ_INT(r.created_at, t0);
    T_CHECK(!r.revoked);
    T_EQ_INT(r.revoked_at, 0);
    T_EQ_INT(r.expires_at, t0 + 3600000);
    // Every later take: spent, at the first take's time, kept SPENT from the first take.
    for (int i = 1; i <= 3; i++) {
        T_EQ_INT(take(h, t0 + 10 + i * 1000, SPENT, &r), CB_OK);
        T_CHECK(r.revoked);
        T_EQ_INT(r.revoked_at, t0 + 10);
        T_EQ_STR(r.user_id, u.id);
        T_EQ_STR(r.session_id, sess);
        T_EQ_INT(r.expires_at, t0 + 10 + SPENT);   // a later take never keeps it longer
    }
    // A hash that is none, or not a hash at all.
    char none[65];
    new_hash(none);
    T_EQ_INT(take(none, t0, SPENT, &r), CB_E_NOT_FOUND);
    T_EQ_INT(r.user_id[0], 0);
    T_EQ_INT(take("00", t0, SPENT, &r), CB_E_NOT_FOUND);
    T_EQ_INT(take("", t0, SPENT, &r), CB_E_NOT_FOUND);
}

static void refresh_expiry(void) {
    int64_t t0 = now_ms();
    cb_user_row u;
    new_user(&u, "exp", t0 - 7200000);
    cb_uuid sess;
    new_id(sess);
    // Past its time (not yet swept): gone, and presenting it again does not bring it back.
    char old[65];
    new_token(old, &u, sess, t0 - 7200000, t0 - 1000);
    cb_refresh_row r;
    T_EQ_INT(take(old, t0, SPENT, &r), CB_E_NOT_FOUND);
    T_EQ_INT(r.user_id[0], 0);
    T_EQ_INT(take(old, t0 + 1, SPENT, &r), CB_E_NOT_FOUND);
    T_EQ_INT(take(old, t0 + 2, SPENT, &r), CB_E_NOT_FOUND);
    // At its very end it is over (expires_at <= now).
    char edge[65];
    new_token(edge, &u, sess, t0, t0 + 500);
    T_EQ_INT(take(edge, t0 + 500, SPENT, &r), CB_E_NOT_FOUND);
    // Spent, it lasts SPENT after the first take and then is gone, however often it was presented.
    char h[65];
    new_token(h, &u, sess, t0, t0 + 3600000);
    T_EQ_INT(take(h, t0, SPENT, &r), CB_OK);
    T_CHECK(!r.revoked);
    T_EQ_INT(take(h, t0 + SPENT - 1, SPENT, &r), CB_OK);
    T_CHECK(r.revoked);
    T_EQ_INT(take(h, t0 + SPENT, SPENT, &r), CB_E_NOT_FOUND);
    T_EQ_INT(take(h, t0 + SPENT + 1, SPENT, &r), CB_E_NOT_FOUND);
    // A token with no end of its own (an old row): never expires by itself.
    char forever[65];
    new_token(forever, &u, sess, t0, 0);
    T_EQ_INT(take(forever, t0 + 1000, SPENT, &r), CB_OK);
    T_CHECK(!r.revoked);
    T_EQ_INT(r.expires_at, 0);
}

// Un-spending (store.h refresh_unspend): only the first take, only at its own stamp.
static void refresh_unspend_gives_the_first_take_back(void) {
    int64_t t0 = now_ms();
    cb_user_row u;
    new_user(&u, "uns", t0);
    cb_uuid sess;
    new_id(sess);
    char h[65];
    new_token(h, &u, sess, t0, t0 + 3600000);
    cb_refresh_row r;
    // Never spent: nothing matches, whatever the stamp, and 0 is no stamp.
    T_EQ_INT(CB_STORE_CALL(S, refresh_unspend, h, t0 + 10, t0 + 3600000), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, refresh_unspend, h, 0, t0 + 3600000), CB_E_NOT_FOUND);
    T_EQ_INT(take(h, t0 + 10, SPENT, &r), CB_OK);
    // A stamp that is not the take's: untouched, still spent.
    T_EQ_INT(CB_STORE_CALL(S, refresh_unspend, h, t0 + 11, t0 + 3600000), CB_E_NOT_FOUND);
    T_EQ_INT(take(h, t0 + 20, SPENT, &r), CB_OK);
    T_CHECK(r.revoked);
    T_EQ_INT(r.revoked_at, t0 + 10);
    T_EQ_INT(r.expires_at, t0 + 10 + SPENT);
    // The take's own stamp: unspent, its end back, and the next take is a first take again.
    T_EQ_INT(CB_STORE_CALL(S, refresh_unspend, h, t0 + 10, t0 + 3600000), CB_OK);
    T_EQ_INT(take(h, t0 + 30, SPENT, &r), CB_OK);
    T_CHECK(!r.revoked);
    T_EQ_INT(r.revoked_at, 0);
    T_EQ_INT(r.expires_at, t0 + 3600000);
    T_EQ_INT(r.created_at, t0);
    T_EQ_STR(r.session_id, sess);
    // The second spending stamped t0 + 30, so the first stamp no longer undoes it, and the new one does.
    T_EQ_INT(CB_STORE_CALL(S, refresh_unspend, h, t0 + 10, t0 + 3600000), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, refresh_unspend, h, t0 + 30, t0 + 3600000), CB_OK);
    // A hash that is none, or not a hash.
    char none[65];
    new_hash(none);
    T_EQ_INT(CB_STORE_CALL(S, refresh_unspend, none, t0 + 10, t0 + 3600000), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, refresh_unspend, "00", t0 + 10, t0 + 3600000), CB_E_NOT_FOUND);
    // A spent row that has no stamp (revoked_at 0, a migrated one): stamp 0 matches nothing, so it is not undone.
    char migrated[65];
    new_hash(migrated);
    cb_refresh_row m;
    memset(&m, 0, sizeof m);
    strcpy(m.token_hash, migrated);
    strcpy(m.user_id, u.id);
    strcpy(m.session_id, sess);
    m.created_at = t0;
    m.expires_at = t0 + 3600000;
    m.revoked = true;
    T_EQ_INT(CB_STORE_CALL(S, refresh_put, &m), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, refresh_unspend, migrated, 0, t0 + 3600000), CB_E_NOT_FOUND);
    T_EQ_INT(take(migrated, t0 + 5, SPENT, &r), CB_OK);
    T_CHECK(r.revoked);
    // A token with no end of its own comes back with the end the take gave it (store.h).
    char forever[65];
    new_token(forever, &u, sess, t0, 0);
    T_EQ_INT(take(forever, t0 + 10, SPENT, &r), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, refresh_unspend, forever, t0 + 10, 0), CB_OK);
    T_EQ_INT(take(forever, t0 + 20, SPENT, &r), CB_OK);
    T_CHECK(!r.revoked);
}

// THE DOUBLE TAKE: several takes of one token at once; exactly one sees it unspent.
#define TAKERS 8
#define ROUNDS 12
typedef struct {
    const char     *hash;
    int64_t         now;
    volatile int   *go;
    int             rc;
    cb_refresh_row  r;
} taker;

static void *take_main(void *ud) {
    taker *t = ud;
    while (!__atomic_load_n(t->go, __ATOMIC_ACQUIRE)) {}
    t->rc = take(t->hash, t->now, SPENT, &t->r);
    return NULL;
}

static void refresh_double_take(void) {
    int64_t t0 = now_ms();
    cb_user_row u;
    new_user(&u, "dbl", t0);
    cb_uuid sess;
    new_id(sess);
    int lone_wins = 0;
    for (int round = 0; round < ROUNDS; round++) {
        char h[65];
        new_token(h, &u, sess, t0, t0 + 3600000);
        volatile int go = 0;
        taker tk[TAKERS];
        pthread_t th[TAKERS];
        for (int i = 0; i < TAKERS; i++) {
            tk[i] = (taker){ .hash = h, .now = t0 + 100 + i, .go = &go };
            T_EQ_INT(pthread_create(&th[i], NULL, take_main, &tk[i]), 0);
        }
        __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
        int fresh = 0, winner = -1;
        for (int i = 0; i < TAKERS; i++) pthread_join(th[i], NULL);
        for (int i = 0; i < TAKERS; i++) {
            T_EQ_INT(tk[i].rc, CB_OK);
            T_EQ_STR(tk[i].r.user_id, u.id);
            if (!tk[i].r.revoked) { fresh++; winner = i; }
        }
        lone_wins += fresh == 1;
        T_EQ_INT(fresh, 1);
        // Every loser was told when the winner took it.
        for (int i = 0; winner >= 0 && i < TAKERS; i++)
            if (i != winner) T_EQ_INT(tk[i].r.revoked_at, tk[winner].now);
    }
    T_EQ_INT(lone_wins, ROUNDS);
}

// ---- the sessions' generation (store.h user_set_password, user_end_sessions) ---------------

static void generation_moves_in_the_same_write(void) {
    cb_user_row u, g;
    new_user(&u, "gen", now_ms());
    T_EQ_INT(CB_STORE_CALL(S, user_get, u.id, &g), CB_OK);
    T_EQ_INT(g.session_gen, 0);
    T_EQ_STR(g.kept_session, "");
    // A global sign-out: one up, none kept.
    T_EQ_INT(CB_STORE_CALL(S, user_end_sessions, u.id), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_get, u.id, &g), CB_OK);
    T_EQ_INT(g.session_gen, 1);
    T_EQ_STR(g.kept_session, "");
    T_EQ_STR(g.password_hash, HASH0);   // the password is not touched
    // A password change: the new hash, one up, the caller's session kept.
    cb_uuid keep;
    new_id(keep);
    T_EQ_INT(CB_STORE_CALL(S, user_set_password, u.id, HASH1, keep), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_get, u.id, &g), CB_OK);
    T_EQ_INT(g.session_gen, 2);
    T_EQ_STR(g.kept_session, keep);
    T_EQ_STR(g.password_hash, HASH1);
    // The next global sign-out keeps none, the kept one too.
    T_EQ_INT(CB_STORE_CALL(S, user_end_sessions, u.id), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_get, u.id, &g), CB_OK);
    T_EQ_INT(g.session_gen, 3);
    T_EQ_STR(g.kept_session, "");
    T_EQ_STR(g.password_hash, HASH1);
    // The rest of the account is as it was.
    T_EQ_STR(g.email, u.email);
    T_EQ_STR(g.username, u.username);
    T_EQ_INT(g.created_at, u.created_at);
    // Another account's generation did not move.
    cb_user_row v;
    new_user(&v, "gen", now_ms());
    T_EQ_INT(CB_STORE_CALL(S, user_end_sessions, u.id), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_get, v.id, &g), CB_OK);
    T_EQ_INT(g.session_gen, 0);
    // An account that is none: neither writes one.
    cb_uuid none;
    new_id(none);
    T_EQ_INT(CB_STORE_CALL(S, user_end_sessions, none), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, user_set_password, none, HASH1, ""), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, user_get, none, &g), CB_E_NOT_FOUND);
}

// ---- the account's delete (store.h user_delete) --------------------------------------------

typedef struct {
    char    hash[2][65];
    cb_uuid sess;
    char    subject[64];
} account_rows;

static void hang_rows(const cb_user_row *u, account_rows *a, int64_t t0) {
    new_id(a->sess);
    for (int i = 0; i < 2; i++) new_token(a->hash[i], u, a->sess, t0, t0 + 3600000);
    snprintf(a->subject, sizeof a->subject, "sub-%08x-%u", RUN, ++SEQ);
    cb_identity_row id;
    memset(&id, 0, sizeof id);
    id.idp = 1;
    strcpy(id.subject, a->subject);
    strcpy(id.user_id, u->id);
    strcpy(id.client_id, "com.example.web");
    strcpy(id.email, u->email);
    id.created_at = id.updated_at = t0;
    T_EQ_INT(CB_STORE_CALL(S, identity_put, &id, true), CB_OK);
}

static bool count_one(const cb_identity_row *r, void *ud) {
    (void)r;
    ++*(int *)ud;
    return true;
}

static void delete_takes_its_own_and_only_its_own(void) {
    int64_t t0 = now_ms();
    cb_user_row a, b, g;
    new_user(&a, "del", t0);
    new_user(&b, "del", t0);
    account_rows ra, rb;
    hang_rows(&a, &ra, t0);
    hang_rows(&b, &rb, t0);
    // One of a's tokens already spent: it goes too.
    cb_refresh_row r;
    T_EQ_INT(take(ra.hash[0], t0 + 1, SPENT, &r), CB_OK);
    // GSI1 may lag (conformance/store.h): wait until a's tokens and identity are listed under a.
    int n = 0;
    for (int64_t until = now_ms() + CS_INDEX_WAIT_MS; now_ms() < until; pause_ms(50)) {
        n = 0;
        if (CB_STORE_CALL(S, identities_of, a.id, count_one, &n) == 1) break;
    }
    T_EQ_INT(n, 1);
    T_EQ_INT(CB_STORE_CALL(S, user_delete, a.id), CB_OK);
    // a is gone: the account, its email, its tokens (spent or not), its identity.
    T_EQ_INT(CB_STORE_CALL(S, user_get, a.id, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, a.email, &g), CB_E_NOT_FOUND);
    for (int i = 0; i < 2; i++) T_EQ_INT(take(ra.hash[i], t0 + 2, SPENT, &r), CB_E_NOT_FOUND);
    cb_identity_row id;
    T_EQ_INT(CB_STORE_CALL(S, identity_get, 1, ra.subject, &id), CB_E_NOT_FOUND);
    n = 0;
    T_EQ_INT(CB_STORE_CALL(S, identities_of, a.id, count_one, &n), 0);
    // b is as it was.
    T_EQ_INT(CB_STORE_CALL(S, user_get, b.id, &g), CB_OK);
    T_EQ_STR(g.email, b.email);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, b.email, &g), CB_OK);
    T_EQ_STR(g.id, b.id);
    T_EQ_INT(CB_STORE_CALL(S, identity_get, 1, rb.subject, &id), CB_OK);
    T_EQ_STR(id.user_id, b.id);
    for (int i = 0; i < 2; i++) {
        T_EQ_INT(take(rb.hash[i], t0 + 2, SPENT, &r), CB_OK);
        T_CHECK(!r.revoked);
        T_EQ_STR(r.user_id, b.id);
    }
    // A second delete finds none; the email is free for a new account.
    T_EQ_INT(CB_STORE_CALL(S, user_delete, a.id), CB_E_NOT_FOUND);
    cb_user_row again = a;
    new_id(again.id);
    T_EQ_INT(CB_STORE_CALL(S, user_create, &again), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, a.email, &g), CB_OK);
    T_EQ_STR(g.id, again.id);
}

// ---- the import (store.h user_import) ----------------------------------------------------

static void import_rules(void) {
    int64_t t0 = now_ms();
    cb_user_row u, g;
    memset(&u, 0, sizeof u);
    new_id(u.id);
    snprintf(u.email, sizeof u.email, "imp%u@ca%08x.example", SEQ, RUN);
    snprintf(u.username, sizeof u.username, "imp%u", SEQ);
    strcpy(u.password_hash, HASH0);
    u.created_at = t0 - 5000;
    u.last_sign_in_at = t0 - 100;
    // A new account, as given, every field.
    T_EQ_INT(CB_STORE_CALL(S, user_import, &u), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_get, u.id, &g), CB_OK);
    T_EQ_STR(g.email, u.email);
    T_EQ_STR(g.username, u.username);
    T_EQ_STR(g.password_hash, HASH0);
    T_EQ_INT(g.created_at, u.created_at);
    T_EQ_INT(g.last_sign_in_at, u.last_sign_in_at);
    T_EQ_INT(g.session_gen, 0);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, u.email, &g), CB_OK);
    T_EQ_STR(g.id, u.id);
    // Signed out everywhere since: a re-import of the older row never lowers the generation.
    T_EQ_INT(CB_STORE_CALL(S, user_end_sessions, u.id), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_end_sessions, u.id), CB_OK);
    strcpy(u.password_hash, HASH1);
    T_EQ_INT(CB_STORE_CALL(S, user_import, &u), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_get, u.id, &g), CB_OK);
    T_EQ_INT(g.session_gen, 2);
    T_EQ_STR(g.kept_session, "");
    T_EQ_STR(g.password_hash, HASH1);   // the rest is replaced
    // A row exported after more sign-outs raises it, and its kept session goes with it.
    u.session_gen = 5;
    new_id(u.kept_session);
    T_EQ_INT(CB_STORE_CALL(S, user_import, &u), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_get, u.id, &g), CB_OK);
    T_EQ_INT(g.session_gen, 5);
    T_EQ_STR(g.kept_session, u.kept_session);
    // A lower one again: the stored generation and its kept session stay.
    cb_user_row low = u;
    low.session_gen = 1;
    new_id(low.kept_session);
    T_EQ_INT(CB_STORE_CALL(S, user_import, &low), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_get, u.id, &g), CB_OK);
    T_EQ_INT(g.session_gen, 5);
    T_EQ_STR(g.kept_session, u.kept_session);
    // A changed email: the account answers to the new one only.
    char old_email[CB_EMAIL_MAX + 1];
    strcpy(old_email, u.email);
    snprintf(u.email, sizeof u.email, "moved%u@ca%08x.example", ++SEQ, RUN);
    T_EQ_INT(CB_STORE_CALL(S, user_import, &u), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, u.email, &g), CB_OK);
    T_EQ_STR(g.id, u.id);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, old_email, &g), CB_E_NOT_FOUND);
    // Another account's email: refused, and that email still signs in to its own account.
    cb_user_row other;
    new_user(&other, "imp", t0);
    cb_user_row thief = u;
    new_id(thief.id);
    snprintf(thief.username, sizeof thief.username, "thief%u", ++SEQ);   // only the email is another's
    strcpy(thief.email, other.email);
    int rc = CB_STORE_CALL(S, user_import, &thief);
    T_CHECK(rc != CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_get, thief.id, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, other.email, &g), CB_OK);
    T_EQ_STR(g.id, other.id);
    T_EQ_STR(g.password_hash, HASH0);
    // The same for an existing account moved onto another's email.
    cb_user_row onto = u;
    strcpy(onto.email, other.email);
    T_CHECK(CB_STORE_CALL(S, user_import, &onto) != CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, other.email, &g), CB_OK);
    T_EQ_STR(g.id, other.id);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, u.email, &g), CB_OK);
    T_EQ_STR(g.id, u.id);
    // A malformed id: refused, nothing written.
    cb_user_row bad = u;
    strcpy(bad.id, "not-a-uuid");
    snprintf(bad.email, sizeof bad.email, "bad%u@ca%08x.example", ++SEQ, RUN);
    T_EQ_INT(CB_STORE_CALL(S, user_import, &bad), CB_E_INVALID);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, bad.email, &g), CB_E_NOT_FOUND);
    strcpy(bad.id, "AAAAAAAA-0000-4000-8000-000000000001");   // not the canonical lowercase
    T_EQ_INT(CB_STORE_CALL(S, user_import, &bad), CB_E_INVALID);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, bad.email, &g), CB_E_NOT_FOUND);
}

// ---- the admin's list (store.h users_list) ------------------------------------------------

typedef struct {
    cb_uuid ids[8];
    int     n, stop_at;
} seen;

static bool see(const cb_user_row *u, void *ud) {
    seen *s = ud;
    if (s->n < 8) strcpy(s->ids[s->n], u->id);
    s->n++;
    return s->stop_at <= 0 || s->n < s->stop_at;
}

static void users_list_newest_first(void) {
    int64_t t0 = now_ms();
    cb_user_row u[3];
    char tag[32];
    snprintf(tag, sizeof tag, "lst%08x", RUN);
    for (int i = 0; i < 3; i++) new_user(&u[i], tag, t0 + i);
    char needle[32];
    snprintf(needle, sizeof needle, "LST%08X", RUN);   // case-blind
    // GSI2 may lag: wait until all three are listed.
    seen s = { 0 };
    for (int64_t until = now_ms() + CS_INDEX_WAIT_MS; now_ms() < until; pause_ms(50)) {
        memset(&s, 0, sizeof s);
        if (CB_STORE_CALL(S, users_list, needle, 0, 0, see, &s) == 3) break;
    }
    T_EQ_INT(s.n, 3);
    T_EQ_STR(s.ids[0], u[2].id);
    T_EQ_STR(s.ids[1], u[1].id);
    T_EQ_STR(s.ids[2], u[0].id);
    // From an offset, to a limit.
    memset(&s, 0, sizeof s);
    T_EQ_INT(CB_STORE_CALL(S, users_list, needle, 1, 1, see, &s), 1);
    T_EQ_STR(s.ids[0], u[1].id);
    // Stopped by the callback.
    memset(&s, 0, sizeof s);
    s.stop_at = 2;
    T_EQ_INT(CB_STORE_CALL(S, users_list, needle, 0, 0, see, &s), 2);
    // By one account's name (contained, case-blind), and by none.
    memset(&s, 0, sizeof s);
    T_EQ_INT(CB_STORE_CALL(S, users_list, u[1].email, 0, 0, see, &s), 1);
    T_EQ_STR(s.ids[0], u[1].id);
    memset(&s, 0, sizeof s);
    T_EQ_INT(CB_STORE_CALL(S, users_list, "no-such-account-anywhere", 0, 0, see, &s), 0);
}

// ---- failed sign-ins and readiness ---------------------------------------------------------

static void signin_fails_clear(void) {
    int64_t t0 = now_ms();
    char email[64];
    snprintf(email, sizeof email, "fails%u@ca%08x.example", ++SEQ, RUN);
    cb_signin_fails f = { .n = 3, .last_at = t0, .locked_until = t0 + 1000 }, g;
    T_EQ_INT(CB_STORE_CALL(S, signin_fails_put, email, &f, t0), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, signin_fails_get, email, t0, &g), CB_OK);
    T_EQ_INT(g.n, 3);
    T_EQ_INT(g.locked_until, t0 + 1000);
    T_EQ_INT(CB_STORE_CALL(S, signin_fails_clear, email), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, signin_fails_get, email, t0, &g), CB_E_NOT_FOUND);
    T_EQ_INT(g.n, 0);
    T_EQ_INT(CB_STORE_CALL(S, signin_fails_clear, email), CB_OK);   // none: still CB_OK
}

// ---- the OAuth server's rows (store.h cb_oauth_*_row, oauth_*) ------------------------------------
//
// A user's delete does not cascade into these rows, and no case expects it: a code lives a minute (its
// retention ten more), a grant ends with its session and a client belongs to no account, each going by
// its own expires_at (DynamoDB's TTL, SQLite's sweep at the next write past it).

static void new_client_id(char out[CB_OAUTH_CLIENT_ID_MAX]) { snprintf(out, CB_OAUTH_CLIENT_ID_MAX, "c_%08x%014x", RUN, ++SEQ); }

static void fill_client(cb_oauth_client_row *c, int64_t t0) {
    memset(c, 0, sizeof *c);
    new_client_id(c->client_id);
    new_hash(c->secret_hash);
    strcpy(c->name, "A client");
    c->n_redirects = CB_OAUTH_REDIRECTS_MAX;
    for (int i = 0; i < c->n_redirects; i++) snprintf(c->redirect_uris[i], CB_OAUTH_URI_MAX, "https://app%d.example/cb?x=%u", i, SEQ);
    // One URI of 200 bytes: past what a short list string buffer holds, and a real redirect's length.
    int n0 = snprintf(c->redirect_uris[0], CB_OAUTH_URI_MAX, "https://app0.example/cb?x=%u&pad=", SEQ);
    memset(c->redirect_uris[0] + n0, 'p', 200 - n0);
    c->redirect_uris[0][200] = 0;
    c->application_type = 1;
    c->auth_method = 2;
    c->refresh_token = true;
    strcpy(c->scope, "profile games:read");
    c->created_at = t0;
    c->expires_at = t0 + 3600000;
}

static void oauth_client_rows(void) {
    int64_t t0 = now_ms();
    cb_oauth_client_row c, g;
    fill_client(&c, t0);
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_put, &c), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_get, c.client_id, t0, &g), CB_OK);
    T_EQ_STR(g.client_id, c.client_id);
    T_EQ_STR(g.secret_hash, c.secret_hash);
    T_EQ_STR(g.name, c.name);
    T_EQ_INT(g.n_redirects, CB_OAUTH_REDIRECTS_MAX);
    for (int i = 0; i < CB_OAUTH_REDIRECTS_MAX; i++) T_EQ_STR(g.redirect_uris[i], c.redirect_uris[i]);
    T_EQ_INT(g.application_type, 1);
    T_EQ_INT(g.auth_method, 2);
    T_CHECK(g.refresh_token);
    T_EQ_STR(g.scope, c.scope);
    T_EQ_INT(g.created_at, t0);
    T_EQ_INT(g.expires_at, t0 + 3600000);
    // Put replaces the whole row: a public client with one URI and no secret.
    c.secret_hash[0] = 0;
    c.n_redirects = 1;
    c.application_type = 0;
    c.auth_method = 0;
    c.refresh_token = false;
    c.scope[0] = 0;
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_put, &c), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_get, c.client_id, t0, &g), CB_OK);
    T_EQ_STR(g.secret_hash, "");
    T_EQ_INT(g.n_redirects, 1);
    T_EQ_STR(g.redirect_uris[0], c.redirect_uris[0]);
    T_EQ_INT(g.application_type, 0);
    T_EQ_INT(g.auth_method, 0);
    T_CHECK(!g.refresh_token);
    T_EQ_STR(g.scope, "");
    // A client that is none, and an id that cannot be one.
    char none[CB_OAUTH_CLIENT_ID_MAX];
    new_client_id(none);
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_get, none, t0, &g), CB_E_NOT_FOUND);
    T_EQ_STR(g.client_id, "");
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_get, "", t0, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_get, "a#b", t0, &g), CB_E_NOT_FOUND);
    // Past its time it is gone; its last millisecond is the one before expires_at.
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_get, c.client_id, t0 + 3600000 - 1, &g), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_get, c.client_id, t0 + 3600000, &g), CB_E_NOT_FOUND);
    T_EQ_INT(g.expires_at, 0);
    // Touch moves the end on (the client is in use), and a client that is none is none.
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_touch, c.client_id, t0 + 7200000), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_get, c.client_id, t0 + 3600000, &g), CB_OK);
    T_EQ_INT(g.expires_at, t0 + 7200000);
    T_EQ_STR(g.name, c.name);   // nothing else changed
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_get, c.client_id, t0 + 7200000, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_touch, none, t0 + 7200000), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_get, none, t0, &g), CB_E_NOT_FOUND);   // touch made no row
    // What cannot be a client is refused with nothing written.
    cb_oauth_client_row bad = c;
    new_client_id(bad.client_id);
    bad.n_redirects = CB_OAUTH_REDIRECTS_MAX + 1;
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_put, &bad), CB_E_INVALID);
    bad.n_redirects = 1;
    bad.expires_at = 0;
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_put, &bad), CB_E_INVALID);
    bad.expires_at = t0 + 1;
    strcpy(bad.secret_hash, "ABC");
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_put, &bad), CB_E_INVALID);
    memset(bad.secret_hash, 'A', 64);   // 64 characters, not lowercase hex
    bad.secret_hash[64] = 0;
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_put, &bad), CB_E_INVALID);
    bad.secret_hash[0] = 0;
    strcpy(bad.redirect_uris[0], "https://a.example/\nhttps://b.example/");
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_put, &bad), CB_E_INVALID);
    strcpy(bad.redirect_uris[0], "https://a.example/");
    strcpy(bad.client_id, "c_x#y");
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_put, &bad), CB_E_INVALID);
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_touch, c.client_id, 0), CB_E_INVALID);
    new_client_id(bad.client_id);
    T_EQ_INT(CB_STORE_CALL(S, oauth_client_get, bad.client_id, t0, &g), CB_E_NOT_FOUND);
}

static void fill_code(cb_oauth_code_row *c, const char *client, int64_t t0) {
    memset(c, 0, sizeof *c);
    new_hash(c->code_hash);
    strcpy(c->client_id, client);
    strcpy(c->redirect_uri, "https://app.example/cb");
    strcpy(c->challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    strcpy(c->resource, "https://api.example/mcp");
    strcpy(c->scope, "profile games:read");
    new_id(c->user_id);
    c->created_at = t0;
    c->valid_until = t0 + 60000;
    c->expires_at = t0 + 60000 + 600000;
}

#define OCODE(c, now, out) CB_STORE_CALL(S, oauth_code_take, (c)->code_hash, (now), (out))

static void oauth_code_rows(void) {
    int64_t t0 = now_ms();
    char client[CB_OAUTH_CLIENT_ID_MAX];
    new_client_id(client);
    cb_oauth_code_row c, g;
    fill_code(&c, client, t0);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_put, &c), CB_OK);
    // A code is put fresh: its hash is taken (the row as it was stays).
    cb_oauth_code_row dup = c;
    strcpy(dup.scope, "other");
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_put, &dup), CB_E_CONFLICT);
    // The first take returns the row as stored, unused, every field.
    T_EQ_INT(OCODE(&c, t0 + 10, &g), CB_OK);
    T_EQ_STR(g.code_hash, c.code_hash);
    T_EQ_STR(g.client_id, client);
    T_EQ_STR(g.redirect_uri, c.redirect_uri);
    T_EQ_STR(g.challenge, c.challenge);
    T_EQ_STR(g.resource, c.resource);
    T_EQ_STR(g.scope, "profile games:read");
    T_EQ_STR(g.user_id, c.user_id);
    T_EQ_STR(g.session_id, "");
    T_EQ_INT(g.created_at, t0);
    T_EQ_INT(g.valid_until, t0 + 60000);
    T_EQ_INT(g.expires_at, t0 + 660000);
    T_CHECK(!g.used);
    // Every later take sees it used, with the rest unchanged, even past valid_until (a replay is seen).
    for (int i = 1; i <= 3; i++) {
        T_EQ_INT(OCODE(&c, t0 + 70000 + i, &g), CB_OK);
        T_CHECK(g.used);
        T_EQ_STR(g.user_id, c.user_id);
        T_EQ_INT(g.valid_until, t0 + 60000);
        T_EQ_INT(g.expires_at, t0 + 660000);
    }
    // Bind sets the session on the row (a taken one too), and the next take carries it.
    cb_uuid sess;
    new_id(sess);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_bind, c.code_hash, sess), CB_OK);
    T_EQ_INT(OCODE(&c, t0 + 80000, &g), CB_OK);
    T_EQ_STR(g.session_id, sess);
    T_CHECK(g.used);
    // Past its retention the row is gone, and presenting it again does not bring it back.
    T_EQ_INT(OCODE(&c, t0 + 660000 - 1, &g), CB_OK);
    T_EQ_INT(OCODE(&c, t0 + 660000, &g), CB_E_NOT_FOUND);
    T_EQ_STR(g.code_hash, "");
    T_EQ_INT(OCODE(&c, t0 + 660001, &g), CB_E_NOT_FOUND);
    T_EQ_INT(OCODE(&c, t0 + 100, &g), CB_OK);   // a take past the end deleted nothing
    // An unused code past its retention is not found either, and the take does not use it up.
    cb_oauth_code_row e;
    fill_code(&e, client, t0);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_put, &e), CB_OK);
    T_EQ_INT(OCODE(&e, t0 + 660000, &g), CB_E_NOT_FOUND);
    T_EQ_INT(OCODE(&e, t0 + 1, &g), CB_OK);
    T_CHECK(!g.used);   // the refused take marked nothing
    // A hash that is none, or not a hash at all; a bind to a code that is none.
    char none[65];
    new_hash(none);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_take, none, t0, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_take, "00", t0, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_bind, none, sess), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_take, none, t0, &g), CB_E_NOT_FOUND);   // bind made no row
    // A hash is lowercase hex: the upper-case spelling of a stored code's hash is no code on either backend.
    cb_oauth_code_row up;
    fill_code(&up, client, t0);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_put, &up), CB_OK);
    char shout[65];
    for (int i = 0; i < 65; i++) shout[i] = (char)(up.code_hash[i] >= 'a' && up.code_hash[i] <= 'f' ? up.code_hash[i] - 32 : up.code_hash[i]);
    T_CHECK(strcmp(shout, up.code_hash) != 0);   // the tag carries letters
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_take, shout, t0, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_bind, shout, sess), CB_E_INVALID);
    T_EQ_INT(OCODE(&up, t0, &g), CB_OK);
    T_CHECK(!g.used);   // the refused spelling used nothing up
    strcpy(up.code_hash, shout);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_put, &up), CB_E_INVALID);
    new_hash(up.code_hash);
    up.code_hash[63] = 0;   // one character short
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_put, &up), CB_E_INVALID);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_take, up.code_hash, t0, &g), CB_E_NOT_FOUND);
    // A bound code is put with its session as given; a row that cannot be a code is refused.
    cb_oauth_code_row b;
    fill_code(&b, client, t0);
    strcpy(b.session_id, sess);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_put, &b), CB_OK);
    T_EQ_INT(OCODE(&b, t0, &g), CB_OK);
    T_EQ_STR(g.session_id, sess);
    cb_oauth_code_row bad;
    fill_code(&bad, client, t0);
    strcpy(bad.code_hash, "xyz");
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_put, &bad), CB_E_INVALID);
    fill_code(&bad, client, t0);
    strcpy(bad.user_id, "not-a-uuid");
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_put, &bad), CB_E_INVALID);
    fill_code(&bad, client, t0);
    bad.expires_at = 0;
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_put, &bad), CB_E_INVALID);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_take, bad.code_hash, t0, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, oauth_code_bind, c.code_hash, "nope"), CB_E_INVALID);
}

// THE CODE'S DOUBLE TAKE: several takes of one code at once; exactly one sees it unused.
typedef struct {
    const char        *hash;
    int64_t            now;
    volatile int      *go;
    int                rc;
    cb_oauth_code_row  r;
} code_taker;

static void *code_take_main(void *ud) {
    code_taker *t = ud;
    while (!__atomic_load_n(t->go, __ATOMIC_ACQUIRE)) {}
    t->rc = CB_STORE_CALL(S, oauth_code_take, t->hash, t->now, &t->r);
    return NULL;
}

static void oauth_code_double_take(void) {
    int64_t t0 = now_ms();
    char client[CB_OAUTH_CLIENT_ID_MAX];
    new_client_id(client);
    int lone_wins = 0;
    for (int round = 0; round < ROUNDS; round++) {
        cb_oauth_code_row c;
        fill_code(&c, client, t0);
        T_EQ_INT(CB_STORE_CALL(S, oauth_code_put, &c), CB_OK);
        volatile int go = 0;
        code_taker tk[TAKERS];
        pthread_t th[TAKERS];
        for (int i = 0; i < TAKERS; i++) {
            tk[i] = (code_taker){ .hash = c.code_hash, .now = t0 + 100 + i, .go = &go };
            T_EQ_INT(pthread_create(&th[i], NULL, code_take_main, &tk[i]), 0);
        }
        __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
        for (int i = 0; i < TAKERS; i++) pthread_join(th[i], NULL);
        int fresh = 0;
        for (int i = 0; i < TAKERS; i++) {
            T_EQ_INT(tk[i].rc, CB_OK);
            T_EQ_STR(tk[i].r.user_id, c.user_id);
            fresh += !tk[i].r.used;
        }
        lone_wins += fresh == 1;
        T_EQ_INT(fresh, 1);
    }
    T_EQ_INT(lone_wins, ROUNDS);
}

static void oauth_grant_rows(void) {
    int64_t t0 = now_ms();
    cb_oauth_grant_row r, g;
    memset(&r, 0, sizeof r);
    new_id(r.session_id);
    new_client_id(r.client_id);
    strcpy(r.resource, "https://api.example/mcp");
    strcpy(r.scope, "profile");
    r.created_at = t0;
    r.expires_at = t0 + 3600000;
    T_EQ_INT(CB_STORE_CALL(S, oauth_grant_put, &r), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, oauth_grant_get, r.session_id, t0, &g), CB_OK);
    T_EQ_STR(g.session_id, r.session_id);
    T_EQ_STR(g.client_id, r.client_id);
    T_EQ_STR(g.resource, "https://api.example/mcp");
    T_EQ_STR(g.scope, "profile");
    T_EQ_INT(g.created_at, t0);
    T_EQ_INT(g.expires_at, t0 + 3600000);
    // Put replaces.
    strcpy(r.scope, "profile games:read");
    r.expires_at = t0 + 7200000;
    T_EQ_INT(CB_STORE_CALL(S, oauth_grant_put, &r), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, oauth_grant_get, r.session_id, t0, &g), CB_OK);
    T_EQ_STR(g.scope, "profile games:read");
    T_EQ_INT(g.expires_at, t0 + 7200000);
    // Past the session's end it is gone (at expires_at itself too).
    T_EQ_INT(CB_STORE_CALL(S, oauth_grant_get, r.session_id, t0 + 7200000 - 1, &g), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, oauth_grant_get, r.session_id, t0 + 7200000, &g), CB_E_NOT_FOUND);
    T_EQ_STR(g.client_id, "");
    // A session that has none, and one that is no id.
    cb_uuid other;
    new_id(other);
    T_EQ_INT(CB_STORE_CALL(S, oauth_grant_get, other, t0, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, oauth_grant_get, "nope", t0, &g), CB_E_NOT_FOUND);
    cb_oauth_grant_row bad = r;
    strcpy(bad.session_id, "nope");
    T_EQ_INT(CB_STORE_CALL(S, oauth_grant_put, &bad), CB_E_INVALID);
    bad = r;
    bad.expires_at = 0;
    T_EQ_INT(CB_STORE_CALL(S, oauth_grant_put, &bad), CB_E_INVALID);
}

static void ready_answers(void) { T_EQ_INT(S->ops->ready ? S->ops->ready(S) : CB_E_NOTIMPL, CB_OK); }   // GET /ready's call

// ---- the passkeys (store.h passkey_*; ca_passkey_run) ----------------------------------------

static void new_passkey(cb_passkey_row *p, const cb_user_row *u, int64_t t0) {
    memset(p, 0, sizeof *p);
    p->cred_id_len = 24;
    snprintf((char *)p->cred_id, sizeof p->cred_id, "pk%08x%012x", RUN, ++SEQ);
    strcpy(p->user_id, u->id);
    p->public_key_len = 40;
    memset(p->public_key, 0x5a, p->public_key_len);
    p->alg = -7;
    p->sign_count = 3;
    strcpy(p->fmt, "none");
    p->created_at = t0;
}

static void passkey_add_and_find(void) {
    int64_t t0 = now_ms();
    cb_user_row a, b;
    new_user(&a, "pka", t0);
    new_user(&b, "pkb", t0);
    cb_passkey_row p, g;
    new_passkey(&p, &a, t0);
    int64_t n = -1;
    T_EQ_INT(CB_STORE_CALL(S, passkey_count, a.id, &n), CB_OK);
    T_EQ_INT((int)n, 0);
    T_EQ_INT(CB_STORE_CALL(S, passkey_get, p.cred_id, p.cred_id_len, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, passkey_put, &p), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, passkey_get, p.cred_id, p.cred_id_len, &g), CB_OK);
    T_CHECK(g.cred_id_len == p.cred_id_len && memcmp(g.cred_id, p.cred_id, p.cred_id_len) == 0);
    T_EQ_STR(g.user_id, a.id);
    T_CHECK(g.public_key_len == 40 && memcmp(g.public_key, p.public_key, 40) == 0);
    T_EQ_INT(g.alg, -7);
    T_EQ_INT((int)g.sign_count, 3);
    T_EQ_STR(g.fmt, "none");
    // A credential id is registered once, to any account; a malformed row is refused.
    cb_passkey_row dup = p;
    strcpy(dup.user_id, b.id);
    T_EQ_INT(CB_STORE_CALL(S, passkey_put, &dup), CB_E_CONFLICT);
    cb_passkey_row bad = p;
    bad.cred_id[0] ^= 1;
    bad.public_key_len = 0;
    T_EQ_INT(CB_STORE_CALL(S, passkey_put, &bad), CB_E_INVALID);
    // The count is the account's own.
    cb_passkey_row q;
    new_passkey(&q, &a, t0);
    T_EQ_INT(CB_STORE_CALL(S, passkey_put, &q), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, passkey_count, a.id, &n), CB_OK);
    T_EQ_INT((int)n, 2);
    T_EQ_INT(CB_STORE_CALL(S, passkey_count, b.id, &n), CB_OK);
    T_EQ_INT((int)n, 0);
}

static void passkey_counter_is_compare_and_set(void) {
    int64_t t0 = now_ms();
    cb_user_row a;
    new_user(&a, "pkc", t0);
    cb_passkey_row p, g;
    new_passkey(&p, &a, t0);
    T_EQ_INT(CB_STORE_CALL(S, passkey_put, &p), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, passkey_use, p.cred_id, p.cred_id_len, 3, 4, true, t0 + 10), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, passkey_get, p.cred_id, p.cred_id_len, &g), CB_OK);
    T_EQ_INT((int)g.sign_count, 4);
    T_CHECK(g.backup_state);
    T_EQ_INT((int)g.last_used_at, (int)(t0 + 10));
    // A second sign-in that read the counter before the first moved it loses, and changes nothing.
    T_EQ_INT(CB_STORE_CALL(S, passkey_use, p.cred_id, p.cred_id_len, 3, 9, false, t0 + 20), CB_E_CONFLICT);
    T_EQ_INT(CB_STORE_CALL(S, passkey_get, p.cred_id, p.cred_id_len, &g), CB_OK);
    T_EQ_INT((int)g.sign_count, 4);
    T_CHECK(g.backup_state);
    T_EQ_INT((int)g.last_used_at, (int)(t0 + 10));
    // No passkey at all is not a lost race.
    cb_passkey_row none;
    new_passkey(&none, &a, t0);
    T_EQ_INT(CB_STORE_CALL(S, passkey_use, none.cred_id, none.cred_id_len, 0, 1, false, t0 + 30), CB_E_NOT_FOUND);
}

static void fill_challenge(cb_passkey_challenge_row *c, int64_t t0, int64_t life) {
    memset(c, 0, sizeof *c);
    snprintf((char *)c->challenge_hash, sizeof c->challenge_hash, "ch%08x%012x", RUN, ++SEQ);
    c->kind = CB_PASSKEY_AUTHENTICATE;
    memset(c->bind, 0x42, sizeof c->bind);
    c->created_at = t0;
    c->expires_at = t0 + life;
}

static void passkey_challenge_is_taken_once(void) {
    int64_t t0 = now_ms();
    cb_passkey_challenge_row c, g;
    fill_challenge(&c, t0, 300000);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_put, &c), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_put, &c), CB_E_CONFLICT);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_take, c.challenge_hash, t0 + 1, &g), CB_OK);
    T_EQ_INT(g.kind, CB_PASSKEY_AUTHENTICATE);
    T_CHECK(memcmp(g.bind, c.bind, 32) == 0);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_take, c.challenge_hash, t0 + 2, &g), CB_E_NOT_FOUND);   // once
    // One past its time is gone and stays gone; a register challenge keeps its account.
    cb_passkey_challenge_row e, r;
    fill_challenge(&e, t0, 1000);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_put, &e), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_take, e.challenge_hash, t0 + 1000, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_take, e.challenge_hash, t0 + 1, &g), CB_E_NOT_FOUND);
    cb_user_row a;
    new_user(&a, "pkh", t0);
    fill_challenge(&r, t0, 300000);
    r.kind = CB_PASSKEY_REGISTER;
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_put, &r), CB_E_INVALID);   // a registration names its account
    strcpy(r.user_id, a.id);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_put, &r), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_take, r.challenge_hash, t0 + 1, &g), CB_OK);
    T_EQ_INT(g.kind, CB_PASSKEY_REGISTER);
    T_EQ_STR(g.user_id, a.id);
    // The put sweeps the rows past their time by its own clock: a row that expired is not there for a take made
    // with an earlier clock.
    cb_passkey_challenge_row s1, s2;
    fill_challenge(&s1, t0, 1000);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_put, &s1), CB_OK);
    fill_challenge(&s2, t0 + 5000, 300000);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_put, &s2), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, passkey_challenge_take, s1.challenge_hash, t0 + 1, &g), CB_E_NOT_FOUND);
}

static void passkey_user_delete_removes_them(void) {
    int64_t t0 = now_ms();
    cb_user_row a, b;
    new_user(&a, "pkd", t0);
    new_user(&b, "pkd", t0);
    cb_passkey_row pa, pb, g;
    new_passkey(&pa, &a, t0);
    new_passkey(&pb, &b, t0);
    T_EQ_INT(CB_STORE_CALL(S, passkey_put, &pa), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, passkey_put, &pb), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_delete, a.id), CB_OK);
    int64_t n = -1;
    T_EQ_INT(CB_STORE_CALL(S, passkey_get, pa.cred_id, pa.cred_id_len, &g), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, passkey_count, a.id, &n), CB_OK);
    T_EQ_INT((int)n, 0);
    T_EQ_INT(CB_STORE_CALL(S, passkey_get, pb.cred_id, pb.cred_id_len, &g), CB_OK);   // another account's stays
    // The credential id is free again for a new account.
    T_EQ_INT(CB_STORE_CALL(S, passkey_put, &pa), CB_OK);
}

// ---- THE ONE-ACCOUNT RULE (store.h user_create, cb_store one_account) -------------------------
//
// Over a store that starts empty: the first creation makes its account and every later one, by either op
// and racing or not, is CB_E_CLOSED with nothing written; the account's delete opens the store again; and a
// store whose product does not serve one person makes as many as it is asked.

// An account's row (made by nothing yet): its email "<tag><seq>@ca<run>.example".
static void one_row(cb_user_row *u, const char *tag) {
    memset(u, 0, sizeof *u);
    new_id(u->id);
    snprintf(u->email, sizeof u->email, "%s%u@ca%08x.example", tag, SEQ, RUN);
    snprintf(u->username, sizeof u->username, "%s%u", tag, SEQ);
    strcpy(u->password_hash, HASH0);
    u->created_at = now_ms();
}

static void one_ident(cb_identity_row *r, const cb_user_row *u) {
    memset(r, 0, sizeof *r);
    r->idp = 1;
    snprintf(r->subject, sizeof r->subject, "one.%08x.%u", RUN, ++SEQ);
    strcpy(r->user_id, u->id);
    r->created_at = r->updated_at = u->created_at;
}

// No account by u's email, nor any by r's identity: nothing of a refused creation was written.
static void nothing_of(const cb_user_row *u, const cb_identity_row *r) {
    cb_user_row got;
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, u->email, &got), CB_E_NOT_FOUND);
    T_EQ_INT(CB_STORE_CALL(S, user_get, u->id, &got), CB_E_NOT_FOUND);
    cb_identity_row ir;
    if (r) T_EQ_INT(CB_STORE_CALL(S, identity_get, r->idp, r->subject, &ir), CB_E_NOT_FOUND);
}

static void one_account_refuses_a_second(void) {
    S->one_account = true;
    cb_user_row a, b, c;
    cb_identity_row rc;
    one_row(&a, "owner");
    T_EQ_INT(CB_STORE_CALL(S, user_create, &a), CB_OK);
    // A second account by a password sign-up, and by a new identity: refused, nothing written.
    one_row(&b, "second");
    T_EQ_INT(CB_STORE_CALL(S, user_create, &b), CB_E_CLOSED);
    nothing_of(&b, NULL);
    one_row(&c, "apple");
    one_ident(&rc, &c);
    T_EQ_INT(CB_STORE_CALL(S, user_create_identity, &c, &rc), CB_E_CLOSED);
    nothing_of(&c, &rc);
    // The owner's account is as it was, and an identity linked to it is kept (a sign-in by it still finds it).
    cb_user_row got;
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, a.email, &got), CB_OK);
    T_EQ_STR(got.id, a.id);
    cb_identity_row ra, gr;
    one_ident(&ra, &a);
    T_EQ_INT(CB_STORE_CALL(S, identity_put, &ra, true), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, identity_get, ra.idp, ra.subject, &gr), CB_OK);
    T_EQ_STR(gr.user_id, a.id);
    // The account's delete opens the store again, here to an account made by an identity, which closes it in turn.
    T_EQ_INT(CB_STORE_CALL(S, user_delete, a.id), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_create_identity, &c, &rc), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_create, &b), CB_E_CLOSED);
    nothing_of(&b, NULL);
    T_EQ_INT(CB_STORE_CALL(S, user_delete, c.id), CB_OK);
}

// THE RACE: creations at once on an empty store; exactly one makes its account.
#define ONE_RACERS 8
#define ONE_ROUNDS 25
typedef struct {
    cb_user_row     u;
    cb_identity_row r;
    bool            by_identity;
    volatile int   *go;
    int             rc;
} one_racer;

static void *one_race_main(void *ud) {
    one_racer *t = ud;
    while (!__atomic_load_n(t->go, __ATOMIC_ACQUIRE)) {}
    t->rc = t->by_identity ? CB_STORE_CALL(S, user_create_identity, &t->u, &t->r) : CB_STORE_CALL(S, user_create, &t->u);
    return NULL;
}

static void one_account_race(void) {
    S->one_account = true;
    int lone_wins = 0;
    for (int round = 0; round < ONE_ROUNDS; round++) {
        volatile int go = 0;
        one_racer tk[ONE_RACERS];
        pthread_t th[ONE_RACERS];
        for (int i = 0; i < ONE_RACERS; i++) {
            memset(&tk[i], 0, sizeof tk[i]);
            one_row(&tk[i].u, "race");
            tk[i].by_identity = (i + round) % 2 == 1;   // both ops race, each round a different mix
            one_ident(&tk[i].r, &tk[i].u);
            tk[i].go = &go;
            T_EQ_INT(pthread_create(&th[i], NULL, one_race_main, &tk[i]), 0);
        }
        __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
        for (int i = 0; i < ONE_RACERS; i++) pthread_join(th[i], NULL);
        int made = 0, winner = -1;
        for (int i = 0; i < ONE_RACERS; i++) {
            if (tk[i].rc == CB_OK) { made++; winner = i; }
            else T_EQ_INT(tk[i].rc, CB_E_CLOSED);
        }
        T_EQ_INT(made, 1);
        lone_wins += made == 1;
        for (int i = 0; i < ONE_RACERS; i++)
            if (i != winner) nothing_of(&tk[i].u, tk[i].by_identity ? &tk[i].r : NULL);
        if (winner >= 0) T_EQ_INT(CB_STORE_CALL(S, user_delete, tk[winner].u.id), CB_OK);   // empty again for the next round
    }
    T_EQ_INT(lone_wins, ONE_ROUNDS);
}

// A store that held its account before its product served one person refuses the next creation all the same.
static void one_account_switched_on_over_an_account(void) {
    S->one_account = false;
    cb_user_row a, b;
    one_row(&a, "before");
    T_EQ_INT(CB_STORE_CALL(S, user_create, &a), CB_OK);
    S->one_account = true;
    one_row(&b, "after");
    T_EQ_INT(CB_STORE_CALL(S, user_create, &b), CB_E_CLOSED);
    nothing_of(&b, NULL);
    T_EQ_INT(CB_STORE_CALL(S, user_create, &b), CB_E_CLOSED);   // and again, now by the rule's own write
    T_EQ_INT(CB_STORE_CALL(S, user_delete, a.id), CB_OK);
}

// Without the rule, a second account (and a third by an identity) is made as ever.
static void one_account_unset_makes_a_second(void) {
    S->one_account = false;
    cb_user_row a, b, c;
    cb_identity_row rc;
    one_row(&a, "first");
    one_row(&b, "second");
    one_row(&c, "third");
    one_ident(&rc, &c);
    T_EQ_INT(CB_STORE_CALL(S, user_create, &a), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_create, &b), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_create_identity, &c, &rc), CB_OK);
    cb_user_row got;
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, b.email, &got), CB_OK);
    T_EQ_INT(CB_STORE_CALL(S, user_by_email, c.email, &got), CB_OK);
}

int ca_one_account_run(const cs_backend *b, int *checks) {
    RUN = ((unsigned)getpid() << 8) ^ (unsigned)SEQ ^ 0xc1000000u;
    S = b->open ? b->open(b->ud) : NULL;
    T_CHECK(S != NULL);
    if (S) {
        fprintf(stderr, "conformance/one-account: %s, run %08x\n", b->name, RUN);
        T_RUN(one_account_refuses_a_second);
        T_RUN(one_account_race);
        T_RUN(one_account_switched_on_over_an_account);
        T_RUN(one_account_unset_makes_a_second);
        cb_store_close(S);
        S = NULL;
    }
    if (checks) *checks = t_checks;
    fprintf(stderr, "conformance/one-account: %s, %d cases, %d checks, %d failed\n", b->name, t_tests, t_checks, t_failed);
    return t_failed;
}

int ca_passkey_run(const cs_backend *b, int *checks) {
    RUN = ((unsigned)getpid() << 8) ^ (unsigned)SEQ ^ 0xcb000000u;
    S = b->open ? b->open(b->ud) : NULL;
    T_CHECK(S != NULL);
    if (S) {
        fprintf(stderr, "conformance/passkey: %s, run %08x\n", b->name, RUN);
        T_RUN(passkey_add_and_find);
        T_RUN(passkey_counter_is_compare_and_set);
        T_RUN(passkey_challenge_is_taken_once);
        T_RUN(passkey_user_delete_removes_them);
        cb_store_close(S);
        S = NULL;
    }
    if (checks) *checks = t_checks;
    fprintf(stderr, "conformance/passkey: %s, %d cases, %d checks, %d failed\n", b->name, t_tests, t_checks, t_failed);
    return t_failed;
}

int ca_auth_run(const cs_backend *b, int *checks) {
    RUN = ((unsigned)getpid() << 8) ^ (unsigned)SEQ ^ 0xca000000u;
    S = b->open ? b->open(b->ud) : NULL;
    T_CHECK(S != NULL);
    if (S) {
        fprintf(stderr, "conformance/auth: %s, run %08x\n", b->name, RUN);
        T_RUN(refresh_is_taken_once);
        T_RUN(refresh_expiry);
        T_RUN(refresh_unspend_gives_the_first_take_back);
        T_RUN(refresh_double_take);
        T_RUN(generation_moves_in_the_same_write);
        T_RUN(delete_takes_its_own_and_only_its_own);
        T_RUN(import_rules);
        T_RUN(users_list_newest_first);
        T_RUN(signin_fails_clear);
        T_RUN(oauth_client_rows);
        T_RUN(oauth_code_rows);
        T_RUN(oauth_code_double_take);
        T_RUN(oauth_grant_rows);
        T_RUN(ready_answers);
        cb_store_close(S);
        S = NULL;
    }
    if (checks) *checks = t_checks;
    fprintf(stderr, "conformance/auth: %s, %d cases, %d checks, %d failed\n", b->name, t_tests, t_checks, t_failed);
    return t_failed;
}
