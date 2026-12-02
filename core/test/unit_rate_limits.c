// unit_rate_limits.c - the in-memory rate limits (rate_limits.h).
//   * a peek of a key never seen answers "allowed" and leaves no bucket behind: peeks (the console's
//     gate peeks on every request) must not use table slots or evict a bucket that holds a debt.
//   * the table's hash is keyed: keys an attacker picked to collide under the old unkeyed FNV hash
//     (all eight in the victim's slot) do not evict the victim's debt.
//   * a fixed key (cb_limits_set_key) makes the hash deterministic, and its construction is pinned.
//
// The key is process-global: chosen_collisions_do_not_evict first runs under the real key, drawn
// lazily on its first hash, and only then sets a fixed one, so it must stay before every test that
// sets a key (a key set earlier would turn its "real key" part into a fixed-key run). No test
// restores the drawn key.
#include "t.h"

#include "rate_limits.h"

#include "fnv.h"
#include "siphash.h"

#include <stdio.h>

// Exhaust one key, then peek far more fresh keys than the table has slots (4096): were each peek to
// insert a bucket, the exhausted key's (the oldest in its probe window) would be evicted, and
// evicted is forgiven. It must still be refused afterwards.
static void peeking_fresh_keys_evicts_nothing(void) {
    cb_limits_reset();
    const cb_limit_kind kind = CB_LIMIT_ADMIN_FAIL_IP;
    int64_t now = 1000000;
    int retry;
    for (int i = 0; i < cb_limit_rules[kind].burst; i++) T_CHECK(cb_limit_take(kind, "debtor", now, &retry));
    T_CHECK(!cb_limit_take(kind, "debtor", now, &retry));
    for (int i = 0; i < 50000; i++) {
        char key[32];
        snprintf(key, sizeof key, "fresh-%d", i);
        T_CHECK(cb_limit_peek(kind, key, now + 1 + i / 1000, &retry));
        T_EQ_INT(retry, 0);
    }
    T_CHECK(!cb_limit_take(kind, "debtor", now + 100, &retry));
    T_CHECK(retry > 0);
    // A peek of a key with a bucket still sees its tokens.
    T_CHECK(!cb_limit_peek(kind, "debtor", now + 100, &retry));
    cb_limits_reset();
}

#define SLOTS 4096   // rate_limits.c's table
#define PROBE 8

// The hash rate_limits.c had before it was keyed: FNV-1a of the kind and the key, never 0.
static uint64_t old_hash(cb_limit_kind kind, const char *key) {
    uint64_t h = fnv1a64_str(fnv1a64_step(FNV64_OFFSET, (uint64_t)(kind + 1)), key);
    return h ? h : 1;
}

// Whether a key's slot is inside the probe window that starts at the victim's slot.
static bool in_window(uint64_t hv, uint64_t hk) {
    return ((hk % SLOTS) + SLOTS - (hv % SLOTS)) % SLOTS < PROBE;
}

// n keys of the form "10.0.a.b" whose slot under h is the victim's.
static int find_colliding(uint64_t (*h)(cb_limit_kind, const char *), cb_limit_kind kind, const char *victim,
                          char keys[][32], int n) {
    int found = 0;
    const uint64_t want = h(kind, victim) % SLOTS;
    for (int a = 0; a < 256 && found < n; a++)
        for (int b = 0; b < 256 && found < n; b++) {
            char k[32];
            snprintf(k, sizeof k, "10.0.%d.%d", a, b);
            if (h(kind, k) % SLOTS == want) memcpy(keys[found++], k, sizeof k);
        }
    return found;
}

// The attack: exhaust the victim, take once with each attacker key a moment later (the victim is then
// the oldest in its window), and see whether the victim is still refused.
static bool victim_still_refused(cb_limit_kind kind, const char *victim, char keys[][32], int n) {
    cb_limits_reset();
    int64_t now = 1000000;
    int retry;
    for (int i = 0; i < cb_limit_rules[kind].burst; i++) T_CHECK(cb_limit_take(kind, victim, now, &retry));
    T_CHECK(!cb_limit_take(kind, victim, now, &retry));
    for (int i = 0; i < n; i++) cb_limit_take(kind, keys[i], now + 1, &retry);
    bool refused = !cb_limit_take(kind, victim, now + 1, &retry);
    cb_limits_reset();
    return refused;
}

static int keys_in_victims_window(cb_limit_kind kind, const char *victim, char keys[][32], int n) {
    int in = 0;
    for (int i = 0; i < n; i++) in += in_window(cb_limit_hash(kind, victim), cb_limit_hash(kind, keys[i]));
    return in;
}

static void chosen_collisions_do_not_evict(void) {
    const cb_limit_kind kind = CB_LIMIT_ADMIN_FAIL_IP;
    const char *victim = "victim";
    char keys[PROBE][32];
    T_EQ_INT(find_colliding(old_hash, kind, victim, keys, PROBE), PROBE);
    // They do collide under the old hash: all nine in one slot.
    for (int i = 0; i < PROBE; i++) T_CHECK(old_hash(kind, keys[i]) % SLOTS == old_hash(kind, victim) % SLOTS);

    // The real key, drawn on the first hash here.
    T_CHECK(keys_in_victims_window(kind, victim, keys, PROBE) < PROBE);
    T_CHECK(victim_still_refused(kind, victim, keys, PROBE));

    // A fixed key.
    static const unsigned char fixed[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    cb_limits_set_key(fixed);
    T_CHECK(keys_in_victims_window(kind, victim, keys, PROBE) < PROBE);
    T_CHECK(victim_still_refused(kind, victim, keys, PROBE));
}

static void fixed_key_is_deterministic(void) {
    static const unsigned char k1[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    static const unsigned char k2[16] = { 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    const char *keys[] = { "victim", "10.0.1.2", "2001:db8::/64", "a" };
    const int n = 4;
    uint64_t first[4];
    cb_limits_set_key(k1);
    for (int i = 0; i < n; i++) first[i] = cb_limit_hash(CB_LIMIT_SIGNIN_IP, keys[i]);
    cb_limits_reset();   // forgets the buckets, not the key
    for (int i = 0; i < n; i++) T_CHECK(cb_limit_hash(CB_LIMIT_SIGNIN_IP, keys[i]) == first[i]);
    // The construction: SipHash-2-4 of the text, the kind (+1) xored into k0, never 0.
    const uint64_t w0 = UINT64_C(0x0706050403020100), w1 = UINT64_C(0x0f0e0d0c0b0a0908);
    for (int i = 0; i < n; i++)
        for (int kind = 0; kind < CB_LIMIT_KINDS; kind++) {
            uint64_t want = siphash24(w0 ^ (uint64_t)(kind + 1), w1, keys[i], strlen(keys[i]));
            T_CHECK(cb_limit_hash((cb_limit_kind)kind, keys[i]) == (want ? want : 1));
        }
    // A different kind, the same text: a different hash.
    for (int i = 0; i < n; i++)
        for (int kind = 1; kind < CB_LIMIT_KINDS; kind++)
            T_CHECK(cb_limit_hash((cb_limit_kind)kind, keys[i]) != cb_limit_hash(CB_LIMIT_SIGNIN_IP, keys[i]));
    // A different key: different hashes; the first key again: the first hashes again.
    cb_limits_set_key(k2);
    for (int i = 0; i < n; i++) T_CHECK(cb_limit_hash(CB_LIMIT_SIGNIN_IP, keys[i]) != first[i]);
    cb_limits_set_key(k1);
    for (int i = 0; i < n; i++) T_CHECK(cb_limit_hash(CB_LIMIT_SIGNIN_IP, keys[i]) == first[i]);
}

int main(void) {
    T_RUN(peeking_fresh_keys_evicts_nothing);
    T_RUN(chosen_collisions_do_not_evict);   // before every test that sets a key: see the top
    T_RUN(fixed_key_is_deterministic);
    return T_DONE();
}
