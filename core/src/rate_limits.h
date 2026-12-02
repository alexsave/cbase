// rate_limits.h - the platform's rate limits on the requests that cost something: guessing a
// password, making an account, refreshing a session, an app's costly writes
// (creating, messaging, waking: security findings H1, M7, M8), and asking after ids
// that name nothing.
//
// Held in memory, per process: under Lambda that is per warm container, so a
// caller spread over several containers gets each one's allowance. That is
// best effort on purpose (it costs no request and no write); the reserved
// concurrency (providers/aws/ops/cbase.yaml) bounds the containers, and the one attack that
// must be stopped across containers, guessing one account's password, is
// also counted in the table (auth.h CB_AUTH_FAIL_*).
//
// Each limit is a token bucket: `burst` requests at once, refilled evenly over
// `window_ms`. A key is a viewer address (cb_viewer_key) or an account id.
// An empty key is not limited: a request with no address is one the tests
// made in-process (Lambda always names the viewer).
#ifndef CB_LIMITS_H
#define CB_LIMITS_H

#include "ctx.h"
#include "net/http.h"

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    CB_LIMIT_SIGNIN_IP,      // sign-in attempts from one address
    CB_LIMIT_SIGNIN_NAME,    // sign-in attempts at one account (the table's counter is the durable one)
    CB_LIMIT_SIGNUP_IP,      // accounts made from one address
    CB_LIMIT_SIGNUP_ALL,     // accounts made through this container, whoever asks (key "*"): sign-up's cost, bounded
    CB_LIMIT_REFRESH_IP,     // refreshes from one address
    CB_LIMIT_PASSWORD_USER,  // password changes by one account (two bcrypts each)
    CB_LIMIT_CREATE_USER,    // an app's creations by one account
    CB_LIMIT_CHAT_USER,      // chat messages by one account
    CB_LIMIT_BUMP_USER,      // an app's wake-ups (a job started on a request) by one account
    CB_LIMIT_ID_MISS_IP,     // lookups by id from one address that named nothing: taken on a miss only (the product
                             // says which lookups count and peeks before the ones a limited address may not make)
    CB_LIMIT_ADMIN_FAIL_IP,  // wrong console tokens from one address (finding L7): taken on a failure only
    // Past the admin one, so the settable kinds above stay the first CB_CONFIG_LIMITS (config.h): this
    // one's burst is CBASE_OAUTH_REGISTER_BURST, set by cb_limit_set_register_burst.
    CB_LIMIT_REGISTER_IP,    // OAuth client registrations from one address (oauth/oauth_http.h POST /register)
    CB_LIMIT_AUTHORIZE_IP,   // OAuth login attempts (POST /authorize) from one address
    CB_LIMIT_TOKEN_IP,       // OAuth token endpoint calls (POST /token, /revoke) from one address
    CB_LIMIT_KINDS
} cb_limit_kind;

typedef struct {
    const char *name;
    int         burst;
    int64_t     window_ms;
} cb_limit_rule;

// Read anywhere; written only by the setter below, once, at boot.
extern cb_limit_rule cb_limit_rules[CB_LIMIT_KINDS];
// The burst a deploy sets (config.h CBASE_ADMIN_FAIL_LIMIT): the wrong
// console tokens an address may send in the rule's window. Set at boot.
void cb_limit_set_admin_fail_burst(int burst);
// The one burst the OAuth server sets (config.h CBASE_OAUTH_REGISTER_BURST): the client registrations
// an address may make in the rule's window (an hour). Set at boot.
void cb_limit_set_register_burst(int burst);
// Every burst the configuration sets (CBASE_LIMIT_*, CBASE_ADMIN_FAIL_LIMIT, CBASE_OAUTH_REGISTER_BURST):
// the rules keep their defaults where it gives none. Once, at boot.
void cb_limits_configure(const cb_config *cfg);

// Takes one from `key`'s bucket of `kind` at now_ms: true when allowed. When
// refused, *retry_s (if given) is the whole seconds until one is back.
bool cb_limit_take(cb_limit_kind kind, const char *key, int64_t now_ms, int *retry_s);
// Whether `key`'s bucket of `kind` has one to give at now_ms, taking none:
// for a limit counted on failures only (CB_LIMIT_ADMIN_FAIL_IP,
// CB_LIMIT_ID_MISS_IP), checked before the attempt and taken after a failed
// one. When it has none, *retry_s (if given) is as cb_limit_take's.
bool cb_limit_peek(cb_limit_kind kind, const char *key, int64_t now_ms, int *retry_s);
// Forgets every bucket (the tests, between cases). The hash key stays.
void cb_limits_reset(void);

// Tests only. The table's hash is keyed with a secret drawn once per process (rate_limits.c), so a
// client cannot choose keys that land in one probe window and evict a bucket. Replaces the key (16
// bytes) and ends the lazy draw, so a later first hash cannot overwrite it; and the hash that take and
// peek use, for a test to pin.
void cb_limits_set_key(const unsigned char key[16]);
uint64_t cb_limit_hash(cb_limit_kind kind, const char *key);

// The viewer's address as a limit key, into out ("" when unknown). Under
// Lambda it is CloudFront's CloudFront-Viewer-Address (the request came
// through the edge: config.h CBASE_ORIGIN_SECRET), without its port; under
// serve, the socket's peer, except behind CloudFront: with CBASE_ORIGIN_SECRET
// set and the request carrying it, the same header. Both read it through the
// one strict parser (net/viewer_addr.h); a malformed one falls back to the peer. Behind a proxy the
// operator runs (config.h CBASE_TRUSTED_PROXIES, default none) the Forwarded or X-Forwarded-For chain of
// a request whose socket peer is in that list names the viewer instead: the right-most entry that is not
// itself a trusted proxy (net/trusted_proxy.h); from any other peer both headers are ignored, and a chain
// that does not parse leaves the peer. An IPv6 address is cut to its /64, the block one
// subscriber holds, so one viewer cannot walk the addresses of its block.
void cb_viewer_key(const cb_ctx *ctx, const cb_http_req *req, char *out, size_t cap);

#endif
