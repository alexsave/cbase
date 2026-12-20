// rate_limits.c - in-memory rate limits (rate_limits.h).
#include "rate_limits.h"

#include "cbase/provider.h"
#include "config.h"
#include "net/trusted_proxy.h"
#include "net/viewer_addr.h"

#include "util/err.h"
#include "util/log.h"
#include "util/str.h"
#include "util/uuid.h"

#include <arpa/inet.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include "siphash.h"

#define MIN_MS (60LL * 1000)

// The numbers. A person using the app is far below each one; a script is not.
cb_limit_rule cb_limit_rules[CB_LIMIT_KINDS] = {
    [CB_LIMIT_SIGNIN_IP]     = { "signin per address", 20, 5 * MIN_MS },
    [CB_LIMIT_SIGNIN_NAME]   = { "signin per account", 10, 5 * MIN_MS },
    [CB_LIMIT_SIGNUP_IP]     = { "signup per address", 5, 60 * MIN_MS },
    [CB_LIMIT_SIGNUP_ALL]    = { "signup per container", 60, 60 * MIN_MS },
    [CB_LIMIT_REFRESH_IP]    = { "refresh per address", 60, 5 * MIN_MS },
    [CB_LIMIT_PASSWORD_USER] = { "password change per account", 5, 60 * MIN_MS },
    [CB_LIMIT_CREATE_USER]   = { "create per account", 20, 10 * MIN_MS },
    [CB_LIMIT_CHAT_USER]     = { "chat per account", 30, MIN_MS },
    [CB_LIMIT_BUMP_USER]     = { "bump per account", 30, MIN_MS },
    [CB_LIMIT_ID_MISS_IP]    = { "id miss per address", 30, 5 * MIN_MS },
    [CB_LIMIT_ADMIN_FAIL_IP] = { "wrong admin token per address", 10, 60 * MIN_MS },
    [CB_LIMIT_REGISTER_IP]   = { "oauth client registration per address", 20, 60 * MIN_MS },
    [CB_LIMIT_AUTHORIZE_IP]  = { "oauth login per address", 20, 5 * MIN_MS },
    [CB_LIMIT_TOKEN_IP]      = { "oauth token per address", 120, 5 * MIN_MS },
    [CB_LIMIT_RECOVER_IP]    = { "account recovery per address", 5, 60 * MIN_MS },
};

// An open-addressed table of buckets. A key's slot is found within PROBE
// slots of its hash; when all of them hold other keys, the one heard from
// longest ago is replaced (a bucket evicted is a bucket forgiven: best
// effort, and memory stays fixed at SLOTS buckets whatever arrives).
//
// The hash is keyed (SipHash-2-4 under a secret drawn once per process), because the keys are what a
// client chooses: addresses and account ids. With a hash the attacker can compute, it picks keys whose
// slots fall in a victim's probe window, takes once with each, and the victim's bucket (its debt: a
// brute-force signin limit, the wrong admin token limit) is evicted and forgiven. Without the key it
// cannot choose where a key lands, so evicting a chosen bucket takes flooding the whole table.
#define SLOTS 4096
#define PROBE 8

typedef struct {
    uint64_t h;          // 0: empty
    double   tokens;
    int64_t  last_ms;
} bucket;

static bucket g_b[SLOTS];
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

// The hash key: 16 bytes, drawn once per process from cb_random_bytes (util/uuid.h), the process's one
// random source, which a fuzz build replaces and so makes deterministic. LIMIT_KEY is the one line that
// fixes it to a constant (`#define LIMIT_KEY(k) memset((k), 7, sizeof(k))`). Never the clock or an address.
#define LIMIT_KEY(k) cb_random_bytes((k), sizeof(k))
static uint64_t g_k0, g_k1;
static pthread_once_t g_key_once = PTHREAD_ONCE_INIT;

static void key_words(const unsigned char key[16]) {
    g_k0 = g_k1 = 0;
    for (int i = 7; i >= 0; i--) {
        g_k0 = (g_k0 << 8) | key[i];
        g_k1 = (g_k1 << 8) | key[8 + i];
    }
}

static void key_draw(void) {
    unsigned char key[16];
    LIMIT_KEY(key);
    key_words(key);
}

void cb_limits_set_key(const unsigned char key[16]) {
    pthread_once(&g_key_once, key_draw);   // spent, so a later lazy draw cannot overwrite this key
    pthread_mutex_lock(&g_mu);
    key_words(key);
    pthread_mutex_unlock(&g_mu);
}

// SipHash-2-4 of the key under the process key, the kind in the key (each kind is its own PRF: no
// buffer, and the same text under two kinds does not collide); never 0 (0 marks an empty slot).
uint64_t cb_limit_hash(cb_limit_kind kind, const char *key) {
    pthread_once(&g_key_once, key_draw);
    pthread_mutex_lock(&g_mu);
    const uint64_t k0 = g_k0, k1 = g_k1;
    pthread_mutex_unlock(&g_mu);
    uint64_t h = siphash24(k0 ^ (uint64_t)(kind + 1), k1, key, strlen(key));
    return h ? h : 1;
}

// The app's limits (cb_app_limit): kind CB_LIMIT_KINDS + i is the app's limit i. Written at boot under
// g_mu, copied out under it, so a test that installs another table is safe.
static cb_app_limit g_app[CB_APP_LIMITS_MAX];
static int g_n_app;

static bool take_or_peek(cb_limit_kind kind, const char *key, int64_t now_ms, int *retry_s, bool take);

_Static_assert(CB_CONFIG_LIMITS == CB_LIMIT_ADMIN_FAIL_IP, "config.h: one CBASE_LIMIT_ setting per rule before the admin one");

void cb_limits_configure(const cb_config *cfg) {
    for (int i = 0; i < CB_CONFIG_LIMITS; i++)
        if (cfg->limit_burst[i] > 0) cb_limit_rules[i].burst = cfg->limit_burst[i];
    cb_limit_set_admin_fail_burst(cfg->admin_fail_limit);
    cb_limit_set_register_burst(cfg->oauth_register_burst);
}

void cb_limit_set_admin_fail_burst(int burst) {
    if (burst > 0) cb_limit_rules[CB_LIMIT_ADMIN_FAIL_IP].burst = burst;
}

void cb_limit_set_register_burst(int burst) {
    if (burst > 0) cb_limit_rules[CB_LIMIT_REGISTER_IP].burst = burst;
}

// The platform's own kinds only: an app's limit is reached through cb_app_limit_take, never by a kind
// number a caller computed.
bool cb_limit_take(cb_limit_kind kind, const char *key, int64_t now_ms, int *retry_s) {
    if (kind >= CB_LIMIT_KINDS) { if (retry_s) *retry_s = 0; return true; }
    return take_or_peek(kind, key, now_ms, retry_s, true);
}

bool cb_limit_peek(cb_limit_kind kind, const char *key, int64_t now_ms, int *retry_s) {
    if (kind >= CB_LIMIT_KINDS) { if (retry_s) *retry_s = 0; return true; }
    return take_or_peek(kind, key, now_ms, retry_s, false);
}

// The rule of platform kind or app kind `kind`, copied out; false for a kind that is neither.
static bool rule_of(int kind, cb_limit_rule *out) {
    if (kind < 0) return false;
    if (kind < CB_LIMIT_KINDS) {
        *out = cb_limit_rules[kind];
        return true;
    }
    bool found = false;
    pthread_mutex_lock(&g_mu);
    if (kind - CB_LIMIT_KINDS < g_n_app) {
        const cb_app_limit *a = &g_app[kind - CB_LIMIT_KINDS];
        *out = (cb_limit_rule){ a->name, a->burst, a->window_ms };
        found = true;
    }
    pthread_mutex_unlock(&g_mu);
    return found;
}

static bool take_or_peek(cb_limit_kind kind, const char *key, int64_t now_ms, int *retry_s, bool take) {
    if (retry_s) *retry_s = 0;
    if (!key || !key[0]) return true;
    cb_limit_rule rule;
    if (!rule_of((int)kind, &rule)) return true;
    const cb_limit_rule *r = &rule;
    const double rate = (double)r->burst / (double)r->window_ms;   // tokens per ms
    uint64_t h = cb_limit_hash(kind, key);
    pthread_mutex_lock(&g_mu);
    bucket *b = NULL, *empty = NULL, *oldest = NULL;
    for (int i = 0; i < PROBE && !b; i++) {
        bucket *c = &g_b[(h + (uint64_t)i) % SLOTS];
        if (c->h == h) b = c;
        else if (c->h == 0) { if (!empty) empty = c; }
        else if (!oldest || c->last_ms < oldest->last_ms) oldest = c;
    }
    if (!b) {
        // A peek of a key with no bucket answers what a fresh full one would (allowed) and keeps no
        // slot: the console gate peeks on every request, and an inserted bucket would use a slot and
        // could evict another key's bucket (the eviction policy above is about takes).
        if (!take) {
            pthread_mutex_unlock(&g_mu);
            return true;
        }
        b = empty ? empty : oldest;
        b->h = h;
        b->tokens = r->burst;
        b->last_ms = now_ms;
    }
    if (now_ms > b->last_ms) {
        b->tokens += (double)(now_ms - b->last_ms) * rate;
        if (b->tokens > r->burst) b->tokens = r->burst;
        b->last_ms = now_ms;
    }
    bool ok = b->tokens >= 1.0;
    if (ok && take) b->tokens -= 1.0;
    if (!ok && retry_s) *retry_s = (int)((1.0 - b->tokens) / rate / 1000.0) + 1;
    pthread_mutex_unlock(&g_mu);
    return ok;
}

// ---- the app's limits -----------------------------------------------------------------------------

#define APP_LIMIT_NAME 32
#define APP_LIMIT_WINDOW_MIN_MS 1000
#define APP_LIMIT_WINDOW_MAX_MS (24LL * 60 * 60 * 1000)

static int bad_entry(char *err, size_t cap, int i, const cb_app_limit *d, const char *why) {
    snprintf(err, cap, "the app's limits table: entry %d (\"%s\"): %s", i, d->name ? d->name : "", why);
    return CB_E_INVALID;
}

int cb_app_limits_set(const cb_app_limit *defs, int n, char *err, size_t cap) {
    if (n < 0 || (n > 0 && !defs)) {
        snprintf(err, cap, "the app's limits table: %d entries and no table", n);
        return CB_E_INVALID;
    }
    if (n > CB_APP_LIMITS_MAX) {
        snprintf(err, cap, "the app's limits table: %d entries, at most %d", n, CB_APP_LIMITS_MAX);
        return CB_E_INVALID;
    }
    for (int i = 0; i < n; i++) {
        const cb_app_limit *d = &defs[i];
        const char *name = d->name ? d->name : "";
        size_t len = strlen(name);
        if (len == 0) return bad_entry(err, cap, i, d, "the name is empty");
        if (len > APP_LIMIT_NAME) return bad_entry(err, cap, i, d, "the name is longer than 32 characters");
        for (size_t k = 0; k < len; k++) {
            char c = name[k];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
                return bad_entry(err, cap, i, d, "the name has a character outside a-z, 0-9 and _");
        }
        for (int j = 0; j < i; j++)
            if (strcmp(defs[j].name, name) == 0) return bad_entry(err, cap, i, d, "the name is used by an earlier entry");
        if (d->burst < 1) return bad_entry(err, cap, i, d, "the burst is below 1");
        if (d->window_ms < APP_LIMIT_WINDOW_MIN_MS || d->window_ms > APP_LIMIT_WINDOW_MAX_MS)
            return bad_entry(err, cap, i, d, "the window is outside 1000 to 86400000 ms");
    }
    pthread_mutex_lock(&g_mu);
    memset(g_app, 0, sizeof g_app);
    if (n > 0) memcpy(g_app, defs, (size_t)n * sizeof defs[0]);
    g_n_app = n;
    pthread_mutex_unlock(&g_mu);
    return CB_OK;
}

bool cb_app_limit_at(int limit, const char *key, int64_t now_ms, int *retry_s, bool take) {
    pthread_mutex_lock(&g_mu);
    const int n = g_n_app;
    pthread_mutex_unlock(&g_mu);
    if (limit < 0 || limit >= n) {
        static atomic_flag logged = ATOMIC_FLAG_INIT;
        if (!atomic_flag_test_and_set(&logged)) CB_ERROR("limits", "app limit index %d is outside its table of %d: refused", limit, n);
        if (retry_s) *retry_s = 1;
        return false;
    }
    return take_or_peek((cb_limit_kind)(CB_LIMIT_KINDS + limit), key, now_ms, retry_s, take);
}

void cb_limits_reset(void) {
    pthread_mutex_lock(&g_mu);
    memset(g_b, 0, sizeof g_b);
    pthread_mutex_unlock(&g_mu);
}

// "1.2.3.4" -> itself; "2001:db8::1" -> the /64 "2001:db8::/64". Text that does
// not parse is kept as it came (still a key: whoever sent it keeps sending the
// same text). The input is a socket peer or an address cb_viewer_addr_parse has
// already accepted, never a raw header.
static bool canonical(const char *host, char *out, size_t cap) {
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, host, &v4) == 1) return inet_ntop(AF_INET, &v4, out, (socklen_t)cap) != NULL;
    if (inet_pton(AF_INET6, host, &v6) != 1) return false;
    memset(v6.s6_addr + 8, 0, 8);
    char t[INET6_ADDRSTRLEN];
    if (!inet_ntop(AF_INET6, &v6, t, sizeof t)) return false;
    snprintf(out, cap, "%s/64", t);
    return true;
}

// "[v6]:port" -> "v6", "v4:port" -> "v4", "v6:port" -> "v6" (the last colon splits it), in place. Text with
// no port is not passed here: the caller tries the whole text first.
static void strip_port(char *host) {
    if (*host == '[') {                            // [v6]:port
        memmove(host, host + 1, strlen(host));
        char *close = strchr(host, ']');
        if (close) *close = 0;
    } else {
        char *colon = strrchr(host, ':');          // v4:port, or v6:port
        if (colon) *colon = 0;
    }
}

static void address_key(const char *in, char *out, size_t cap) {
    char a[128];
    if (cb_strlcpy(a, in, sizeof a) >= sizeof a) { cb_strlcpy(out, in, cap); return; }
    if (canonical(a, out, cap)) return;            // no port
    strip_port(a);
    if (!canonical(a, out, cap)) cb_strlcpy(out, in, cap);
}

// The socket peer as a bare address, for the trusted proxy list: the bare text the server writes, or
// the strict "ip:port" (net/viewer_addr.h) a test may give. false when it is neither.
static bool peer_host(const char *peer, char *host, size_t cap) {
    struct in_addr v4;
    struct in6_addr v6;
    if (cb_strlcpy(host, peer, cap) >= cap) return false;
    if (inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1) return true;
    return cb_viewer_addr_parse(peer, host, cap);
}

// Every line of header `name`, joined with ", " (RFC 9110: repeated lines are one list), so a client's
// first line cannot hide the trusted proxy's later one. NULL when there is none or it does not fit.
static const char *joined_header(const cb_http_req *req, const char *name, char *buf, size_t cap) {
    size_t n = 0;
    bool any = false;
    for (int i = 0; i < req->n_headers; i++) {
        if (strcasecmp(req->headers[i].name, name) != 0) continue;
        const char *v = req->headers[i].value;
        size_t vn = strlen(v);
        if (n + (any ? 2 : 0) + vn + 1 > cap) return NULL;
        if (any) { buf[n++] = ','; buf[n++] = ' '; }
        memcpy(buf + n, v, vn);
        n += vn;
        any = true;
    }
    if (!any) return NULL;
    buf[n] = 0;
    return buf;
}

void cb_viewer_key(const cb_ctx *ctx, const cb_http_req *req, char *out, size_t cap) {
    if (cap) out[0] = 0;
    // The address CloudFront vouches for, if this request came through it: the
    // provider names the header (Lambda: everything arrives through the edge), or,
    // under the process ingress, the request must carry the origin secret (with
    // no secret set anyone can send the header). Either way the one strict
    // parser reads it (net/viewer_addr.h), so a header that is not "ip:port" is
    // no key and the socket's peer stands. Forwarded and X-Forwarded-For are read
    // only from a configured trusted proxy (below), never from any other peer.
    const char *h = NULL;
    if (ctx->prov && ctx->prov->viewer_header) h = cb_http_header_get(req, ctx->prov->viewer_header);
    else if (ctx->cfg && ctx->cfg->origin_secret[0] &&
             cb_config_origin_proven(ctx->cfg, cb_http_header_get(req, CB_ORIGIN_HEADER)))
        h = cb_http_header_get(req, CB_VIEWER_HEADER);
    char ip[64];
    if (h && cb_viewer_addr_parse(h, ip, sizeof ip)) {
        address_key(ip, out, cap);
        return;
    }
    const char *v = req->peer;
    // Behind a proxy the operator runs (config.h CBASE_TRUSTED_PROXIES): when the socket's peer is in
    // the list, the Forwarded or X-Forwarded-For chain it sent names the client (net/trusted_proxy.h).
    // A peer not in the list, or an empty list, never has either header read.
    if (v && *v && ctx->cfg && ctx->cfg->trusted_proxies.n > 0) {
        char host[64], fwd[2048], xff[2048], client[64];
        if (peer_host(v, host, sizeof host) && cb_proxy_list_has(&ctx->cfg->trusted_proxies, host) &&
            cb_forwarded_client(joined_header(req, "Forwarded", fwd, sizeof fwd), joined_header(req, "X-Forwarded-For", xff, sizeof xff),
                                &ctx->cfg->trusted_proxies, client, sizeof client)) {
            address_key(client, out, cap);
            return;
        }
    }
    if (v && *v) address_key(v, out, cap);
}
