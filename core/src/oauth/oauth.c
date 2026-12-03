// oauth.c - the OAuth authorization server's logic (oauth.h).
#include "oauth/oauth.h"

#include "auth/auth.h"
#include "b64/b64.h"
#include "hex/hex.h"
#include "num_parse.h"
#include "util/err.h"
#include "util/log.h"
#include "util/str.h"
#include "util/uuid.h"

#include <arpa/inet.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

// ---- the issuer and the resource -------------------------------------------------------------

bool cb_oauth_issuer(const cb_ctx *ctx, char *out, size_t cap) {
    if (cap) out[0] = 0;
    if (!ctx || !ctx->cfg || !cap) return false;
    size_t n = strlen(ctx->cfg->public_url);
    while (n && ctx->cfg->public_url[n - 1] == '/') n--;
    if (n == 0 || n >= cap) return false;
    memcpy(out, ctx->cfg->public_url, n);
    out[n] = 0;
    return true;
}

// The length of "scheme://authority" at the front of `issuer` (all of it when no path follows, or when it names no scheme).
static size_t origin_len(const char *issuer) {
    const char *auth = strstr(issuer, "://");
    auth = auth ? auth + 3 : issuer;
    return (size_t)(auth - issuer) + strcspn(auth, "/");
}

bool cb_oauth_issuer_path(const cb_ctx *ctx, char *out, size_t cap) {
    if (cap) out[0] = 0;
    char issuer[600];
    if (!cap || !cb_oauth_issuer(ctx, issuer, sizeof issuer)) return false;
    const char *path = issuer + origin_len(issuer);
    size_t n = strlen(path);
    if (n >= cap) return false;
    memcpy(out, path, n + 1);
    return true;
}

bool cb_oauth_endpoint_url(const cb_ctx *ctx, cb_oauth_endpoint ep, char *out, size_t cap) {
    static const char *const PATHS[] = {
        [CB_OAUTH_EP_AUTHORIZE] = "/authorize", [CB_OAUTH_EP_TOKEN] = "/token",
        [CB_OAUTH_EP_REGISTER] = "/register",   [CB_OAUTH_EP_REVOKE] = "/revoke",
        [CB_OAUTH_EP_PASSKEY_JS] = "/oauth/passkey.js",
    };
    if (cap) out[0] = 0;
    char issuer[600];
    if (!cap || (size_t)ep >= sizeof PATHS / sizeof PATHS[0] || !cb_oauth_issuer(ctx, issuer, sizeof issuer)) return false;
    int n = snprintf(out, cap, "%s%s", issuer, PATHS[ep]);
    if (n < 0 || (size_t)n >= cap) {
        out[0] = 0;
        return false;
    }
    return true;
}

bool cb_oauth_rp_id_is_address(const char *rp_id) {
    if (!rp_id || !rp_id[0]) return false;
    if (rp_id[0] == '[') return true;   // an IPv6 literal, as the issuer's authority writes it
    struct in_addr v4;
    return inet_pton(AF_INET, rp_id, &v4) == 1;
}

bool cb_oauth_passkey_rp(const cb_ctx *ctx, char *rp_id, size_t rp_cap, char *origin, size_t origin_cap) {
    if (rp_cap) rp_id[0] = 0;
    if (origin_cap) origin[0] = 0;
    char issuer[600];
    if (!rp_cap || !origin_cap || !cb_oauth_issuer(ctx, issuer, sizeof issuer)) return false;
    issuer[origin_len(issuer)] = 0;   // scheme://authority
    // The canonical form of the resource rules is an origin's serialization when there is no path.
    if (!cb_oauth_canonical_resource(issuer, origin, origin_cap)) return false;
    const char *host = strstr(origin, "://") + 3;
    size_t n = host[0] == '[' ? strcspn(host, "]") + 1 : strcspn(host, ":");
    if (n == 0 || n >= rp_cap) {
        origin[0] = 0;
        return false;
    }
    memcpy(rp_id, host, n);
    rp_id[n] = 0;
    return true;
}

bool cb_oauth_prm_url(const cb_ctx *ctx, char *out, size_t cap) {
    if (cap) out[0] = 0;
    char issuer[600];
    if (!cap || !cb_oauth_issuer(ctx, issuer, sizeof issuer)) return false;
    size_t o = origin_len(issuer);
    int n = snprintf(out, cap, "%.*s%s%s%s", (int)o, issuer, CB_OAUTH_WELL_KNOWN_PRM, issuer + o, ctx->cfg->oauth_resource_path);
    if (n < 0 || (size_t)n >= cap) {
        out[0] = 0;
        return false;
    }
    return true;
}

static char lc(char c) { return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c; }

bool cb_oauth_canonical_resource(const char *url, char *out, size_t cap) {
    if (cap) out[0] = 0;
    if (!url || !cap) return false;
    size_t scheme_n;
    if (strncasecmp(url, "https://", 8) == 0) scheme_n = 5;
    else if (strncasecmp(url, "http://", 7) == 0) scheme_n = 4;
    else return false;
    const char *auth = url + scheme_n + 3;
    for (const char *p = url; *p; p++)
        if ((unsigned char)*p <= 0x20 || (unsigned char)*p >= 0x7f || *p == '"' || *p == '\\' || *p == '#' || *p == '?')
            return false;
    size_t alen = strcspn(auth, "/");
    if (alen == 0 || memchr(auth, '@', alen)) return false;
    // host [: port]; an IPv6 literal's colons are inside its brackets
    const char *host_end = auth + alen, *colon = NULL;
    if (auth[0] == '[') {
        const char *rb = memchr(auth, ']', alen);
        if (!rb) return false;
        host_end = rb + 1;
        if (host_end < auth + alen) {
            if (*host_end != ':') return false;
            colon = host_end;
        }
    } else {
        colon = memchr(auth, ':', alen);
        if (colon) host_end = colon;
    }
    if (host_end == auth) return false;
    int64_t port = -1;
    if (colon) {
        if (!num_parse_i64(colon + 1, (size_t)(auth + alen - (colon + 1)), 1, 65535, &port)) return false;
        if ((scheme_n == 5 && port == 443) || (scheme_n == 4 && port == 80)) port = -1;
    }
    const char *path = auth + alen;
    size_t plen = strlen(path);
    while (plen && path[plen - 1] == '/') plen--;
    char tmp[1024];
    size_t n = 0;
    for (size_t i = 0; i < scheme_n; i++) tmp[n++] = lc(url[i]);
    if (n + 3 + (size_t)(host_end - auth) + 8 + plen + 1 > sizeof tmp) return false;
    memcpy(tmp + n, "://", 3);
    n += 3;
    for (const char *p = auth; p < host_end; p++) tmp[n++] = lc(*p);
    if (port >= 0) n += (size_t)snprintf(tmp + n, 8, ":%d", (int)port);
    memcpy(tmp + n, path, plen);
    n += plen;
    tmp[n] = 0;
    if (n >= cap) return false;
    memcpy(out, tmp, n + 1);
    return true;
}

bool cb_oauth_resource(const cb_ctx *ctx, char *out, size_t cap) {
    if (cap) out[0] = 0;
    char issuer[600], joined[1024];
    if (!cb_oauth_issuer(ctx, issuer, sizeof issuer)) return false;
    int n = snprintf(joined, sizeof joined, "%s%s", issuer, ctx->cfg->oauth_resource_path);
    if (n < 0 || (size_t)n >= sizeof joined) return false;
    return cb_oauth_canonical_resource(joined, out, cap);
}

bool cb_oauth_resource_matches(const cb_ctx *ctx, const char *presented) {
    if (!presented) return false;
    char want[1024];
    if (!cb_oauth_resource(ctx, want, sizeof want)) return false;
    // The scheme and host (and the port, which has no case) may differ in case; the rest is exact.
    const char *auth = strstr(want, "://") + 3;
    size_t head = (size_t)(auth - want) + strcspn(auth, "/");
    return strncasecmp(presented, want, head) == 0 && strcmp(presented + head, want + head) == 0;
}

// ---- scopes ------------------------------------------------------------------------------------

bool cb_oauth_scope_has_all(const char *have, const char *need) {
    if (!need) return true;
    if (!have) have = "";
    const char *p = need;
    while (*p) {
        while (*p == ' ') p++;
        size_t n = strcspn(p, " ");
        if (n == 0) break;
        bool found = false;
        for (const char *q = have; *q && !found;) {
            while (*q == ' ') q++;
            size_t m = strcspn(q, " ");
            if (m == n && memcmp(q, p, n) == 0) found = true;
            q += m;
        }
        if (!found) return false;
        p += n;
    }
    return true;
}

// ---- the signed form tokens ------------------------------------------------------------------

#define FORM_BODY  (1 + 8)                 // kind | expires
#define FORM_RAW   (FORM_BODY + 32)        // ... | MAC
static const char FORM_DOMAIN[] = "cbase oauth form v1";

void cb_oauth_form_bind(const char *client_id, const char *redirect_uri, const char *challenge, const char *resource,
                        const char *scope, const char *state, uint8_t out[32]) {
    cb_buf b;
    cb_buf_init(&b);
    const char *f[6] = { client_id, redirect_uri, challenge, resource, scope, state };
    for (int i = 0; i < 6; i++) {
        if (f[i]) cb_buf_puts(&b, f[i]);
        if (i < 5) cb_buf_putc(&b, '\n');
    }
    SHA256((const unsigned char *)b.p, b.len, out);
    cb_buf_free(&b);
}

// The MAC of (kind, expires, bind, user) under the derived key.
static bool form_mac(const cb_ctx *ctx, const uint8_t body[FORM_BODY], const uint8_t bind[32], const char *user_id, uint8_t mac[32]) {
    if (!ctx || !ctx->cfg || !ctx->cfg->jwt_secret[0]) return false;
    unsigned int n = 0;
    uint8_t key[32];
    if (!HMAC(EVP_sha256(), ctx->cfg->jwt_secret, (int)strlen(ctx->cfg->jwt_secret), (const unsigned char *)FORM_DOMAIN,
              sizeof FORM_DOMAIN - 1, key, &n) || n != 32)
        return false;
    uint8_t msg[FORM_BODY + 32 + 64];
    size_t ul = user_id ? strlen(user_id) : 0;
    if (ul > 64) { OPENSSL_cleanse(key, sizeof key); return false; }
    memcpy(msg, body, FORM_BODY);
    memcpy(msg + FORM_BODY, bind, 32);
    if (ul) memcpy(msg + FORM_BODY + 32, user_id, ul);
    bool ok = HMAC(EVP_sha256(), key, 32, msg, FORM_BODY + 32 + ul, mac, &n) && n == 32;
    OPENSSL_cleanse(key, sizeof key);
    return ok;
}

bool cb_oauth_form_token(const cb_ctx *ctx, cb_oauth_form_kind kind, const uint8_t bind[32], const char *user_id,
                         int64_t expires_s, char *out, size_t cap) {
    if (cap) out[0] = 0;
    if (kind != CB_OAUTH_FORM_LOGIN && kind != CB_OAUTH_FORM_CONSENT) return false;
    uint8_t raw[FORM_RAW];
    raw[0] = (uint8_t)kind;
    for (int i = 0; i < 8; i++) raw[1 + i] = (uint8_t)((uint64_t)expires_s >> (56 - 8 * i));
    if (!form_mac(ctx, raw, bind, user_id, raw + FORM_BODY)) return false;
    return cap && b64url_encode(raw, sizeof raw, out, cap) > 0;
}

bool cb_oauth_form_verify(const cb_ctx *ctx, cb_oauth_form_kind kind, const char *token, const uint8_t bind[32],
                          const char *user_id, int64_t now_s) {
    if (!token) return false;
    uint8_t raw[FORM_RAW + 3];
    // Exactly FORM_RAW bytes, and written the one way cb_oauth_form_token writes them (base64url, unpadded, the unused
    // bits of the last character zero): the decoder also reads the other alphabet and padding, which are other texts
    // of the same bytes, and no byte of a token may be changed without the MAC noticing.
    size_t tl = strlen(token);
    // (The count also keeps the re-encoding below from reading bytes the decoder never wrote: not a second spelling check.)
    if (b64_decode(token, tl, raw, sizeof raw) != FORM_RAW) return false;
    char again[64];
    if (b64url_encode(raw, FORM_RAW, again, sizeof again) != 55 || strcmp(again, token) != 0) return false;
    uint8_t mac[32];
    if (!form_mac(ctx, raw, bind, user_id, mac)) return false;
    // The MAC first and for every token alike, then what it says: nothing about a refusal depends on the secret's bytes.
    bool mac_ok = CRYPTO_memcmp(mac, raw + FORM_BODY, 32) == 0;
    int64_t expires = 0;
    for (int i = 0; i < 8; i++) expires = (int64_t)(((uint64_t)expires << 8) | raw[1 + i]);
    return mac_ok && raw[0] == (uint8_t)kind && now_s <= expires;
}

// ---- clients -----------------------------------------------------------------------------------

#define CLIENT_RAW 16
#define CLIENT_B64 22   // base64url of 16 bytes, unpadded
#define SECRET_RAW 32

bool cb_oauth_client_id_valid(const char *id) {
    if (!id || strlen(id) != 2 + CLIENT_B64 || id[0] != 'c' || id[1] != '_') return false;
    for (const char *p = id + 2; *p; p++)
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '-' || *p == '_'))
            return false;
    return true;
}

int cb_oauth_client_find(cb_ctx *ctx, const char *client_id, cb_oauth_client_row *out) {
    if (!ctx || !ctx->store) return CB_E_STATE;
    if (!cb_oauth_client_id_valid(client_id)) return CB_E_INVALID;
    return CB_STORE_CALL(ctx->store, oauth_client_get, client_id, cb_auth_now(), out);
}

void cb_oauth_sha256_hex(const char *s, char out[65]) {
    unsigned char d[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char *)s, strlen(s), d);
    hex_encode(d, sizeof d, out, 65);
}

int cb_oauth_register_client(cb_ctx *ctx, const cb_oauth_register_req *q, cb_oauth_registered *out) {
    memset(out, 0, sizeof *out);
    if (!ctx || !ctx->store) return CB_E_STATE;
    cb_oauth_client_row *r = &out->row;
    uint8_t raw[SECRET_RAW];
    cb_random_bytes(raw, CLIENT_RAW);
    r->client_id[0] = 'c';
    r->client_id[1] = '_';
    b64url_encode(raw, CLIENT_RAW, r->client_id + 2, sizeof r->client_id - 2);
    cb_strlcpy(r->name, q->client_name, sizeof r->name);
    for (int i = 0; i < q->n_redirect_uris && i < CB_OAUTH_REDIRECTS_MAX; i++)
        cb_strlcpy(r->redirect_uris[i], q->redirect_uris[i], sizeof r->redirect_uris[i]);
    r->n_redirects = q->n_redirect_uris;
    r->application_type = strcmp(q->application_type, "native") == 0 ? 1 : 0;
    r->auth_method = strcmp(q->token_endpoint_auth_method, "client_secret_post") == 0   ? 1
                     : strcmp(q->token_endpoint_auth_method, "client_secret_basic") == 0 ? 2
                                                                                         : 0;
    r->refresh_token = q->refresh_token;
    cb_strlcpy(r->scope, q->scope, sizeof r->scope);
    r->created_at = cb_auth_now();
    r->expires_at = r->created_at + CB_OAUTH_CLIENT_KEEP_MS;
    if (r->auth_method != 0) {
        cb_random_bytes(raw, SECRET_RAW);
        b64url_encode(raw, SECRET_RAW, out->secret, sizeof out->secret);
        cb_oauth_sha256_hex(out->secret, r->secret_hash);
    }
    OPENSSL_cleanse(raw, sizeof raw);
    int rc = CB_STORE_CALL(ctx->store, oauth_client_put, r);
    if (rc != CB_OK) {
        OPENSSL_cleanse(out, sizeof *out);
        return rc;
    }
    CB_INFO("oauth", "oauth register: client %s (%d redirect URIs)", r->client_id, r->n_redirects);
    return CB_OK;
}
