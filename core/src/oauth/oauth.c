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

#include <openssl/crypto.h>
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

static void sha256_hex(const char *s, char out[65]) {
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
        sha256_hex(out->secret, r->secret_hash);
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
