// unit_oauth.c - the OAuth server's logic with no HTTP (oauth/oauth.h): the issuer and the resource
// derived from the configuration, the RFC 8707 canonical form and the one spelling variant accepted,
// the scope rule, and a registered client (its id, its secret kept only as a hash, its retention).
#include "t.h"

#include "auth/auth.h"
#include "b64/b64.h"
#include "config.h"
#include "ctx.h"
#include "hex/hex.h"
#include "lib_auth_fakestore.h"
#include "oauth/oauth.h"
#include "util/err.h"
#include "util/clock.h"
#include "util/log.h"
#include "util/str.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <string.h>

static cb_config g_cfg;
static cb_ctx    g_ctx;
static int64_t   g_now = 1800000000000LL;
static int64_t   fake_now(void) { return g_now; }

static void setup(const char *public_url, const char *path) {
    memset(&g_cfg, 0, sizeof g_cfg);
    cb_strlcpy(g_cfg.public_url, public_url, sizeof g_cfg.public_url);
    cb_strlcpy(g_cfg.oauth_resource_path, path, sizeof g_cfg.oauth_resource_path);
    memset(&g_ctx, 0, sizeof g_ctx);
    g_ctx.cfg = &g_cfg;
}

static void issuer_drops_trailing_slashes(void) {
    char b[600];
    setup("https://api.example/", "/mcp");
    T_CHECK(cb_oauth_issuer(&g_ctx, b, sizeof b));
    T_EQ_STR(b, "https://api.example");
    setup("https://api.example///", "/mcp");
    T_CHECK(cb_oauth_issuer(&g_ctx, b, sizeof b));
    T_EQ_STR(b, "https://api.example");
    setup("https://api.example/base", "/mcp");   // a path stays: only trailing slashes go
    T_CHECK(cb_oauth_issuer(&g_ctx, b, sizeof b));
    T_EQ_STR(b, "https://api.example/base");
    setup("https://api.example", "/mcp");
    T_CHECK(cb_oauth_issuer(&g_ctx, b, sizeof b));
    T_EQ_STR(b, "https://api.example");
    setup("", "/mcp");
    T_CHECK(!cb_oauth_issuer(&g_ctx, b, sizeof b));
    T_EQ_STR(b, "");
    setup("///", "/mcp");
    T_CHECK(!cb_oauth_issuer(&g_ctx, b, sizeof b));
    setup("https://api.example", "/mcp");
    T_CHECK(!cb_oauth_issuer(&g_ctx, b, 19));   // 19 bytes and the NUL do not fit
}

static void issuer_path_of(const char *public_url, const char *want) {
    char b[300];
    setup(public_url, "/mcp");
    T_CHECK(cb_oauth_issuer_path(&g_ctx, b, sizeof b));
    T_EQ_STR(b, want);
}

static void issuer_path_is_what_follows_the_authority(void) {
    issuer_path_of("https://api.example", "");
    issuer_path_of("https://api.example/", "");
    issuer_path_of("https://api.example:8443", "");
    issuer_path_of("https://api.example/openloops", "/openloops");
    issuer_path_of("https://api.example/openloops/", "/openloops");
    issuer_path_of("https://api.example:8443/a/b", "/a/b");
    issuer_path_of("https://[::1]:8443/a", "/a");
    char b[300];
    setup("", "/mcp");
    T_CHECK(!cb_oauth_issuer_path(&g_ctx, b, sizeof b));
    setup("https://api.example/openloops", "/mcp");
    T_CHECK(!cb_oauth_issuer_path(&g_ctx, b, 10));   // "/openloops" and the NUL do not fit in 10
    T_CHECK(cb_oauth_issuer_path(&g_ctx, b, 11));
}

static void endpoint_urls_are_the_issuer_and_the_path(void) {
    char b[300];
    static const struct { const char *public_url; const char *base; } CASES[] = {
        { "https://api.example", "https://api.example" },
        { "https://api.example/", "https://api.example" },
        { "https://API.example:443/", "https://API.example:443" },   // the configuration, as given
        { "https://api.example/openloops", "https://api.example/openloops" },
        { "https://api.example/openloops/", "https://api.example/openloops" },
    };
    static const struct { cb_oauth_endpoint ep; const char *path; } EPS[] = {
        { CB_OAUTH_EP_AUTHORIZE, "/authorize" }, { CB_OAUTH_EP_TOKEN, "/token" },
        { CB_OAUTH_EP_REGISTER, "/register" },   { CB_OAUTH_EP_REVOKE, "/revoke" },
    };
    for (size_t i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        setup(CASES[i].public_url, "/mcp");
        for (size_t k = 0; k < sizeof EPS / sizeof EPS[0]; k++) {
            char want[300];
            snprintf(want, sizeof want, "%s%s", CASES[i].base, EPS[k].path);
            T_CHECK(cb_oauth_endpoint_url(&g_ctx, EPS[k].ep, b, sizeof b));
            T_EQ_STR(b, want);
        }
    }
    setup("https://api.example/openloops", "/mcp");
    T_CHECK(!cb_oauth_endpoint_url(&g_ctx, CB_OAUTH_EP_AUTHORIZE, b, 39)); // 39 characters and the NUL: 39 is one short
    T_EQ_STR(b, "");
    T_CHECK(cb_oauth_endpoint_url(&g_ctx, CB_OAUTH_EP_AUTHORIZE, b, 40));
    T_CHECK(!cb_oauth_endpoint_url(&g_ctx, (cb_oauth_endpoint)99, b, sizeof b));
    setup("", "/mcp");
    T_CHECK(!cb_oauth_endpoint_url(&g_ctx, CB_OAUTH_EP_TOKEN, b, sizeof b));
    T_EQ_STR(b, "");
}

// With no issuer path the metadata URL is, byte for byte, what it was before issuers could carry one:
// issuer + "/.well-known/oauth-protected-resource" + the resource path as configured.
static void prm_url_without_an_issuer_path_is_unchanged(void) {
    static const struct { const char *public_url, *path, *want; } SAME[] = {
        { "https://api.example", "/mcp", "https://api.example/.well-known/oauth-protected-resource/mcp" },
        { "https://api.example/", "/mcp", "https://api.example/.well-known/oauth-protected-resource/mcp" },
        { "https://API.example:443///", "/api/mcp/", "https://API.example:443/.well-known/oauth-protected-resource/api/mcp/" },
        { "http://127.0.0.1:8642", "/mcp", "http://127.0.0.1:8642/.well-known/oauth-protected-resource/mcp" },
        { "https://[::1]:8443", "/x", "https://[::1]:8443/.well-known/oauth-protected-resource/x" },
    };
    char b[600], old[700], issuer[600];   // old: the issuer, the 37-byte segment and a resource path
    for (size_t i = 0; i < sizeof SAME / sizeof SAME[0]; i++) {
        setup(SAME[i].public_url, SAME[i].path);
        T_CHECK(cb_oauth_prm_url(&g_ctx, b, sizeof b));
        T_EQ_STR(b, SAME[i].want);
        T_CHECK(cb_oauth_issuer(&g_ctx, issuer, sizeof issuer));
        snprintf(old, sizeof old, "%s/.well-known/oauth-protected-resource%s", issuer, SAME[i].path);   // the old formula
        T_EQ_STR(b, old);
    }
}

// With one, RFC 9728 section 3.1: the well-known segment goes between the host and the path.
static void prm_url_inserts_the_well_known_segment_after_the_authority(void) {
    char b[600];
    setup("https://api.example/openloops", "/mcp");
    T_CHECK(cb_oauth_prm_url(&g_ctx, b, sizeof b));
    T_EQ_STR(b, "https://api.example/.well-known/oauth-protected-resource/openloops/mcp");
    setup("https://api.example:8443/a/b/", "/api/mcp");
    T_CHECK(cb_oauth_prm_url(&g_ctx, b, sizeof b));
    T_EQ_STR(b, "https://api.example:8443/.well-known/oauth-protected-resource/a/b/api/mcp");
    setup("", "/mcp");
    T_CHECK(!cb_oauth_prm_url(&g_ctx, b, sizeof b));
    T_EQ_STR(b, "");
    setup("https://api.example/openloops", "/mcp");
    T_CHECK(!cb_oauth_prm_url(&g_ctx, b, 10));
    T_EQ_STR(b, "");
}

static void canon(const char *in, const char *want) {
    char b[300];
    bool ok = cb_oauth_canonical_resource(in, b, sizeof b);
    if (want) {
        T_CHECK(ok);
        T_EQ_STR(b, want);
    } else {
        T_CHECK(!ok);
        T_EQ_STR(b, "");
    }
}

static void canonical_form(void) {
    canon("https://api.example/mcp", "https://api.example/mcp");
    canon("HTTPS://API.Example/mcp", "https://api.example/mcp");               // scheme and host lowercased
    canon("https://api.example:443/mcp", "https://api.example/mcp");           // the default port goes
    canon("http://api.example:80/mcp", "http://api.example/mcp");
    canon("https://api.example:80/mcp", "https://api.example:80/mcp");         // 80 is not https's default
    canon("http://api.example:443/mcp", "http://api.example:443/mcp");
    canon("https://api.example:8443/mcp", "https://api.example:8443/mcp");
    canon("https://api.example/mcp/", "https://api.example/mcp");              // no trailing slash
    canon("https://api.example/mcp///", "https://api.example/mcp");
    canon("https://api.example/", "https://api.example");
    canon("https://api.example", "https://api.example");
    canon("https://API.example:443/", "https://api.example");
    canon("https://api.example/MCP", "https://api.example/MCP");               // the path keeps its case
    canon("https://api.example/a/b%2Fc", "https://api.example/a/b%2Fc");
    canon("https://[::1]:8443/mcp", "https://[::1]:8443/mcp");
    canon("https://[2001:DB8::1]:443/mcp", "https://[2001:db8::1]/mcp");
    // refused
    canon(NULL, NULL);
    canon("", NULL);
    canon("api.example/mcp", NULL);
    canon("ftp://api.example/mcp", NULL);
    canon("https://", NULL);
    canon("https:///mcp", NULL);
    canon("https://api.example/mcp#frag", NULL);                               // a fragment is no resource
    canon("https://api.example/mcp?x=1", NULL);                                // nor is a query
    canon("https://user@api.example/mcp", NULL);
    canon("https://api.example:0/mcp", NULL);
    canon("https://api.example:65536/mcp", NULL);
    canon("https://api.example:/mcp", NULL);
    canon("https://api.example:44a/mcp", NULL);
    canon("https://api.example/m cp", NULL);
    canon("https://api.example/m\"cp", NULL);
    canon("https://api.example/m\\cp", NULL);
    canon("https://[::1/mcp", NULL);
    char small[12];
    T_CHECK(!cb_oauth_canonical_resource("https://api.example/mcp", small, sizeof small));
    T_CHECK(!cb_oauth_canonical_resource("https://api.example/mcp", small, 0));
}

static void resource_is_issuer_plus_path(void) {
    char b[300];
    setup("https://api.example/", "/mcp");
    T_CHECK(cb_oauth_resource(&g_ctx, b, sizeof b));
    T_EQ_STR(b, "https://api.example/mcp");
    setup("https://API.example:443", "/mcp/");   // the configuration is used as given, then made canonical
    T_CHECK(cb_oauth_resource(&g_ctx, b, sizeof b));
    T_EQ_STR(b, "https://api.example/mcp");
    setup("https://api.example/base/", "/mcp");
    T_CHECK(cb_oauth_resource(&g_ctx, b, sizeof b));
    T_EQ_STR(b, "https://api.example/base/mcp");
    setup("", "/mcp");
    T_CHECK(!cb_oauth_resource(&g_ctx, b, sizeof b));
}

static void matches_the_canonical_form_and_its_case_variant(void) {
    setup("https://api.example", "/mcp");
    T_CHECK(cb_oauth_resource_matches(&g_ctx, "https://api.example/mcp"));
    T_CHECK(cb_oauth_resource_matches(&g_ctx, "HTTPS://API.EXAMPLE/mcp"));      // upper-case scheme and host: accepted
    T_CHECK(cb_oauth_resource_matches(&g_ctx, "Https://Api.Example/mcp"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example/mcp/"));    // a trailing slash
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example/MCP"));     // the path's case
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example/mcp?x=1"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example/mcp#f"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example:443/mcp")); // a default port written out
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example/mcpx"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example/mc"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "http://api.example/mcp"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example.evil/mcp"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://evil.example/mcp"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, ""));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, NULL));
    // a port that is not the default is part of the host's spelling
    setup("https://api.example:8443", "/mcp");
    T_CHECK(cb_oauth_resource_matches(&g_ctx, "https://api.example:8443/mcp"));
    T_CHECK(cb_oauth_resource_matches(&g_ctx, "HTTPS://API.EXAMPLE:8443/mcp"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example/mcp"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example:8444/mcp"));
    // a server with no usable issuer matches nothing
    setup("", "/mcp");
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, "https://api.example/mcp"));
    T_CHECK(!cb_oauth_resource_matches(&g_ctx, ""));
}

static void scope_sets(void) {
    T_CHECK(cb_oauth_scope_has_all("mcp", "mcp"));
    T_CHECK(cb_oauth_scope_has_all("mcp read", "read"));
    T_CHECK(cb_oauth_scope_has_all("mcp read", "read mcp"));
    T_CHECK(cb_oauth_scope_has_all("mcp read write", "write mcp"));
    T_CHECK(cb_oauth_scope_has_all("", ""));
    T_CHECK(cb_oauth_scope_has_all("", NULL));
    T_CHECK(cb_oauth_scope_has_all(NULL, NULL));
    T_CHECK(cb_oauth_scope_has_all("mcp", ""));
    T_CHECK(cb_oauth_scope_has_all("mcp", NULL));
    T_CHECK(cb_oauth_scope_has_all("mcp", "mcp mcp"));
    T_CHECK(!cb_oauth_scope_has_all("mcp", "mcp read"));       // every one is needed
    T_CHECK(!cb_oauth_scope_has_all("mcp", "read"));
    T_CHECK(!cb_oauth_scope_has_all("mcp", "mc"));             // a token is whole
    T_CHECK(!cb_oauth_scope_has_all("mcpx", "mcp"));
    T_CHECK(!cb_oauth_scope_has_all("xmcp", "mcp"));
    T_CHECK(!cb_oauth_scope_has_all("", "mcp"));
    T_CHECK(!cb_oauth_scope_has_all(NULL, "mcp"));
    T_CHECK(!cb_oauth_scope_has_all("read write", "read mcp write"));
    T_CHECK(cb_oauth_scope_has_all("a b c", "c b a"));
}

static void client_ids(void) {
    T_CHECK(cb_oauth_client_id_valid("c_AAAAAAAAAAAAAAAAAAAAAA"));
    T_CHECK(cb_oauth_client_id_valid("c_abc-_ABC012345abcdefgh"));
    T_CHECK(!cb_oauth_client_id_valid(NULL));
    T_CHECK(!cb_oauth_client_id_valid(""));
    T_CHECK(!cb_oauth_client_id_valid("c_AAAAAAAAAAAAAAAAAAAAA"));       // 21
    T_CHECK(!cb_oauth_client_id_valid("c_AAAAAAAAAAAAAAAAAAAAAAA"));     // 23
    T_CHECK(!cb_oauth_client_id_valid("x_AAAAAAAAAAAAAAAAAAAAAA"));
    T_CHECK(!cb_oauth_client_id_valid("cxAAAAAAAAAAAAAAAAAAAAAA"));
    T_CHECK(!cb_oauth_client_id_valid("c_AAAAAAAAAAAAAAAAAAAA=A"));
    T_CHECK(!cb_oauth_client_id_valid("c_AAAAAAAAAAAAAAAAAAAA#A"));
    T_CHECK(!cb_oauth_client_id_valid("c_AAAAAAAAAAAAAAAAAAAA A"));
}

static void sha256_hex_of(const char *s, char out[65]) {
    unsigned char d[SHA256_DIGEST_LENGTH];
    SHA256((const unsigned char *)s, strlen(s), d);
    hex_encode(d, sizeof d, out, 65);
}

static cb_oauth_register_req req_of(const char *method) {
    cb_oauth_register_req q;
    memset(&q, 0, sizeof q);
    strcpy(q.redirect_uris[0], "https://claude.ai/api/mcp/auth_callback");
    strcpy(q.redirect_uris[1], "http://localhost:8123/callback");
    q.n_redirect_uris = 2;
    strcpy(q.client_name, "A <b>client</b> \"name\"");
    strcpy(q.token_endpoint_auth_method, method);
    strcpy(q.application_type, "native");
    strcpy(q.scope, "mcp");
    q.refresh_token = true;
    return q;
}

static void register_a_public_client(void) {
    setup("https://api.example", "/mcp");
    cb_auth_now = fake_now;
    g_ctx.store = auth_fakestore_new();
    cb_oauth_register_req q = req_of("none");
    cb_oauth_registered r;
    T_EQ_INT(cb_oauth_register_client(&g_ctx, &q, &r), CB_OK);
    T_CHECK(cb_oauth_client_id_valid(r.row.client_id));
    T_EQ_STR(r.secret, "");
    T_EQ_STR(r.row.secret_hash, "");
    T_EQ_INT(r.row.auth_method, 0);
    T_EQ_INT(r.row.application_type, 1);
    T_EQ_INT(r.row.n_redirects, 2);
    T_EQ_STR(r.row.redirect_uris[1], "http://localhost:8123/callback");
    T_EQ_STR(r.row.name, "A <b>client</b> \"name\"");   // stored as given: the pages escape it
    T_EQ_STR(r.row.scope, "mcp");
    T_CHECK(r.row.refresh_token);
    T_EQ_INT(r.row.created_at, g_now);
    T_EQ_INT(r.row.expires_at, g_now + 30LL * 24 * 3600 * 1000);   // thirty days of retention
    // found again, by the one lookup
    cb_oauth_client_row got;
    T_EQ_INT(cb_oauth_client_find(&g_ctx, r.row.client_id, &got), CB_OK);
    T_EQ_STR(got.client_id, r.row.client_id);
    T_EQ_INT(got.n_redirects, 2);
    // past its retention it is gone
    g_now += 30LL * 24 * 3600 * 1000 + 1;
    T_EQ_INT(cb_oauth_client_find(&g_ctx, r.row.client_id, &got), CB_E_NOT_FOUND);
    g_now = 1800000000000LL;
    // an id of the wrong shape never reaches the store; an unknown one is not found
    T_EQ_INT(cb_oauth_client_find(&g_ctx, "nope", &got), CB_E_INVALID);
    T_EQ_INT(cb_oauth_client_find(&g_ctx, NULL, &got), CB_E_INVALID);
    T_EQ_INT(cb_oauth_client_find(&g_ctx, "c_AAAAAAAAAAAAAAAAAAAAAA", &got), CB_E_NOT_FOUND);
    cb_store *st = g_ctx.store;
    g_ctx.store = NULL;
    T_EQ_INT(cb_oauth_client_find(&g_ctx, r.row.client_id, &got), CB_E_STATE);
    T_EQ_INT(cb_oauth_register_client(&g_ctx, &q, &r), CB_E_STATE);
    auth_fakestore_free(st);
    cb_auth_now = cb_now_ms;
}

static void register_a_client_with_a_secret(void) {
    setup("https://api.example", "/mcp");
    cb_auth_now = fake_now;
    g_ctx.store = auth_fakestore_new();
    const char *methods[] = { "client_secret_post", "client_secret_basic" };
    for (int m = 0; m < 2; m++) {
        cb_oauth_register_req q = req_of(methods[m]);
        cb_oauth_registered r;
        T_EQ_INT(cb_oauth_register_client(&g_ctx, &q, &r), CB_OK);
        T_EQ_INT(r.row.auth_method, m + 1);
        T_EQ_INT(strlen(r.secret), 43);                    // base64url of 32 bytes
        char h[65];
        sha256_hex_of(r.secret, h);
        T_EQ_STR(r.row.secret_hash, h);                    // kept as its SHA-256 only
        T_CHECK(strstr(r.row.secret_hash, r.secret) == NULL);
        // the stored row holds the hash and never the secret
        cb_oauth_client_row got;
        T_EQ_INT(cb_oauth_client_find(&g_ctx, r.row.client_id, &got), CB_OK);
        T_EQ_STR(got.secret_hash, h);
        T_EQ_INT(got.auth_method, m + 1);
        T_CHECK(memmem(&got, sizeof got, r.secret, strlen(r.secret)) == NULL);
    }
    auth_fakestore_free(g_ctx.store);
    g_ctx.store = NULL;
    cb_auth_now = cb_now_ms;
}

static void ids_and_secrets_are_fresh(void) {
    setup("https://api.example", "/mcp");
    g_ctx.store = auth_fakestore_new();
    cb_oauth_register_req q = req_of("client_secret_post");
    cb_oauth_registered a, b;
    T_EQ_INT(cb_oauth_register_client(&g_ctx, &q, &a), CB_OK);
    T_EQ_INT(cb_oauth_register_client(&g_ctx, &q, &b), CB_OK);
    T_CHECK(strcmp(a.row.client_id, b.row.client_id) != 0);
    T_CHECK(strcmp(a.secret, b.secret) != 0);
    T_EQ_INT(auth_fakestore_clients(g_ctx.store), 2);
    auth_fakestore_free(g_ctx.store);
    g_ctx.store = NULL;
}

static void a_store_failure_is_returned_and_leaves_no_secret(void) {
    setup("https://api.example", "/mcp");
    g_ctx.store = auth_fakestore_new();
    cb_oauth_register_req q = req_of("client_secret_post");
    cb_oauth_registered r;
    for (int i = 0; i < 32; i++) T_EQ_INT(cb_oauth_register_client(&g_ctx, &q, &r), CB_OK);
    T_EQ_INT(cb_oauth_register_client(&g_ctx, &q, &r), CB_E_FULL);   // the fake holds 32 clients
    T_EQ_STR(r.secret, "");                                          // nothing is handed out for a client not stored
    T_EQ_STR(r.row.client_id, "");
    auth_fakestore_free(g_ctx.store);
    g_ctx.store = NULL;
}

// ---- the signed form tokens -----------------------------------------------------------------------------

#define UID_A "0b9d1f2e-aaaa-4bbb-8ccc-000000000001"
#define UID_B "0b9d1f2e-aaaa-4bbb-8ccc-000000000002"

static void bind_of(const char *c, const char *r, const char *ch, const char *res, const char *sc, const char *st, uint8_t out[32]) {
    cb_oauth_form_bind(c, r, ch, res, sc, st, out);
}

static void form_tokens_verify_only_for_what_they_were_made_for(void) {
    setup("https://api.example", "/mcp");
    strcpy(g_cfg.jwt_secret, "form-token-secret-of-enough-bytes");
    uint8_t b[32];
    bind_of("c_x", "https://app.example/cb", "chal", "https://api.example/mcp", "mcp", "st", b);
    char t[CB_OAUTH_FORM_TOKEN_MAX];
    T_CHECK(cb_oauth_form_token(&g_ctx, CB_OAUTH_FORM_LOGIN, b, "", 1000, t, sizeof t));
    T_EQ_INT(strlen(t), 55);
    T_CHECK(cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, t, b, "", 500));
    T_CHECK(cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, t, b, NULL, 500));   // NULL is "none" too
    // The expiry: good through its second, refused one past it.
    T_CHECK(cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, t, b, "", 1000));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, t, b, "", 1001));
    // The kind: a LOGIN token is no CONSENT token, and the other way round.
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_CONSENT, t, b, "", 500));
    char c[CB_OAUTH_FORM_TOKEN_MAX];
    T_CHECK(cb_oauth_form_token(&g_ctx, CB_OAUTH_FORM_CONSENT, b, UID_A, 1000, c, sizeof c));
    T_CHECK(cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_CONSENT, c, b, UID_A, 500));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, c, b, UID_A, 500));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, c, b, "", 500));
    // The user: another account's, none, or a prefix of it.
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_CONSENT, c, b, UID_B, 500));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_CONSENT, c, b, "", 500));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_CONSENT, c, b, NULL, 500));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_CONSENT, c, b, "0b9d1f2e-aaaa-4bbb-8ccc-00000000000", 500));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, t, b, UID_A, 500));   // a login token never names a user
    // The binding: each of the six fields, changed, is another request.
    const char *f[6] = { "c_x", "https://app.example/cb", "chal", "https://api.example/mcp", "mcp", "st" };
    for (int i = 0; i < 6; i++) {
        const char *g[6];
        memcpy(g, f, sizeof g);
        g[i] = "other";
        uint8_t o[32];
        bind_of(g[0], g[1], g[2], g[3], g[4], g[5], o);
        T_CHECK(memcmp(o, b, 32) != 0);
        T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, t, o, "", 500));
        T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_CONSENT, c, o, UID_A, 500));
        g[i] = "";   // an empty one is not an absent separator: it moves nothing but its own field
        bind_of(g[0], g[1], g[2], g[3], g[4], g[5], o);
        T_CHECK(memcmp(o, b, 32) != 0);
    }
    // The canonical string, pinned: client_id\nredirect_uri\nchallenge\nresource\nscope\nstate.
    uint8_t m1[32], m2[32], pin[32];
    bind_of("c", "r", "h", "u", "s", "t", m1);
    SHA256((const unsigned char *)"c\nr\nh\nu\ns\nt", 11, pin);
    T_CHECK(memcmp(m1, pin, 32) == 0);
    bind_of("a", "b", "", "", "", "", m1);
    bind_of("a", "b", NULL, NULL, NULL, NULL, m2);
    T_CHECK(memcmp(m1, m2, 32) == 0);   // NULL is the empty string
    bind_of("a", "", "b", "", "", "", m2);
    T_CHECK(memcmp(m1, m2, 32) != 0);   // the same text in another field is another request
    // Any byte changed: every position of the text, replaced by another character of the alphabet.
    for (size_t i = 0; i < 55; i++) {
        char x[CB_OAUTH_FORM_TOKEN_MAX];
        strcpy(x, t);
        x[i] = x[i] == 'A' ? 'B' : 'A';
        T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, x, b, "", 500));
    }
    // The same bytes in another spelling are another text: the last character's unused bits, the standard alphabet,
    // and padding. (A token with a '-' or '_' is found by trying expiries.)
    {
        char x[CB_OAUTH_FORM_TOKEN_MAX];
        static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        strcpy(x, t);
        int hi = (int)(strchr(B64, x[54]) - B64) & ~3;   // the 4 characters that decode to the same bytes
        int same = 0;
        for (int k = 0; k < 4; k++) {
            x[54] = B64[hi + k];
            if (strcmp(x, t) != 0) T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, x, b, "", 500));
            else same++;
        }
        T_EQ_INT(same, 1);
        bool swapped = false;
        for (int64_t e = 1000; e < 1400 && !swapped; e++) {
            char y[CB_OAUTH_FORM_TOKEN_MAX];
            T_CHECK(cb_oauth_form_token(&g_ctx, CB_OAUTH_FORM_LOGIN, b, "", e, y, sizeof y));
            if (!strpbrk(y, "-_")) continue;
            T_CHECK(cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, y, b, "", 500));
            for (char *p = y; *p; p++) *p = *p == '-' ? '+' : *p == '_' ? '/' : *p;
            T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, y, b, "", 500));
            swapped = true;
        }
        T_CHECK(swapped);
    }
    // Cut short, and with something added or padded.
    for (size_t n = 0; n < 55; n++) {
        char x[CB_OAUTH_FORM_TOKEN_MAX];
        memcpy(x, t, n);
        x[n] = 0;
        T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, x, b, "", 500));
    }
    char longer[CB_OAUTH_FORM_TOKEN_MAX + 8];
    snprintf(longer, sizeof longer, "%sA", t);
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, longer, b, "", 500));
    snprintf(longer, sizeof longer, "%s=", t);
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, longer, b, "", 500));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, NULL, b, "", 500));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, "", b, "", 500));
    // Another secret makes another key; an empty secret makes no token at all.
    strcpy(g_cfg.jwt_secret, "another-secret-of-enough-bytes-xx");
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, t, b, "", 500));
    g_cfg.jwt_secret[0] = 0;
    char none[CB_OAUTH_FORM_TOKEN_MAX];
    T_CHECK(!cb_oauth_form_token(&g_ctx, CB_OAUTH_FORM_LOGIN, b, "", 1000, none, sizeof none));
    T_EQ_STR(none, "");
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, t, b, "", 500));
    // An unknown kind and a buffer too small make no token.
    strcpy(g_cfg.jwt_secret, "form-token-secret-of-enough-bytes");
    T_CHECK(!cb_oauth_form_token(&g_ctx, (cb_oauth_form_kind)0, b, "", 1000, none, sizeof none));
    T_CHECK(!cb_oauth_form_token(&g_ctx, (cb_oauth_form_kind)5, b, "", 1000, none, sizeof none));
    // The codes and reset kinds make tokens of their own: one is no other.
    char codes[CB_OAUTH_FORM_TOKEN_MAX];
    T_CHECK(cb_oauth_form_token(&g_ctx, CB_OAUTH_FORM_CODES, b, "u1", 1000, codes, sizeof codes));
    T_CHECK(cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_CODES, codes, b, "u1", 500));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_RESET, codes, b, "u1", 500));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_CONSENT, codes, b, "u1", 500));
    T_CHECK(cb_oauth_form_token(&g_ctx, CB_OAUTH_FORM_RESET, b, "u1", 1000, codes, sizeof codes));
    T_CHECK(cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_RESET, codes, b, "u1", 500));
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_RESET, codes, b, "u2", 500));
    T_CHECK(!cb_oauth_form_token(&g_ctx, CB_OAUTH_FORM_LOGIN, b, "", 1000, none, 55));
    T_CHECK(cb_oauth_form_token(&g_ctx, CB_OAUTH_FORM_LOGIN, b, "", 1000, none, 56));
}

// The key is derived (HMAC of a domain string under the secret), never the secret itself: a MAC made straight
// under the secret, and one under another domain string, are no form token.
static void form_tokens_use_a_derived_key(void) {
    setup("https://api.example", "/mcp");
    strcpy(g_cfg.jwt_secret, "form-token-secret-of-enough-bytes");
    uint8_t b[32];
    bind_of("c_x", "r", "c", "res", "mcp", "", b);
    char t[CB_OAUTH_FORM_TOKEN_MAX];
    T_CHECK(cb_oauth_form_token(&g_ctx, CB_OAUTH_FORM_LOGIN, b, "", 1000, t, sizeof t));
    uint8_t raw[41], want[32];
    T_EQ_INT(b64_decode(t, 55, raw, sizeof raw), 41);
    // The expected MAC, rebuilt here: key = HMAC(secret, "cbase oauth form v1"), MAC = HMAC(key, kind|expires|bind|user).
    unsigned int n = 0;
    uint8_t key[32];
    HMAC(EVP_sha256(), g_cfg.jwt_secret, (int)strlen(g_cfg.jwt_secret), (const unsigned char *)"cbase oauth form v1", 19, key, &n);
    uint8_t msg[9 + 32];
    memcpy(msg, raw, 9);
    memcpy(msg + 9, b, 32);
    HMAC(EVP_sha256(), key, 32, msg, sizeof msg, want, &n);
    T_CHECK(memcmp(want, raw + 9, 32) == 0);
    // A token whose MAC is made under the secret itself, or under another domain, is refused.
    uint8_t forged[41], tag[32];
    memcpy(forged, raw, 9);
    HMAC(EVP_sha256(), g_cfg.jwt_secret, (int)strlen(g_cfg.jwt_secret), msg, sizeof msg, tag, &n);
    memcpy(forged + 9, tag, 32);
    char ft[64];
    b64url_encode(forged, 41, ft, sizeof ft);
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, ft, b, "", 500));
    HMAC(EVP_sha256(), g_cfg.jwt_secret, (int)strlen(g_cfg.jwt_secret), (const unsigned char *)"cbase oauth form v2", 19, key, &n);
    HMAC(EVP_sha256(), key, 32, msg, sizeof msg, tag, &n);
    memcpy(forged + 9, tag, 32);
    b64url_encode(forged, 41, ft, sizeof ft);
    T_CHECK(!cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, ft, b, "", 500));
    T_CHECK(cb_oauth_form_verify(&g_ctx, CB_OAUTH_FORM_LOGIN, t, b, "", 500));
}

int main(void) {
    cb_log_init(CB_LOG_ERROR, 0);
    T_RUN(form_tokens_verify_only_for_what_they_were_made_for);
    T_RUN(form_tokens_use_a_derived_key);
    T_RUN(issuer_drops_trailing_slashes);
    T_RUN(issuer_path_is_what_follows_the_authority);
    T_RUN(endpoint_urls_are_the_issuer_and_the_path);
    T_RUN(prm_url_without_an_issuer_path_is_unchanged);
    T_RUN(prm_url_inserts_the_well_known_segment_after_the_authority);
    T_RUN(canonical_form);
    T_RUN(resource_is_issuer_plus_path);
    T_RUN(matches_the_canonical_form_and_its_case_variant);
    T_RUN(scope_sets);
    T_RUN(client_ids);
    T_RUN(register_a_public_client);
    T_RUN(register_a_client_with_a_secret);
    T_RUN(ids_and_secrets_are_fresh);
    T_RUN(a_store_failure_is_returned_and_leaves_no_secret);
    return T_DONE();
}
