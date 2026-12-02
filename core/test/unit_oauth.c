// unit_oauth.c - the OAuth server's logic with no HTTP (oauth/oauth.h): the issuer and the resource
// derived from the configuration, the RFC 8707 canonical form and the one spelling variant accepted,
// the scope rule, and a registered client (its id, its secret kept only as a hash, its retention).
#include "t.h"

#include "auth/auth.h"
#include "config.h"
#include "ctx.h"
#include "hex/hex.h"
#include "lib_auth_fakestore.h"
#include "oauth/oauth.h"
#include "util/err.h"
#include "util/clock.h"
#include "util/log.h"
#include "util/str.h"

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

int main(void) {
    cb_log_init(CB_LOG_ERROR, 0);
    T_RUN(issuer_drops_trailing_slashes);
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
