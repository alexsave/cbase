// unit_oauth_json.c - the OAuth authorization server's JSON (core_json.h "OAUTH 2.1 AUTHORIZATION
// SERVER"): each writer's document byte for byte, the escaping, and the registration reader with
// every one of its refusals.
#include "t.h"

#include "core_json.h"
#include "util/err.h"
#include "util/str.h"

#include <stdlib.h>
#include <string.h>

#define WRITTEN(expr, want) do { \
    cb_buf b_; \
    cb_buf_init(&b_); \
    T_EQ_INT((expr), CB_OK); \
    T_EQ_STR(cb_buf_cstr(&b_), want); \
    cb_buf_free(&b_); \
} while (0)
// the expression names b_ as its buffer
#define OUT (&b_)

static void resource_metadata(void) {
    WRITTEN(cb_js_oauth_resource_metadata(OUT, "https://api.example/mcp", "https://api.example", "mcp"),
            "{\"resource\":\"https://api.example/mcp\",\"authorization_servers\":[\"https://api.example\"],"
            "\"scopes_supported\":[\"mcp\"],\"bearer_methods_supported\":[\"header\"]}");
    WRITTEN(cb_js_oauth_resource_metadata(OUT, "https://a.example/", "https://a.example", "mcp  read   write "),
            "{\"resource\":\"https://a.example/\",\"authorization_servers\":[\"https://a.example\"],"
            "\"scopes_supported\":[\"mcp\",\"read\",\"write\"],\"bearer_methods_supported\":[\"header\"]}");
    WRITTEN(cb_js_oauth_resource_metadata(OUT, "r", "s", ""),
            "{\"resource\":\"r\",\"authorization_servers\":[\"s\"],\"scopes_supported\":[],\"bearer_methods_supported\":[\"header\"]}");
    WRITTEN(cb_js_oauth_resource_metadata(OUT, "r", "s", NULL),
            "{\"resource\":\"r\",\"authorization_servers\":[\"s\"],\"scopes_supported\":[],\"bearer_methods_supported\":[\"header\"]}");
}

static void server_metadata(void) {
    cb_js_oauth_server m = { .issuer = "https://api.example", .authorization_endpoint = "https://api.example/authorize",
                             .token_endpoint = "https://api.example/token", .registration_endpoint = "https://api.example/register",
                             .revocation_endpoint = "https://api.example/revoke", .scopes = "mcp offline_access" };
    WRITTEN(cb_js_oauth_server_metadata(OUT, &m),
            "{\"issuer\":\"https://api.example\",\"authorization_endpoint\":\"https://api.example/authorize\","
            "\"token_endpoint\":\"https://api.example/token\",\"registration_endpoint\":\"https://api.example/register\","
            "\"revocation_endpoint\":\"https://api.example/revoke\",\"response_types_supported\":[\"code\"],"
            "\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"],"
            "\"code_challenge_methods_supported\":[\"S256\"],"
            "\"token_endpoint_auth_methods_supported\":[\"none\",\"client_secret_post\",\"client_secret_basic\"],"
            "\"revocation_endpoint_auth_methods_supported\":[\"none\",\"client_secret_post\",\"client_secret_basic\"],"
            "\"scopes_supported\":[\"mcp\",\"offline_access\"],\"authorization_response_iss_parameter_supported\":true}");
}

static void token_body(void) {
    WRITTEN(cb_js_oauth_token(OUT, "AT.x.y", 3600, "o1.RT", "mcp"),
            "{\"access_token\":\"AT.x.y\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"refresh_token\":\"o1.RT\",\"scope\":\"mcp\"}");
    WRITTEN(cb_js_oauth_token(OUT, "AT", 1, NULL, NULL), "{\"access_token\":\"AT\",\"token_type\":\"Bearer\",\"expires_in\":1}");
    WRITTEN(cb_js_oauth_token(OUT, "AT", 60, NULL, "mcp"), "{\"access_token\":\"AT\",\"token_type\":\"Bearer\",\"expires_in\":60,\"scope\":\"mcp\"}");
    WRITTEN(cb_js_oauth_token(OUT, "AT", 60, "o1.R", NULL), "{\"access_token\":\"AT\",\"token_type\":\"Bearer\",\"expires_in\":60,\"refresh_token\":\"o1.R\"}");
}

static void error_body(void) {
    WRITTEN(cb_js_oauth_error(OUT, "invalid_grant", "the code is used"), "{\"error\":\"invalid_grant\",\"error_description\":\"the code is used\"}");
    WRITTEN(cb_js_oauth_error(OUT, "invalid_client", NULL), "{\"error\":\"invalid_client\"}");
    WRITTEN(cb_js_oauth_error(OUT, "invalid_request", "a \"quote\", a \\ and\n\ttwo controls \x01 \x1f"),
            "{\"error\":\"invalid_request\",\"error_description\":\"a \\\"quote\\\", a \\\\ and\\n\\ttwo controls \\u0001 \\u001f\"}");
}

static void registration_body(void) {
    const char *uris[] = { "https://claude.ai/api/mcp/auth_callback", "http://localhost:8080/cb" };
    cb_js_oauth_client c = { .client_id = "cid1", .issued_at_s = 1790000000, .redirect_uris = uris, .n_redirect_uris = 2,
                             .refresh_token = true, .token_endpoint_auth_method = "none", .application_type = "web" };
    WRITTEN(cb_js_oauth_registration(OUT, &c),
            "{\"client_id\":\"cid1\",\"client_id_issued_at\":1790000000,"
            "\"redirect_uris\":[\"https://claude.ai/api/mcp/auth_callback\",\"http://localhost:8080/cb\"],"
            "\"grant_types\":[\"authorization_code\",\"refresh_token\"],\"response_types\":[\"code\"],"
            "\"token_endpoint_auth_method\":\"none\",\"application_type\":\"web\"}");
    c.client_secret = "s3cret";
    c.client_name = "My \"Client\"";
    c.refresh_token = false;
    c.token_endpoint_auth_method = "client_secret_basic";
    c.application_type = "native";
    c.scope = "mcp";
    c.n_redirect_uris = 1;
    WRITTEN(cb_js_oauth_registration(OUT, &c),
            "{\"client_id\":\"cid1\",\"client_id_issued_at\":1790000000,\"client_secret\":\"s3cret\",\"client_secret_expires_at\":0,"
            "\"client_name\":\"My \\\"Client\\\"\",\"redirect_uris\":[\"https://claude.ai/api/mcp/auth_callback\"],"
            "\"grant_types\":[\"authorization_code\"],\"response_types\":[\"code\"],"
            "\"token_endpoint_auth_method\":\"client_secret_basic\",\"application_type\":\"native\",\"scope\":\"mcp\"}");
}

static void escapes_everywhere(void) {
    const char *uris[] = { "https://a.example/\"x\"\\" };
    cb_js_oauth_client c = { .client_id = "c\"d", .issued_at_s = 0, .redirect_uris = uris, .n_redirect_uris = 1, .refresh_token = true,
                             .token_endpoint_auth_method = "none", .application_type = "web" };
    WRITTEN(cb_js_oauth_registration(OUT, &c),
            "{\"client_id\":\"c\\\"d\",\"client_id_issued_at\":0,\"redirect_uris\":[\"https://a.example/\\\"x\\\"\\\\\"],"
            "\"grant_types\":[\"authorization_code\",\"refresh_token\"],\"response_types\":[\"code\"],"
            "\"token_endpoint_auth_method\":\"none\",\"application_type\":\"web\"}");
    WRITTEN(cb_js_oauth_resource_metadata(OUT, "r\"", "s\\", "a\"b"),
            "{\"resource\":\"r\\\"\",\"authorization_servers\":[\"s\\\\\"],\"scopes_supported\":[\"a\\\"b\"],\"bearer_methods_supported\":[\"header\"]}");
}

// ---- the reader ---------------------------------------------------------------------------------

static cb_oauth_reg_err reg(const char *body, cb_oauth_register_req *r) { return cb_js_oauth_register(body, body ? strlen(body) : 0, r); }

static bool zeroed_but_why(const cb_oauth_register_req *r) {
    cb_oauth_register_req z;
    memset(&z, 0, sizeof z);
    z.why = r->why;
    return memcmp(&z, r, sizeof z) == 0;
}

#define TAKES(body) do { cb_oauth_register_req r_; cb_oauth_reg_err e_ = reg(body, &r_); \
    if (e_ != CB_OAUTH_REG_OK) fprintf(stderr, "     refused: %s: %s\n", body, r_.why ? r_.why : "?"); \
    T_EQ_INT(e_, CB_OAUTH_REG_OK); T_CHECK(r_.why == NULL); } while (0)
#define REFUSES(body, want) do { cb_oauth_register_req r_; cb_oauth_reg_err e_ = reg(body, &r_); \
    if (e_ != (want)) fprintf(stderr, "     for: %s\n", body); \
    T_EQ_INT(e_, want); T_CHECK(r_.why != NULL && r_.why[0]); T_CHECK(zeroed_but_why(&r_)); } while (0)
#define META CB_OAUTH_REG_INVALID_CLIENT_METADATA
#define URI  CB_OAUTH_REG_INVALID_REDIRECT_URI

static void register_takes(void) {
    cb_oauth_register_req r;
    T_EQ_INT(reg("{\"redirect_uris\":[\"https://claude.ai/api/mcp/auth_callback\"],\"client_name\":\"Claude\","
                 "\"grant_types\":[\"authorization_code\",\"refresh_token\"],\"response_types\":[\"code\"],"
                 "\"token_endpoint_auth_method\":\"none\",\"application_type\":\"web\",\"scope\":\"mcp offline_access\"}", &r), CB_OAUTH_REG_OK);
    T_EQ_INT(r.n_redirect_uris, 1);
    T_EQ_STR(r.redirect_uris[0], "https://claude.ai/api/mcp/auth_callback");
    T_EQ_STR(r.client_name, "Claude");
    T_EQ_STR(r.token_endpoint_auth_method, "none");
    T_EQ_STR(r.application_type, "web");
    T_EQ_STR(r.scope, "mcp offline_access");
    T_CHECK(r.refresh_token && r.why == NULL);
    // the minimum: defaults
    T_EQ_INT(reg("{\"redirect_uris\":[\"http://localhost:1/cb\"]}", &r), CB_OAUTH_REG_OK);
    T_EQ_STR(r.client_name, "");
    T_EQ_STR(r.token_endpoint_auth_method, "none");
    T_EQ_STR(r.application_type, "web");
    T_EQ_STR(r.scope, "");
    T_CHECK(r.refresh_token);
    // five URIs, in order
    T_EQ_INT(reg("{\"redirect_uris\":[\"a\",\"b\",\"c\",\"d\",\"e\"]}", &r), CB_OAUTH_REG_OK);
    T_EQ_INT(r.n_redirect_uris, 5);
    T_EQ_STR(r.redirect_uris[4], "e");
    // the other choices
    T_EQ_INT(reg("{\"redirect_uris\":[\"a\"],\"token_endpoint_auth_method\":\"client_secret_post\",\"application_type\":\"native\"}", &r), CB_OAUTH_REG_OK);
    T_EQ_STR(r.token_endpoint_auth_method, "client_secret_post");
    T_EQ_STR(r.application_type, "native");
    T_EQ_INT(reg("{\"redirect_uris\":[\"a\"],\"token_endpoint_auth_method\":\"client_secret_basic\"}", &r), CB_OAUTH_REG_OK);
    T_EQ_STR(r.token_endpoint_auth_method, "client_secret_basic");
    T_EQ_INT(reg("{\"redirect_uris\":[\"a\"],\"grant_types\":[\"authorization_code\"]}", &r), CB_OAUTH_REG_OK);
    T_CHECK(!r.refresh_token);
    T_EQ_INT(reg("{\"redirect_uris\":[\"a\"],\"grant_types\":[\"refresh_token\",\"authorization_code\"]}", &r), CB_OAUTH_REG_OK);
    T_CHECK(r.refresh_token);
    // unknown members are ignored, whatever they hold, and may repeat
    T_EQ_INT(reg("{\"redirect_uris\":[\"a\"],\"jwks_uri\":\"https://x\",\"contacts\":[\"a@b\"],\"x\":{\"y\":[1,{\"z\":null}]},"
                 "\"x\":1,\"logo_uri\":null,\"software_id\":\"s\",\"tos_uri\":\"t\"}", &r), CB_OAUTH_REG_OK);
    T_EQ_INT(reg(" \n\t{ \"redirect_uris\" : [ \"a\" ] } \r\n", &r), CB_OAUTH_REG_OK);              // whitespace
    T_EQ_INT(reg("{\"redirect_uris\":[\"https:\\/\\/a.example\\/\\u0063b\"]}", &r), CB_OAUTH_REG_OK);   // escapes
    T_EQ_STR(r.redirect_uris[0], "https://a.example/cb");
    T_EQ_INT(reg("{\"redirect_uris\":[\"a\"],\"client_name\":\"Caf\\u00e9 \\ud83d\\ude00 \xe3\x81\x82\"}", &r), CB_OAUTH_REG_OK);
    T_EQ_STR(r.client_name, "Caf\xc3\xa9 \xf0\x9f\x98\x80 \xe3\x81\x82");
    // the members' order does not matter
    T_EQ_INT(reg("{\"scope\":\"s\",\"application_type\":\"native\",\"redirect_uris\":[\"a\"]}", &r), CB_OAUTH_REG_OK);
    T_EQ_STR(r.scope, "s");
    // a string with braces and quotes inside, a key named like a member inside a nested object
    T_EQ_INT(reg("{\"x\":{\"scope\":1,\"scope\":2},\"redirect_uris\":[\"a\"],\"y\":\"}\\\"{[,\"}", &r), CB_OAUTH_REG_OK);
    T_EQ_INT(reg("{\"redirect_uris\":[\"a\"],\"x\":[[],{},\"a\",1.5e3,true,null,false]}", &r), CB_OAUTH_REG_OK);
}

static void register_lengths(void) {
    cb_oauth_register_req r;
    char uri[400], body[5000];
    memset(uri, 'u', sizeof uri);
    uri[255] = 0;
    snprintf(body, sizeof body, "{\"redirect_uris\":[\"%s\"]}", uri);
    T_EQ_INT(reg(body, &r), CB_OAUTH_REG_OK);                                   // 255
    T_EQ_INT((int)strlen(r.redirect_uris[0]), 255);
    uri[255] = 'u';
    uri[256] = 0;
    snprintf(body, sizeof body, "{\"redirect_uris\":[\"%s\"]}", uri);
    REFUSES(body, URI);                                                           // 256
    char name[200];
    memset(name, 'n', sizeof name);
    name[100] = 0;
    snprintf(body, sizeof body, "{\"redirect_uris\":[\"a\"],\"client_name\":\"%s\"}", name);
    T_EQ_INT(reg(body, &r), CB_OAUTH_REG_OK);                                   // 100
    name[100] = 'n';
    name[101] = 0;
    snprintf(body, sizeof body, "{\"redirect_uris\":[\"a\"],\"client_name\":\"%s\"}", name);
    REFUSES(body, META);                                                          // 101
    char sc[400];
    memset(sc, 's', sizeof sc);
    sc[256] = 0;
    snprintf(body, sizeof body, "{\"redirect_uris\":[\"a\"],\"scope\":\"%s\"}", sc);
    T_EQ_INT(reg(body, &r), CB_OAUTH_REG_OK);                                   // 256
    sc[256] = 's';
    sc[257] = 0;
    snprintf(body, sizeof body, "{\"redirect_uris\":[\"a\"],\"scope\":\"%s\"}", sc);
    REFUSES(body, META);                                                          // 257
    // the body: 4096 bytes are read, 4097 are not
    memset(body, ' ', sizeof body);
    memcpy(body, "{\"redirect_uris\":[\"a\"]}", 23);
    T_EQ_INT(cb_js_oauth_register(body, 4096, &r), CB_OAUTH_REG_OK);
    T_EQ_INT(cb_js_oauth_register(body, 4097, &r), META);
    T_CHECK(zeroed_but_why(&r) && r.why != NULL);
    // a name of escapes: the cap is on the decoded bytes
    char esc[900] = "{\"redirect_uris\":[\"a\"],\"client_name\":\"";
    size_t at = strlen(esc);
    for (int i = 0; i < 100; i++) { memcpy(esc + at, "\\u0041", 6); at += 6; }
    memcpy(esc + at, "\"}", 3);
    T_EQ_INT(reg(esc, &r), CB_OAUTH_REG_OK);
    T_EQ_INT((int)strlen(r.client_name), 100);
}

static void register_redirect_uris(void) {
    REFUSES("{}", URI);
    REFUSES("{\"redirect_uris\":[]}", URI);
    REFUSES("{\"redirect_uris\":\"https://a.example/cb\"}", URI);
    REFUSES("{\"redirect_uris\":null}", URI);
    REFUSES("{\"redirect_uris\":{}}", URI);
    REFUSES("{\"redirect_uris\":[\"a\",\"b\",\"c\",\"d\",\"e\",\"f\"]}", URI);       // six
    REFUSES("{\"redirect_uris\":[1]}", URI);
    REFUSES("{\"redirect_uris\":[null]}", URI);
    REFUSES("{\"redirect_uris\":[\"a\",2]}", URI);
    REFUSES("{\"redirect_uris\":[[\"a\"]]}", URI);
    REFUSES("{\"redirect_uris\":[\"\"]}", URI);
    REFUSES("{\"redirect_uris\":[\"a\",\"\"]}", URI);
    REFUSES("{\"redirect_uris\":[\"a\\u0000b\"]}", URI);                              // a NUL inside
    REFUSES("{\"redirect_uris\":[\"a\\nb\"]}", URI);                                  // controls
    REFUSES("{\"redirect_uris\":[\"a\\tb\"]}", URI);
    REFUSES("{\"redirect_uris\":[\"a\\u007fb\"]}", URI);
    REFUSES("{\"redirect_uris\":[\"a\\ud800\"]}", URI);                               // a lone surrogate
    REFUSES("{\"redirect_uris\":[\"https://a.example/cb\", 5, \"x\"]}", URI);
    T_EQ_INT(strcmp(cb_oauth_reg_err_name(URI), "invalid_redirect_uri"), 0);
    T_EQ_INT(strcmp(cb_oauth_reg_err_name(META), "invalid_client_metadata"), 0);
}

static void register_members(void) {
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":5}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":null}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":[\"x\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\\nb\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\\u0000b\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\\u001fb\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\\u007fb\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\xff" "b\"}", META);              // not UTF-8
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\xc0\x80" "b\"}", META);          // overlong
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\xed\xa0\x80" "b\"}", META);      // a surrogate
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\xf4\x90\x80\x80\"}", META);      // past U+10FFFF
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\xe3\x81\"}", META);              // cut short
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\xc3\x28\"}", META);              // a lead byte, then no continuation
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\xe3\x41\x82\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\xe0\x80\x80\"}", META);          // overlong, three bytes
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\xf0\x80\x80\x80\"}", META);      // overlong, four bytes
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\xf5\x80\x80\x80\"}", META);      // a lead past U+10FFFF
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"a\xc1\xbf\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"scope\":7}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"scope\":\"a\\nb\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"token_endpoint_auth_method\":\"private_key_jwt\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"token_endpoint_auth_method\":\"\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"token_endpoint_auth_method\":\"None\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"token_endpoint_auth_method\":\"noneX\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"token_endpoint_auth_method\":null}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"token_endpoint_auth_method\":[\"none\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"token_endpoint_auth_method\":\"client_secret_basic_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"application_type\":\"desktop\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"application_type\":\"Web\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"application_type\":1}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"application_type\":\"webwebweb\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"grant_types\":[]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"grant_types\":\"authorization_code\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"grant_types\":null}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"grant_types\":[\"refresh_token\"]}", META);        // no authorization_code
    REFUSES("{\"redirect_uris\":[\"a\"],\"grant_types\":[\"authorization_code\",\"implicit\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"grant_types\":[\"password\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"grant_types\":[\"client_credentials\",\"authorization_code\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"grant_types\":[\"authorization_code\",1]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"grant_types\":[\"authorization_code\",\"authorization_code\",\"authorization_code\",\"authorization_code\",\"authorization_code\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"response_types\":[\"token\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"response_types\":[\"code\",\"token\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"response_types\":[]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"response_types\":\"code\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"response_types\":[\"code\",\"code\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"response_types\":null}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"response_types\":[\"codeX\"]}", META);
}

static void register_duplicates(void) {
    REFUSES("{\"redirect_uris\":[\"a\"],\"redirect_uris\":[\"b\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"redirect_uris\":[\"a\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"client_name\":\"x\",\"client_name\":\"y\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"scope\":\"x\",\"scope\":\"x\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"token_endpoint_auth_method\":\"none\",\"token_endpoint_auth_method\":\"none\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"grant_types\":[\"authorization_code\"],\"grant_types\":[\"authorization_code\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"response_types\":[\"code\"],\"response_types\":[\"code\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"application_type\":\"web\",\"application_type\":\"web\"}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"redirect\\u005furis\":[\"b\"]}", META);          // one spelled with an escape
    REFUSES("{\"redirect_uris\":[\"a\"],\"x\":{\"a\":1},\"y\":[1,2,{\"b\":2}],\"z\":\"q\",\"scope\":\"a\",\"w\":1,\"scope\":\"b\"}", META);   // apart
    REFUSES("{\"redirect_uris\":[\"a\"],\"x\":\"}\",\"scope\":\"a\",\"x\":2,\"scope\":\"b\"}", META);
    TAKES("{\"redirect_uris\":[\"a\"],\"x\":{\"scope\":1},\"y\":{\"scope\":2}}");           // nested names are not members
    TAKES("{\"redirect_uris\":[\"a\"],\"Scope\":1,\"scope\":\"b\",\"SCOPE\":2}");            // names are case-sensitive
}

static void register_not_json(void) {
    cb_oauth_register_req r;
    REFUSES("", META);
    REFUSES(" ", META);
    REFUSES("null", META);
    REFUSES("[]", META);
    REFUSES("[{\"redirect_uris\":[\"a\"]}]", META);
    REFUSES("\"redirect_uris\"", META);
    REFUSES("42", META);
    REFUSES("{", META);
    REFUSES("{\"redirect_uris\":[\"a\"]", META);
    REFUSES("{\"redirect_uris\":[\"a\"]}}", META);
    REFUSES("{\"redirect_uris\":[\"a\"]} x", META);
    REFUSES("{\"redirect_uris\":[\"a\"],}", META);
    REFUSES("{redirect_uris:[\"a\"]}", META);
    REFUSES("{'redirect_uris':['a']}", META);
    REFUSES("{\"redirect_uris\":[\"a\" \"b\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"x\":nul}", META);
    REFUSES("{\"redirect_uris\":[\"a\"],\"x\":01}", META);
    REFUSES("{\"redirect_uris\":[\"a\\q\"]}", META);
    REFUSES("{\"redirect_uris\":[\"a\x01\"]}", META);
    T_EQ_INT(cb_js_oauth_register(NULL, 0, &r), META);
    T_CHECK(r.why != NULL);
    T_EQ_INT(cb_js_oauth_register(NULL, 5, &r), META);
    // nesting deeper than util/json reads
    char deep[400];
    int at = snprintf(deep, sizeof deep, "{\"redirect_uris\":[\"a\"],\"x\":");
    for (int i = 0; i < 70; i++) deep[at++] = '[';
    for (int i = 0; i < 70; i++) deep[at++] = ']';
    strcpy(deep + at, "}");
    REFUSES(deep, META);
    at = snprintf(deep, sizeof deep, "{\"redirect_uris\":[\"a\"],\"x\":");
    for (int i = 0; i < 40; i++) deep[at++] = '[';
    for (int i = 0; i < 40; i++) deep[at++] = ']';
    strcpy(deep + at, "}");
    TAKES(deep);
}

int main(void) {
    T_RUN(resource_metadata);
    T_RUN(server_metadata);
    T_RUN(token_body);
    T_RUN(error_body);
    T_RUN(registration_body);
    T_RUN(escapes_everywhere);
    T_RUN(register_takes);
    T_RUN(register_lengths);
    T_RUN(register_redirect_uris);
    T_RUN(register_members);
    T_RUN(register_duplicates);
    T_RUN(register_not_json);
    return T_DONE();
}
