// core_json.h - the JSON the core speaks: the admin console's API, and an
// identity provider's (OpenID Connect: an ID token's header and claims, its
// published keys, its token endpoint's answer, and the client secret the
// platform signs for it), and the OAuth 2.1 authorization server's (RFC 7591
// registration, RFC 8414 and 9728 metadata, token and error bodies). The one JSON file of the core; the
// other is the AWS provider's aws_json.c (DynamoDB, the Lambda envelope, the
// IoT authorizer, the client's function URL event; and CloudFront's one XML
// shape). Both sit on the one low-level writer and reader (util/json.h), and
// core/test/unit_json_gate.c fails the build when JSON appears in any other file.
// Pure over buffers: no socket, no clock, no randomness.
#ifndef CB_CORE_JSON_H
#define CB_CORE_JSON_H

#include "auth/auth.h"
#include "store/store.h"
#include "cbase/app.h"
#include "util/str.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// =====================================================================================
// The admin console's API (admin/admin.c; admin.h lists the calls). JSON
// because the console is a browser page we own and JSON is what fetch reads.
// Times are cb_iso8601's spelling, null for 0 or less.
//
// A list answer is written as it streams out of the store: a *_begin opens
// the document (NULL when out of memory), the matching adds append one
// element each, and *_end closes it, frees the stream and returns CB_OK, or
// CB_E_NOMEM when the document did not encode. A stream is always ended,
// even when the store failed and the document is thrown away.
typedef struct cb_js_stream cb_js_stream;

// The function's AWS console pages under Lambda; lambda NULL writes
// "links": null (outside Lambda).
typedef struct {
    const char *lambda, *logs_insights, *dynamodb, *backups;
} cb_js_admin_links;

typedef struct {
    const char *version, *mode, *store, *table, *public_url;
    int64_t     uptime_s, started_ms, requests, errors_5xx;
    bool        conns_known;             // serve: the process holds the sockets
    int64_t     http_conns, ws_conns;
    int64_t     app_count;               // the app's counter (cbase/app.h admin_count); < 0: null
    const char *app_count_label;         // its label, NULL: null
    uint64_t    throttled, gave_up;      // store.h cb_store_throttles
    bool        continuous_backup;       // DynamoDB: point-in-time recovery
    int64_t     last_backup_ms;          // SQLite: the newest backup file, 0 for none
    int64_t     pid, max_rss_kb, cpu_user_ms, cpu_sys_ms;
    cb_js_admin_links links;
} cb_js_admin_overview;
int cb_js_admin_overview_write(cb_buf *out, const cb_js_admin_overview *o);

// GET collections: {"store","collections":[name..]}.
cb_js_stream *cb_js_admin_collections_begin(cb_buf *out, const char *store);
void          cb_js_admin_collections_add(cb_js_stream *s, const char *name);
int           cb_js_admin_collections_end(cb_js_stream *s);

// One store row as an object of strings (a NULL name is "?", a NULL value
// null): the element of browse's and query's "rows".
void cb_js_admin_row(cb_js_stream *s, int n, const char *const *names, const char *const *values);
// GET browse: {"collection","rows":[..],"next"}.
cb_js_stream *cb_js_admin_browse_begin(cb_buf *out, const char *collection);
int           cb_js_admin_browse_end(cb_js_stream *s, const char *next);
// POST query: {"dialect","write_allowed","rows":[..],"truncated"}.
cb_js_stream *cb_js_admin_query_begin(cb_buf *out, const char *dialect, bool write_allowed);
int           cb_js_admin_query_end(cb_js_stream *s, bool truncated);
// POST query's body {"statement","confirm"}: false when statement is missing,
// not a string, or does not fit (stmt has room for the whole body); confirm
// "" when absent or too long for its buffer.
bool cb_js_admin_query_body(const char *body, size_t n, char *stmt, size_t stmt_cap, char *confirm, size_t confirm_cap);

// GET users: {"users":[{id,email,username,created_at,last_sign_in_at}..],
// "offset","next_offset"} (next_offset < 0: null).
cb_js_stream *cb_js_admin_users_begin(cb_buf *out);
void          cb_js_admin_users_add(cb_js_stream *s, const cb_user_row *u);
int           cb_js_admin_users_end(cb_js_stream *s, int64_t offset, int64_t next_offset);
// POST users/delete's body {"id"}: false when id is missing or does not fit.
bool cb_js_admin_id_body(const char *body, size_t n, char *id, size_t cap);
// {"deleted": id} and {"written": path}.
int  cb_js_admin_deleted(cb_buf *out, const char *id);
int  cb_js_admin_written(cb_buf *out, const char *path);

// GET panels: {"panels":[{name,title,blurb,list,query,next,detail}..]}, the app's
// (cbase/app.h cb_admin_panel), absent fields null.
int cb_js_admin_panels_write(cb_buf *out, const cb_admin_panel *p, int n);

// GET logs: {"last_seq","entries":[{seq,at,level,module,msg}..],"links"}.
cb_js_stream *cb_js_admin_logs_begin(cb_buf *out, uint64_t last_seq);
void          cb_js_admin_logs_add(cb_js_stream *s, uint64_t seq, int64_t at_ms, const char *level, const char *module,
                                   const char *msg);
int           cb_js_admin_logs_end(cb_js_stream *s, const cb_js_admin_links *links);

// GET config: {"mode","store","table","allowed_origins","aws_region",
// "function_name","settings":[{name,value,secret}..]}.
typedef struct {
    const char *mode, *store, *table, *allowed_origins, *aws_region, *function_name;
} cb_js_admin_config;
cb_js_stream *cb_js_admin_config_begin(cb_buf *out, const cb_js_admin_config *c);
void          cb_js_admin_config_add(cb_js_stream *s, const char *name, const char *value, bool secret);
int           cb_js_admin_config_end(cb_js_stream *s);

// GET backups: SQLite's VACUUM INTO files ({"store","kind":"vacuum_into",
// "dir","files":[{name,size,at}..],"links"}), or DynamoDB's point-in-time
// recovery explained ({"store","kind":"pitr","explain","links"}).
typedef struct {
    const char *name;
    int64_t     size, mtime_ms;
} cb_js_admin_backup;
typedef struct {
    const char               *store;
    bool                      sqlite;
    const char               *dir;        // sqlite
    const char               *explain;    // not sqlite
    const cb_js_admin_backup *files;
    int                       n_files;
    cb_js_admin_links         links;
} cb_js_admin_backups;
int cb_js_admin_backups_write(cb_buf *out, const cb_js_admin_backups *b);

// =====================================================================================
// OpenID Connect (auth/oidc.h): the provider sets these shapes. Every reader is
// strict in what it returns and bounded by its caller's buffers: a field that
// is missing, of another type, or longer than its buffer is a refusal, never a
// truncation.

// An ID token's header: {"alg","kid"} (both strings). false when either is
// missing or does not fit.
bool cb_js_oidc_header(const char *json, size_t n, char *alg, size_t alg_cap, char *kid, size_t kid_cap);

#define CB_OIDC_AUD_MAX   4     // audiences read from an "aud" array
#define CB_OIDC_SUB_MAX   255   // a subject's bytes
#define CB_OIDC_STR_MAX   255   // a client id, an issuer, a hashed nonce
// The latest exp or iat a token may state, in seconds since the epoch: 9999-12-31T23:59:59Z, the
// last second with a four-digit year. A token lives minutes, so no real one comes near it, and
// it leaves room for the arithmetic every reader does on these claims: the skew added or taken
// away, and the change to milliseconds ((CB_OIDC_TIME_MAX + skew) * 1000 + 1000 is about 2.5e14,
// far inside int64). The earliest is 0, the epoch.
#define CB_OIDC_TIME_MAX  253402300799LL
typedef struct {
    char    iss[CB_OIDC_STR_MAX + 1];
    char    sub[CB_OIDC_SUB_MAX + 1];
    char    aud[CB_OIDC_AUD_MAX][CB_OIDC_STR_MAX + 1];   // "aud" a string (one) or an array (its first four)
    int     n_aud;
    int64_t exp, iat;                                  // seconds since the epoch
    char    nonce[CB_OIDC_STR_MAX + 1];                // "" when absent
    char    email[CB_EMAIL_MAX + 1];                   // "" when absent
    bool    email_verified;                            // true, or the string "true"
    bool    private_email;                             // "is_private_email": true or "true"
} cb_oidc_claims;
// An ID token's claims. iss, sub, aud, exp and iat must be there and of their
// type (exp and iat integers from 0 to CB_OIDC_TIME_MAX); nonce and email are
// optional strings. false otherwise, or when a field does not fit.
bool cb_js_oidc_claims(const char *json, size_t n, cb_oidc_claims *out);

// A provider's key set ({"keys":[{kty,kid,use,alg,n,e},..]}): fn is called once
// per key of kty "RSA" whose use (when given) is "sig" and alg (when given)
// "RS256", with its kid and its modulus and exponent as base64url text; a key
// any of those does not fit is skipped. The keys handed on, or -1 when the
// document is not a key set. fn answers false to stop.
#define CB_JWKS_KID_MAX 128
#define CB_JWKS_N_MAX   1400   // base64url of a 8192-bit modulus is 1366
typedef bool (*cb_jwks_fn)(const char *kid, const char *n_b64, const char *e_b64, void *ud);
int cb_js_jwks_each(const char *json, size_t n, cb_jwks_fn fn, void *ud);

// The token endpoint's answer: {"refresh_token","id_token",..} on success, or
// {"error"} (copied into error, "" when absent). refresh and id_token are ""
// when absent. false when the document is not an object or a field does not fit.
bool cb_js_oidc_token_reply(const char *json, size_t n, char *refresh, size_t refresh_cap, char *id_token, size_t id_cap,
                            char *error, size_t error_cap);

// A client secret's two JSON parts, as the provider asks for them: the header
// {"alg":"ES256","kid"} and the claims {"iss","iat","exp","aud","sub"}. CB_OK,
// or CB_E_NOMEM.
int cb_js_es256_header(cb_buf *out, const char *kid);
int cb_js_client_secret_claims(cb_buf *out, const char *iss, int64_t iat, int64_t exp, const char *aud, const char *sub);

// =====================================================================================
// OAUTH 2.1 AUTHORIZATION SERVER (oauth/, docs/history/OAUTH_PLAN.md). The RFCs set these shapes:
// RFC 9728 (the protected resource's metadata), RFC 8414 (the server's), RFC 7591 (registration),
// RFC 6749 sections 5.1 and 5.2 (token and error bodies). The writers append one document to `out`
// and answer CB_OK, or CB_E_NOMEM when it did not encode; every string is JSON-escaped, and a NULL
// optional string is left out of the document (never written as null). `scopes` is a text of
// scope tokens separated by single blanks, written as an array ("" or NULL: an empty array).

// RFC 9728: {"resource","authorization_servers":[as],"scopes_supported":[..],
// "bearer_methods_supported":["header"]}.
int cb_js_oauth_resource_metadata(cb_buf *out, const char *resource, const char *authorization_server, const char *scopes);

// RFC 8414. The server speaks one flow, so the rest of the document is fixed text: response_types
// ["code"], grant_types ["authorization_code","refresh_token"], code_challenge_methods ["S256"],
// token and revocation endpoint auth methods ["none","client_secret_post","client_secret_basic"],
// authorization_response_iss_parameter_supported true (RFC 9207).
typedef struct {
    const char *issuer, *authorization_endpoint, *token_endpoint, *registration_endpoint, *revocation_endpoint;
    const char *scopes;
} cb_js_oauth_server;
int cb_js_oauth_server_metadata(cb_buf *out, const cb_js_oauth_server *m);

// RFC 6749 section 5.1: {"access_token","token_type":"Bearer","expires_in","refresh_token","scope"};
// refresh_token and scope are left out when NULL.
int cb_js_oauth_token(cb_buf *out, const char *access_token, int64_t expires_in_s, const char *refresh_token,
                      const char *scope);

// RFC 6749 section 5.2: {"error","error_description"}; the description is left out when NULL.
int cb_js_oauth_error(cb_buf *out, const char *error, const char *description);

// RFC 7591 section 3.2.1, a registered client's answer: {"client_id","client_id_issued_at",
// ["client_secret","client_secret_expires_at":0,]["client_name",]"redirect_uris","grant_types",
// "response_types":["code"],"token_endpoint_auth_method","application_type"["scope"]}. grant_types is
// ["authorization_code","refresh_token"], or ["authorization_code"] when refresh_token is false.
typedef struct {
    const char        *client_id;
    int64_t            issued_at_s;
    const char        *client_secret;     // NULL for a public client
    const char        *client_name;       // NULL: left out
    const char *const *redirect_uris;
    int                n_redirect_uris;
    bool               refresh_token;
    const char        *token_endpoint_auth_method;
    const char        *application_type;
    const char        *scope;             // NULL: left out
} cb_js_oauth_client;
int cb_js_oauth_registration(cb_buf *out, const cb_js_oauth_client *c);

// RFC 7591 section 3.1, a registration request. The reader is strict in what it returns: every
// member is checked, out holds only what passed, and a refusal says which RFC 7591 error to answer
// with (section 3.2.2) and, in out->why, a sentence for error_description.
#define CB_OAUTH_REGISTER_BODY_MAX  4096   // bytes of the request body
#define CB_OAUTH_REDIRECT_URIS_MAX  5      // redirect_uris entries
#define CB_OAUTH_REDIRECT_URI_MAX   255    // bytes of one
#define CB_OAUTH_CLIENT_NAME_MAX    100    // bytes of client_name
#define CB_OAUTH_SCOPE_MAX          256    // bytes of scope
typedef enum {
    CB_OAUTH_REG_OK = 0,
    CB_OAUTH_REG_INVALID_REDIRECT_URI,     // redirect_uris is missing, not 1..5 strings, or a string is too long or has a control byte
    CB_OAUTH_REG_INVALID_CLIENT_METADATA,  // anything else wrong with the document
} cb_oauth_reg_err;
typedef struct {
    char        redirect_uris[CB_OAUTH_REDIRECT_URIS_MAX][CB_OAUTH_REDIRECT_URI_MAX + 1];
    int         n_redirect_uris;
    char        client_name[CB_OAUTH_CLIENT_NAME_MAX + 1];   // "" when absent
    char        token_endpoint_auth_method[24];              // none, client_secret_post or client_secret_basic
    char        application_type[8];                         // web or native
    char        scope[CB_OAUTH_SCOPE_MAX + 1];               // "" when absent
    bool        refresh_token;                               // grant_types is absent or lists refresh_token
    const char *why;                                         // a static sentence on a refusal, else NULL
} cb_oauth_register_req;
// The name of an error for the error body: "invalid_redirect_uri" or "invalid_client_metadata".
const char *cb_oauth_reg_err_name(cb_oauth_reg_err e);
// Reads a registration request of n bytes. Taken: a JSON object of at most CB_OAUTH_REGISTER_BODY_MAX
// bytes (nesting as util/json allows) with
//   redirect_uris          required, an array of 1..5 non-empty strings of at most 255 bytes, no
//                          control bytes (their shape as URIs is oauth/redirect.h's to judge);
//   client_name            optional string of at most 100 bytes, well-formed UTF-8, no control bytes;
//   token_endpoint_auth_method  optional, one of none, client_secret_post, client_secret_basic. Absent
//                          is "none": RFC 7591 says client_secret_basic, but a client that names no
//                          method and gets a secret would not know to use it, and every MCP client
//                          is public, so absent is a public client (PKCE is the proof);
//   grant_types            optional array of 1..4 strings from authorization_code and refresh_token,
//                          authorization_code among them;
//   response_types         optional, exactly ["code"];
//   application_type       optional, web or native, default web;
//   scope                  optional string of at most 256 bytes, no control bytes.
// Members of any other name are ignored. Refused, as invalid_client_metadata unless stated: a body
// that is empty, too long, not valid JSON or not an object; a member above that is of another type
// (null too) or out of its rules; a known member given twice (also when one is spelled with an
// escape); out is zeroed then, but for why.
cb_oauth_reg_err cb_js_oauth_register(const char *body, size_t n, cb_oauth_register_req *out);

#endif
