// core_json.h - the JSON the core speaks: the admin console's API, and an
// identity provider's (OpenID Connect: an ID token's header and claims, its
// published keys, its token endpoint's answer, and the client secret the
// platform signs for it), and the OAuth 2.1 authorization server's (RFC 7591
// registration, RFC 8414 and 9728 metadata, token and error bodies), and the Model Context Protocol's
// JSON-RPC (mcp/mcp.h: the strict edge parse, the argument getters, every answer). The one JSON file of the core; the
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
#include "mcp/mcp.h"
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
// POST invites' body {"n"} (1 when the body is empty or has no n): false when n is there and is no integer.
bool cb_js_admin_invites_body(const char *body, size_t n, int64_t *count);
// POST invites: {"invites":[code..],"expires_at"} (ms), the codes shown this once.
int  cb_js_admin_invites(cb_buf *out, const char *const *codes, int n, int64_t expires_at);
// POST users/reset: {"id","one_time_password"}, the password shown this once.
int  cb_js_admin_reset(cb_buf *out, const char *id, const char *one_time);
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

// =====================================================================================
// THE MODEL CONTEXT PROTOCOL (mcp/mcp.h; mcp.c holds the logic and never sees JSON). JSON-RPC 2.0
// as MCP's Streamable HTTP carries it, one message per POST. The getters, the iteration, the
// arg_* helpers and the result calls that mcp.h declares are defined in core_json.c too.

// JSON-RPC's error codes.
#define CB_MCP_ERR_PARSE     (-32700)
#define CB_MCP_ERR_INVALID   (-32600)
#define CB_MCP_ERR_NO_METHOD (-32601)
#define CB_MCP_ERR_PARAMS    (-32602)
#define CB_MCP_ERR_INTERNAL  (-32603)

#define CB_MCP_METHOD_MAX 64   // a method's bytes; a longer one is no method this server knows

typedef enum {
    CB_JS_MCP_REQUEST = 1,   // a method and an id: answered with a result or an error
    CB_JS_MCP_NOTIFICATION,  // a method and no id: 202
    CB_JS_MCP_RESPONSE,      // no method, a result or an error: a client's answer, 202
    CB_JS_MCP_BAD_JSON,      // not strict JSON: -32700, null id
    CB_JS_MCP_BAD_RPC,       // strict JSON, and not one JSON-RPC 2.0 message: -32600, null id
} cb_js_mcp_kind;

typedef struct {
    cb_js_mcp_kind kind;
    cb_span        id;                            // the id's bytes as sent (a string keeps its quotes); n 0 for none
    char           method[CB_MCP_METHOD_MAX + 1]; // unescaped; "" for a response, or one too long or holding a NUL
    cb_mcp_val     params;                        // absent: n 0
} cb_js_mcp_msg;

// THE STRICT EDGE PARSE of a request body, a recursive descent of its own (cb_json_valid is the
// tolerant reader's, deeper and blind to encodings). BAD_JSON for: anything but one RFC 8259 value
// with whitespace around it; a string with a raw control byte, a bad escape, invalid UTF-8 (an
// overlong form, a surrogate's code point, past U+10FFFF, a cut sequence), a lone low surrogate
// escape or a high one not followed by a low one; a key twice in one object (compared unescaped:
// each object's keys are collected, sorted and their neighbours compared); containers nested
// deeper than CB_MCP_DEPTH_MAX (the top object is depth 1). BAD_RPC for a value that is no object
// (a batch is an array), "jsonrpc" not the string "2.0", an id that is not a string or a number, a
// method that is not a string, or neither a method nor a result or an error. CB_OK, or CB_E_NOMEM.
int cb_js_mcp_parse(const char *body, size_t n, cb_js_mcp_msg *out);

// The strict rules alone, over any bytes: is this one strict JSON value? (the fuzz target's oracle)
// CB_OK, CB_E_INVALID, or CB_E_NOMEM.
int cb_js_mcp_strict(const char *p, size_t n);

// A string value's decoded length in *len: CB_OK; CB_E_INVALID for no string, or one holding a NUL.
int cb_js_mcp_str_len(cb_mcp_val v, size_t *len);

// The JSON Schema name of one CB_MCP_* kind ("string", "integer", ...), or NULL for anything that is not
// exactly one kind. The one table of them: the input schema's "type" and a refusal's "must be string or
// null" both read it, in the order of the bits.
const char *cb_js_mcp_kind_name(unsigned kind);

// A strict object's first member whose name is none of props' (unescaped, into name with a NUL,
// cut at a whole UTF-8 sequence to fit): true, or false when every member is known.
bool cb_js_mcp_first_unknown(cb_mcp_val obj, const cb_mcp_param *props, int n_props, char *name, size_t cap);

// A tool's result, as the tool and mcp_before write it (mcp.h's result calls).
cb_mcp_result *cb_js_mcp_result_new(void);   // NULL when out of memory
void           cb_js_mcp_result_free(cb_mcp_result *r);
// The message cb_mcp_bad_args set, or NULL.
const char    *cb_js_mcp_result_bad_args(const cb_mcp_result *r);
// cb_mcp_fail was called.
bool           cb_js_mcp_result_failed(const cb_mcp_result *r);

// THE ANSWERS: each a whole JSON-RPC response appended to b, with the id's bytes as the request
// sent them (n 0: null). CB_OK, or CB_E_NOMEM.
int cb_js_mcp_error(cb_buf *b, cb_span id, int code, const char *message);
// Who the server says it is (MCP 2025-11-25, Implementation). NULL for what is left out; name and version are always there.
typedef struct {
    const char *name, *title, *version, *description, *website;
    const unsigned char *icon_png;   // one icon, a whole PNG that cb_mcp_check passed
    size_t icon_len;
} cb_js_mcp_server;
// initialize: {protocolVersion, capabilities {tools {}}, serverInfo {name, title?, version, description?, websiteUrl?,
// icons? [{src: a data: URL, mimeType, sizes}]}, instructions?}.
int cb_js_mcp_initialize(cb_buf *b, cb_span id, const char *protocol_version, const cb_js_mcp_server *who, const char *instructions);
int cb_js_mcp_empty_result(cb_buf *b, cb_span id);   // ping: {}
// tools/list: {tools: [{name, title?, description?, annotations {readOnlyHint, destructiveHint,
// idempotentHint}, inputSchema}..]} in table order.
int cb_js_mcp_tools_list(cb_buf *b, cb_span id, const cb_mcp_tool *tools, int n);
// One tool's inputSchema alone, appended to b: {"type":"object","properties":{..},"required":[..]}
// (required left out when nothing is). A parameter is {"type": a name, or an array of names in
// the mask's order string, integer, number, boolean, object, array, null; "description"; "enum";
// "maxLength" or "maxItems"; "items"; an object's "properties", "required" and, when strict,
// "additionalProperties": false}.
int cb_js_mcp_input_schema(cb_buf *b, const cb_mcp_tool *tool);
// tools/call's answer: {content: [{type text, text}..], structuredContent?, isError}. CB_OK;
// CB_E_FULL when the result passed CB_MCP_RESULT_MAX; CB_E_INVALID when the tool misused the
// structured calls (a key inside an array, none inside an object, more ends than begins, deeper
// than the writer goes); CB_E_NOMEM. Nothing is appended but on CB_OK.
int cb_js_mcp_call_result(cb_buf *b, cb_span id, cb_mcp_result *r);

// =====================================================================================
// WebAuthn's client data (auth/webauthn.h): the clientDataJSON a browser hands back from
// navigator.credentials.create and .get, which the authenticator's signature covers. Read strictly
// (WebAuthn Level 3 sections 5.8.1 and 7.1 step 6, 7.2 step 10): a JSON object of at most
// CB_WA_CLIENT_DATA_MAX bytes, well-formed UTF-8, with
//   type         a string of at most 31 bytes (the caller compares it with "webauthn.create" or "webauthn.get");
//   challenge    a string of at most 127 bytes (base64url, which the caller decodes);
//   origin       a string of at most 255 bytes;
//   crossOrigin  absent, or true or false;
//   topOrigin    absent, or anything (its presence is reported; the caller refuses it).
// Other members are allowed (a browser may add some, and says a relying party must not compare the
// text against a template) but no member at the top level may appear twice, by any spelling.
// false, with out zeroed, for anything else.
#define CB_WA_CLIENT_DATA_MAX 2048
typedef struct {
    char type[32];
    char challenge[128];
    char origin[256];
    bool cross_origin;
    bool has_top_origin;
} cb_js_webauthn_client;
bool cb_js_webauthn_client_data(const char *json, size_t n, cb_js_webauthn_client *out);

#endif
