// oauth.h - the OAuth authorization server's logic, with no HTTP (oauth_http.h has the routes):
// the values derived from the configuration, a registered client's lookup and creation, and the
// scope rule (docs/history/OAUTH_PLAN.md sections 3 and 5).
//
// THE ISSUER is CBASE_PUBLIC_URL with its trailing slashes removed, as the configuration gave it.
// THE RESOURCE is the issuer plus CBASE_OAUTH_RESOURCE_PATH in the canonical form of RFC 8707
// section 2 (a client sends it as the `resource` parameter and the metadata names it): lowercase
// scheme and host, the default port dropped, no trailing slash, no fragment. Whatever a client
// presents is compared against that one string; RFC 8707 says an implementation SHOULD accept the
// upper-case scheme and host spelling of it too, and that is the one variant accepted.
#ifndef CB_OAUTH_H
#define CB_OAUTH_H

#include "core_json.h"
#include "auth/auth.h"
#include "ctx.h"
#include "net/http.h"
#include "store/store.h"

#include <stdbool.h>
#include <stddef.h>

// How long a registered client is kept unused (store.h cb_oauth_client_row expires_at): every use
// moves it on (oauth_client_touch, by /authorize and /token).
#define CB_OAUTH_CLIENT_KEEP_MS (30LL * 24 * 3600 * 1000)

// The issuer into out. false when the public URL is empty or does not fit.
bool cb_oauth_issuer(const cb_ctx *ctx, char *out, size_t cap);

// RFC 8707 canonical form of an absolute http(s) URL, into out: the scheme and host in lowercase,
// a port written as given unless it is the scheme's default (80, 443), no trailing slash on the
// path (a path of only slashes is none), the path itself as given (a path is case-sensitive).
// false (out empty) for anything else: no scheme or authority, a scheme but http and https, a
// fragment, a query, userinfo, an empty host, a bad port, a byte outside printable ASCII, a quote
// or backslash, or a result that does not fit cap. A query is refused rather than dropped: no
// resource of this server has one, and dropping it would answer a different URL as if it were this.
bool cb_oauth_canonical_resource(const char *url, char *out, size_t cap);

// This server's resource: the canonical form of the issuer and the resource path. false when the
// issuer is none, or the result is not a resource (cb_oauth_canonical_resource).
bool cb_oauth_resource(const cb_ctx *ctx, char *out, size_t cap);

// Is `presented` this server's resource: its canonical form byte for byte, or the same with the
// scheme and host in any case. Nothing else: not a trailing slash, a query, a fragment, a default
// port written out, or a path in another case. false for NULL, and when the server has no resource.
bool cb_oauth_resource_matches(const cb_ctx *ctx, const char *presented);

// Scopes are blank-separated tokens. Does the set `have` hold every token of `need`? An empty or
// NULL `need` holds. A token is compared exactly, as a whole.
bool cb_oauth_scope_has_all(const char *have, const char *need);

// THE ONE LOOKUP OF A CLIENT (CIMD would slot in here): CB_OK and the row, CB_E_NOT_FOUND when the
// id is unknown or its row expired, CB_E_INVALID for an id that is not one this server draws, or the
// store's failure. An id with a bad shape never reaches the store.
int cb_oauth_client_find(cb_ctx *ctx, const char *client_id, cb_oauth_client_row *out);

// A client as POST /register made it: the row as stored, and the secret in the clear (the one
// time it exists; "" for a public client).
typedef struct {
    cb_oauth_client_row row;
    char                secret[48];
} cb_oauth_registered;

// Creates and stores the client the (already read) registration request describes: a new id
// "c_" and 22 base64url characters of 16 random bytes, for client_secret_post and _basic a 32-byte
// random secret kept as its SHA-256, expires_at one retention from now. CB_OK and *out, or the
// store's failure. The redirect URIs are NOT judged here (redirect.h, the route's rule).
int cb_oauth_register_client(cb_ctx *ctx, const cb_oauth_register_req *q, cb_oauth_registered *out);

// Is `id` shaped like a client id this server draws: "c_" and 22 base64url characters.
bool cb_oauth_client_id_valid(const char *id);

// FOR AN APP'S OWN ROUTE (an MCP endpoint at the resource path): call it first, and go on only when it
// answers true (RFC 6750, RFC 9728 section 5.1, the MCP authorization spec). `scope` is the scopes the
// route needs, blank-separated, every one required (NULL or "": none); `who` (may be NULL) gets the
// token's user, with its aud and scope. On false the answer is written into res:
//   - no token, or a token that is invalid, expired, revoked, of a session that ended, a first-party
//     token, or one whose audience is not this resource: 401 with WWW-Authenticate
//     Bearer [error="invalid_token", ]resource_metadata="<issuer>/.well-known/oauth-protected-resource
//     <resource path>"[, scope="<scope>"]; error= only when a token was presented (RFC 6750 3.1);
//   - a valid token that lacks a scope: 403 with Bearer error="insufficient_scope", scope="<scope>",
//     resource_metadata="...";
//   - the check could not run (the store, the loop): 5xx or the same request again on the pool, never
//     401, so a failed check never signs a client out;
//   - the app did not declare cb_app.oauth_server: 503, logged (a misconfiguration).
// Every answer is Cache-Control: no-store.
bool cb_oauth_require(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res, const char *scope, cb_user *who);

#endif
