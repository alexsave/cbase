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
#include <stdint.h>

// How long a registered client is kept unused (store.h cb_oauth_client_row expires_at): every use
// moves it on (oauth_client_touch, at consent and at /token after a code exchange or a refresh).
#define CB_OAUTH_CLIENT_KEEP_MS (30LL * 24 * 3600 * 1000)

// The issuer into out. false when the public URL is empty or does not fit.
bool cb_oauth_issuer(const cb_ctx *ctx, char *out, size_t cap);

// BEHIND A PATH PREFIX. An issuer may carry a path (https://host/openloops) when a proxy in front of the app strips
// that prefix. Three things then depend on the path, and each has ONE owner here:
//   - the endpoint URLs a client or a browser is sent to (cb_oauth_endpoint_url): the issuer and the endpoint's path,
//     so a page's form posts back inside the prefix;
//   - the well-known documents' paths (cb_oauth_issuer_path): RFC 9728 section 3.1 and RFC 8414 section 3.1 insert the
//     well-known segment between the host and the path, so the app is also asked for
//     /.well-known/oauth-authorization-server<issuer path> and /.well-known/oauth-protected-resource<issuer path><resource path>;
//   - the URL a 401 names for the resource's metadata (cb_oauth_prm_url).
#define CB_OAUTH_WELL_KNOWN_PRM "/.well-known/oauth-protected-resource"
#define CB_OAUTH_WELL_KNOWN_AS  "/.well-known/oauth-authorization-server"

// The path of the issuer ("/openloops", or "" when it has none) into out. false when there is no issuer or it does not fit.
bool cb_oauth_issuer_path(const cb_ctx *ctx, char *out, size_t cap);

// The server's endpoints, each at the issuer plus its fixed path.
typedef enum {
    CB_OAUTH_EP_AUTHORIZE,
    CB_OAUTH_EP_TOKEN,
    CB_OAUTH_EP_REGISTER,
    CB_OAUTH_EP_REVOKE,
} cb_oauth_endpoint;

// The absolute URL of an endpoint (the issuer, then "/authorize", "/token", "/register" or "/revoke")
// into out. false
// when there is no issuer or the URL does not fit. The metadata document and the pages' form actions both read it here.
bool cb_oauth_endpoint_url(const cb_ctx *ctx, cb_oauth_endpoint ep, char *out, size_t cap);

// Where a client finds the resource's metadata (RFC 9728 section 3.1): the issuer's scheme and authority, then
// "/.well-known/oauth-protected-resource", then the resource URL's path (the issuer's path and the resource path).
// With no issuer path that is the issuer, the well-known segment and the resource path, as it always was. This is what a
// 401's resource_metadata names. false when there is no issuer or the URL does not fit.
bool cb_oauth_prm_url(const cb_ctx *ctx, char *out, size_t cap);

// THE PASSKEYS' RELYING PARTY (docs/OAUTH.md, "Passkeys"; auth/webauthn.h). The RP ID is the issuer's host in
// lowercase, with no port and no path (WebAuthn's RP ID is a domain); the origin is the issuer's scheme, host and port
// as a browser serializes an origin (lowercase, the scheme's default port dropped), which clientDataJSON's origin must
// equal byte for byte. Under a path prefix both are the host's: a passkey belongs to the host, as a cookie would.
// false when there is no issuer, it is not an http(s) URL, or either does not fit.
bool cb_oauth_passkey_rp(const cb_ctx *ctx, char *rp_id, size_t rp_cap, char *origin, size_t origin_cap);

// Is this RP ID (as cb_oauth_passkey_rp writes it) an IP address? A browser refuses one as an RP ID, so passkeys cannot
// work on such an issuer; boot says so (routes.c).
bool cb_oauth_rp_id_is_address(const char *rp_id);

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

// SHA-256 of the NUL-ended text, lowercase hex, into out (65 bytes): how a client secret, a code and a refresh
// token are kept and compared (store.h), so every one is hashed in this place.
void cb_oauth_sha256_hex(const char *s, char out[65]);

// Is `id` shaped like a client id this server draws: "c_" and 22 base64url characters.
bool cb_oauth_client_id_valid(const char *id);

// ---- the signed form tokens (no cookie, no server state) ------------------------------------------------
//
// The login page and the consent page each carry one hidden `csrf` field: base64url(kind u8 | expires i64 big
// endian (seconds) | HMAC-SHA256(key, kind | expires | bind | user)). The key is HMAC-SHA256(jwt_secret,
// "cbase oauth form v1"), never the secret itself, so a form token and an access token cannot stand for each
// other. `bind` is the SHA-256 of the authorization request (cb_oauth_form_bind), so a token shown for one
// request is no token for another; `user` is "" for a login form and the signed-in account's id for the consent
// form, so a consent token made for one account is no token for another.
typedef enum {
    CB_OAUTH_FORM_LOGIN = 1,     // the login (and sign-up) form; valid CB_OAUTH_FORM_LOGIN_S
    CB_OAUTH_FORM_CONSENT = 2,   // the consent form, after a password check; valid CB_OAUTH_FORM_CONSENT_S
    CB_OAUTH_FORM_CODES = 3,     // "I saved these codes", after a sign-up that made recovery codes; CB_OAUTH_FORM_CODES_S
    CB_OAUTH_FORM_RESET = 4,     // the new password after the operator's reset, after the one-time password; CB_OAUTH_FORM_RESET_S
} cb_oauth_form_kind;
#define CB_OAUTH_FORM_LOGIN_S   (15 * 60)
#define CB_OAUTH_FORM_CONSENT_S (5 * 60)
#define CB_OAUTH_FORM_CODES_S   (30 * 60)   // time to write ten codes down
#define CB_OAUTH_FORM_RESET_S   (15 * 60)
#define CB_OAUTH_FORM_TOKEN_MAX 64   // the characters of a token (55), with the NUL and room

// The binding of an authorization request: SHA-256 of "client_id\nredirect_uri\nchallenge\nresource\nscope\nstate"
// (each as the request carries it, "" for an absent one).
void cb_oauth_form_bind(const char *client_id, const char *redirect_uri, const char *challenge, const char *resource,
                        const char *scope, const char *state, uint8_t out[32]);
// A token of `kind` for `bind` and `user_id` ("" or NULL: none), good until expires_s (seconds since the epoch),
// into out (a NUL-ended string of at most CB_OAUTH_FORM_TOKEN_MAX - 1 characters). false when the secret is
// empty, `kind` is unknown or out is too small.
bool cb_oauth_form_token(const cb_ctx *ctx, cb_oauth_form_kind kind, const uint8_t bind[32], const char *user_id,
                         int64_t expires_s, char *out, size_t cap);
// Is `token` one of `kind`, for exactly this `bind` and `user_id`, not past its expiry at now_s? The compare of the
// MAC is constant time; a token that is not the canonical text of its bytes, is truncated or padded, or has any
// byte changed is refused. false for NULL.
bool cb_oauth_form_verify(const cb_ctx *ctx, cb_oauth_form_kind kind, const char *token, const uint8_t bind[32],
                          const char *user_id, int64_t now_s);

// FOR AN APP'S OWN ROUTE (an MCP endpoint at the resource path): call it first, and go on only when it
// answers true (RFC 6750, RFC 9728 section 5.1, the MCP authorization spec). `scope` is the scopes the
// route needs, blank-separated, every one required (NULL or "": none); `who` (may be NULL) gets the
// token's user, with its aud and scope. On false the answer is written into res:
//   - no token, or a token that is invalid, expired, revoked, of a session that ended, a first-party
//     token, or one whose audience is not this resource: 401 with WWW-Authenticate
//     Bearer [error="invalid_token", ]resource_metadata="<cb_oauth_prm_url>"[, scope="<scope>"];
//     error= only when a token was presented (RFC 6750 3.1);
//   - a valid token that lacks a scope: 403 with Bearer error="insufficient_scope", scope="<scope>",
//     resource_metadata="...";
//   - the check could not run (the store, the loop): 5xx or the same request again on the pool, never
//     401, so a failed check never signs a client out;
//   - the app did not declare cb_app.oauth_server: 503, logged (a misconfiguration).
// Every answer is Cache-Control: no-store.
bool cb_oauth_require(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res, const char *scope, cb_user *who);

#endif
