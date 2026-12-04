// oauth_http.h - the OAuth authorization server's routes, registered when the app declares
// cb_app.oauth_server (docs/history/OAUTH_PLAN.md section 3): discovery, registration, the authorization
// endpoint (oauth_authorize.c, its pages in oauth_pages.h), the token endpoint and revocation (oauth_token.c).
//
//   GET  /.well-known/oauth-protected-resource            RFC 9728: the resource, its authorization
//   GET  /.well-known/oauth-protected-resource<path>      server and scopes (<path> is
//                                                         CBASE_OAUTH_RESOURCE_PATH, "/mcp" by default)
//   GET  /.well-known/oauth-authorization-server          RFC 8414: the endpoints, S256 only
//   POST /register                                        RFC 7591 dynamic client registration
//   GET  /authorize                                       the login page (or, for a request that is wrong
//                                                         after its client and redirect URI are right, a
//                                                         redirect with the error)
//   POST /authorize                                       the login, sign-up (CBASE_OAUTH_ALLOW_SIGNUP) and
//                                                         consent forms; a form up to 8192 bytes
//   POST /token                                           authorization_code and refresh_token; up to 4096 bytes
//   POST /revoke                                          RFC 7009; up to 4096 bytes
//   GET  /oauth/passkey.js                                the login page's script (passkey.js), registered only
//                                                         with CBASE_OAUTH_PASSKEYS=1 (docs/OAUTH.md "Passkeys")
//
// A request that names no registered client, or a redirect URI that is not byte-equal to a registered one,
// is answered with an error page and never a redirect. The /authorize pages carry the headers of
// oauth_pages.h; /token and /revoke answer Cache-Control: no-store, Pragma: no-cache and
// Access-Control-Allow-Origin: *.
//
// Every answer carries Cache-Control: no-store and none of these paths belongs in an app's cached_paths
// (the edge's key is the path alone). The two metadata documents are public and carry
// Access-Control-Allow-Origin: * of the handler's own, so a browser-based client reads them with a
// plain GET.
//
// CORS PREFLIGHTS. The router has no per-route CORS policy: an OPTIONS request is answered 200 only
// for an Origin the app lists (cbase/app.h cors_origins, CBASE_ALLOWED_ORIGINS), and its
// Access-Control-Allow-Headers is "authorization, content-type" (net/router.h). So a browser client
// that sends another header with a metadata request (MCP-Protocol-Version) or posts a registration
// from its own origin works only when the app lists that origin (or "*") in cors_origins, and a
// request header beyond those two is refused by the preflight; nothing here changes the router. The
// deployment's documentation says so; this server's answers do not depend on it.
//
// POST /register: Content-Type application/json, a body of at most 4096 bytes, at most
// CBASE_OAUTH_REGISTER_BURST registrations an hour from one address (rate_limits.h
// CB_LIMIT_REGISTER_IP, over the OAuth error body with Retry-After); every redirect URI must be
// registerable under CBASE_OAUTH_REDIRECT_ALLOW (oauth/redirect.h). 201 with the RFC 7591 document:
// the client_id, a client_secret (client_secret_post and _basic clients, shown once, kept only as its
// SHA-256), client_id_issued_at in seconds, client_secret_expires_at 0, the redirect URIs as sent.
// A refusal is 400 {"error":"invalid_client_metadata" | "invalid_redirect_uri","error_description"},
// 429 {"error":"temporarily_unavailable"}.
#ifndef CB_OAUTH_HTTP_H
#define CB_OAUTH_HTTP_H

#include "ctx.h"

// The routes above, added to ctx->router (routes.c registers them when cb_app.oauth_server is true). With
// CBASE_OAUTH_PASSKEYS=1 and a store that keeps no passkeys (store.h, its passkey entries NULL), CB_E_STATE and a log
// line naming the setting: the server does not start.
int cb_oauth_routes(cb_ctx *ctx);

#endif
