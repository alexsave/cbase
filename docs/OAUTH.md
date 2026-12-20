# OAuth 2.1 authorization server on cbase

Status: built and tested end to end, on the server (unit tests, a smoke over a real socket and a real database) and against the official MCP TypeScript SDK's client (section 10).
It has run against the SDK's client and not against Claude's own connector: that needs a public HTTPS host, and the steps for it are in [RUNBOOK.md](../RUNBOOK.md), "Running an MCP server with OAuth on your own machine".
The plan it was built from, with the spec research, is [docs/history/OAUTH_PLAN.md](history/OAUTH_PLAN.md).

## 1. What it is

cbase is an OAuth 2.1 authorization server for the app that links it.
An MCP client (Claude's custom connectors first) registers itself, sends the person to a login page and a consent page, gets tokens, and calls the app's protected route (`/mcp` by default) with them.
The people are the accounts the platform already has: a username and a password, the same rules, rate limits and lockout as `/v1/auth/signin`.
An app turns it on with `cb_app.oauth_server = true` and protects a route with one call, `cb_oauth_require` (section 4).
An app whose route is an MCP server of tools need not write it: `cb_app.mcp_tools` has the platform serve the tools at the resource path, behind this server and `cb_oauth_require` with the scope `mcp` (docs/PLATFORM.md section 2.13).

The pieces:

| Piece | Where |
|---|---|
| The routes, the protect helper, discovery, registration | `core/src/oauth/oauth_http.c` (`cb_oauth_routes`, `cb_oauth_require`), `core/src/oauth/oauth.h` |
| `GET` and `POST /authorize` (validation, login, consent, the code) | `core/src/oauth/oauth_authorize.c` |
| The pages (login, consent, error) and their headers | `core/src/oauth/oauth_pages.c` |
| Passkeys on the login page (section 4.2): the WebAuthn checks, the CBOR reader | `core/src/auth/webauthn.c`, `lib/cbor/cbor.c`, the steps in `oauth_authorize.c` |
| The browser client that runs the passkey ceremony (section 4.2) | `client/hosts/cdom/oauth_login/login.c`, built into `core/src/oauth/oauth_client.html` |
| `POST /token` and `POST /revoke`, client authentication | `core/src/oauth/oauth_token.c` |
| The pure parts: PKCE, redirect URIs, form and query parsing | `core/src/oauth/pkce.c`, `redirect.c`, `form.c` |
| The signed form tokens, the issuer, the resource, scopes, client lookup | `core/src/oauth/oauth.c` |
| The OAuth sessions (grants, `o1.` refresh tokens, revocation) | `core/src/auth/auth.c` (`cb_auth_oauth_begin`, `cb_auth_oauth_refresh`, `cb_auth_oauth_revoke_token`) |
| The access token, versions 1 and 2 | `core/src/auth/jwt.c` |
| The OAuth JSON (metadata, registration, token and error bodies) | `core/src/core_json.c`, the OAuth section |
| The rows | `core/src/store/store.h` (`cb_oauth_*_row`), `providers/local/sql/schema.sql`, `core/src/store/rows_auth.c` |
| The settings | `core/src/config.c` (`CBASE_OAUTH_*`, `CBASE_TRUSTED_PROXIES`) |
| The viewer address behind a proxy | `core/src/net/trusted_proxy.c`, `core/src/rate_limits.c` (`cb_viewer_key`) |
| The MCP server of tools at the resource path (`cb_app.mcp_tools`) | `core/src/mcp/mcp.c`, its JSON in `core/src/core_json.c` (docs/PLATFORM.md 2.13) |
| The example app | `example/mcp_todo/` |
| The tests | `core/test/unit_oauth*.c`, `core/test/unit_trusted_proxy.c`, the OAuth cases of `unit_auth.c`, `unit_jwt.c` and `core/test/conformance/auth.c`, `example/mcp_todo/test/smoke_mcp_todo.c`; for passkeys `core/test/unit_webauthn.c`, `unit_oauth_passkey.c`, `lib/cbor/cbor_test.c`, `providers/local/test/unit_schema13.c` |
| The fuzz targets | `core/fuzz/fz_oauth_authorize.c`, `fz_oauth_form.c`, `fz_oauth_register.c`, `fz_forwarded.c`; for passkeys `fz_cbor.c`, `fz_webauthn.c` |

## 2. The flow end to end

The numbers below are one client's walk, from the first call to a revoked token.
`<issuer>` is `CBASE_PUBLIC_URL`, for example `https://mcp.example.com`.
Every URL and header here was produced by the example app (`example/mcp_todo`) over a real socket.

1. The client calls the protected route before it holds a token.

    ```
    POST <issuer>/mcp
    ```

    The answer is `401`, with

    ```
    WWW-Authenticate: Bearer resource_metadata="<issuer>/.well-known/oauth-protected-resource/mcp", scope="mcp"
    ```

2. The client reads that URL: `GET <issuer>/.well-known/oauth-protected-resource/mcp` (the form at the bare path, `/.well-known/oauth-protected-resource`, answers the same).

    ```
    {"resource":"<issuer>/mcp","authorization_servers":["<issuer>"],"scopes_supported":["mcp"],"bearer_methods_supported":["header"]}
    ```

3. The client reads the server's own document, `GET <issuer>/.well-known/oauth-authorization-server`: the `issuer`, `authorization_endpoint`, `token_endpoint`, `registration_endpoint` and `revocation_endpoint` (each `<issuer>/authorize`, `/token`, `/register`, `/revoke`), `code_challenge_methods_supported ["S256"]`, `token_endpoint_auth_methods_supported ["none","client_secret_post","client_secret_basic"]`, `scopes_supported ["mcp","offline_access"]` and `authorization_response_iss_parameter_supported true`.

4. The client registers: `POST <issuer>/register`, `Content-Type: application/json`.

    ```
    {"client_name":"Demo","redirect_uris":["http://127.0.0.1:53119/callback"],"token_endpoint_auth_method":"none"}
    ```

    The answer is `201` with the client's `client_id` (`c_` and 22 characters), the name, the redirect URIs, `token_endpoint_auth_method`, `application_type` (`web` when the request named none) and, for `client_secret_post` and `client_secret_basic`, a `client_secret` shown that once.

5. The client keeps a random `code_verifier` and sends the person's browser to

    ```
    GET <issuer>/authorize?response_type=code&client_id=<id>&redirect_uri=<uri>&code_challenge=<S256 of the verifier>&code_challenge_method=S256&resource=<issuer>/mcp&scope=mcp&state=<state>
    ```

    The answer is the login page (`200`, HTML): the name that the client gave itself, the host that the browser goes back to, and a form with the request's fields as hidden inputs and a signed `csrf` token.

6. The person types a username and a password, and the browser posts the form: `POST <issuer>/authorize`, `Content-Type: application/x-www-form-urlencoded`, with `step=login`.
   A right password answers the consent page (`200`), naming the client, the host the browser is sent back to and what the access is.
   A wrong one answers the login page again with `401`.

7. The person presses Allow, and the browser posts `step=consent`, `decision=allow`, the hidden fields and the consent page's `csrf` and `user`.
   The answer is `302`:

    ```
    Location: <redirect_uri>?code=<code>&state=<state>&iss=<issuer>
    ```

   The code is 43 characters, used once, and valid for `CBASE_OAUTH_CODE_TTL_S` seconds (60).
   Deny answers the same redirect with `error=access_denied`.

8. The client exchanges the code: `POST <issuer>/token`, `Content-Type: application/x-www-form-urlencoded`.

    ```
    grant_type=authorization_code&code=<code>&redirect_uri=<uri>&client_id=<id>&code_verifier=<verifier>&resource=<issuer>/mcp
    ```

    The answer is `200`:

    ```
    {"access_token":"...","token_type":"Bearer","expires_in":3600,"refresh_token":"o1....","scope":"mcp"}
    ```

9. The client calls the route with `Authorization: Bearer <access_token>` and `cb_oauth_require` lets it through.

10. At the end of `expires_in` the client refreshes: `POST <issuer>/token` with `grant_type=refresh_token&refresh_token=<o1. token>&client_id=<id>`.
    The answer has the same shape, with a new pair; the old refresh token is spent.

11. To end the access the client revokes: `POST <issuer>/revoke` with `token=<access or refresh token>&client_id=<id>`.
    The answer is `200` with an empty body.
    The access token then gets `401 invalid_token` at the route, and the refresh token gets `invalid_grant` at `/token`.

## 3. Each endpoint

Every answer of these routes carries `Cache-Control: no-store`.
The three form-bodied routes read `application/x-www-form-urlencoded` only.

### 3.1 Discovery

| Method and path | Answer |
|---|---|
| `GET /.well-known/oauth-protected-resource` and `GET /.well-known/oauth-protected-resource<CBASE_OAUTH_RESOURCE_PATH>` (and, when the issuer has a path, `GET /.well-known/oauth-protected-resource<issuer path><CBASE_OAUTH_RESOURCE_PATH>`) | RFC 9728 document: `resource`, `authorization_servers` (the issuer), `scopes_supported` (`CBASE_OAUTH_SCOPES`), `bearer_methods_supported ["header"]` |
| `GET /.well-known/oauth-authorization-server` (and, when the issuer has a path, `GET /.well-known/oauth-authorization-server<issuer path>`) | RFC 8414 document (section 2, step 3); `offline_access` is listed here only |

Both are `200` with `Content-Type: application/json` and `Access-Control-Allow-Origin: *`.
`503` when `CBASE_PUBLIC_URL` is empty or unusable.

### 3.2 `POST /register` (RFC 7591)

- Input: `Content-Type: application/json`, a body of at most 4096 bytes, a JSON object.
  `redirect_uris` is required (1 to 5 strings of at most 255 bytes).
  Optional: `client_name` (at most 100 bytes), `token_endpoint_auth_method` (`none`, `client_secret_post`, `client_secret_basic`; absent means `none`), `grant_types` (from `authorization_code` and `refresh_token`), `response_types` (`["code"]`), `application_type` (`web` or `native`), `scope` (at most 256 bytes).
  Other members are ignored; a known member given twice is refused.
- Every redirect URI must be registerable under `CBASE_OAUTH_REDIRECT_ALLOW`.
- Output: `201` with the RFC 7591 document: `client_id`, `client_id_issued_at` (seconds), the `client_secret` for a confidential client (and `client_secret_expires_at 0`), `client_name`, `redirect_uris`, `grant_types`, `response_types`, `token_endpoint_auth_method`, `application_type`.
- Errors: `400 {"error":"invalid_client_metadata"}` (the content type, the document), `400 {"error":"invalid_redirect_uri"}` (the list, or a URI the allow list refuses), `429 {"error":"temporarily_unavailable"}` with `Retry-After` past `CBASE_OAUTH_REGISTER_BURST` registrations an hour from one address, `503` and `500` for the store's failures.

### 3.3 `GET /authorize`

Query: `response_type=code`, `client_id`, `redirect_uri`, `code_challenge` (43 base64url characters), `code_challenge_method=S256`, and optionally `scope`, `resource`, `state`.
The checks run in this order, and the order is the rule:

1. The `client_id` names a registered client, else an error page (`400`, "This link does not work").
2. The `redirect_uri` is byte-equal to one the client registered, else the same page.
   Until both hold, nothing redirects.
3. From here every refusal is a `302` to the redirect URI with `error`, `error_description`, `state` (when sent) and `iss`: `unsupported_response_type`, `invalid_request` (a method other than `S256`, a bad challenge, a `state` that is not printable ASCII), `invalid_scope` (a token the server does not grant; `offline_access` is dropped), `invalid_target` (a `resource` that is not this server's).
4. A request that holds up answers the login page, `200`.

A scope left out means every scope the server grants.
A `resource` left out means this server's resource.
`503` when the store or the account module is unavailable, as a page.

### 3.4 `POST /authorize`

Body: the form of the login or the consent page, up to 8192 bytes.
The same checks as the GET run first on the hidden fields, because they come back untrusted.
Then the address's login bucket (20 per 5 minutes) and the step:

| `step` | What it does | Answers |
|---|---|---|
| `login` | Checks the login `csrf`, takes the sign-in buckets, checks the password | `200` consent page; `401` login page "Wrong username or password"; `429` "Too many attempts, try again later" with `Retry-After`; `403` page "This page is too old" for a bad or expired `csrf` |
| `signup` (only with `CBASE_OAUTH_ALLOW_SIGNUP=1`) | Makes the account, then the consent page | as `login`, plus `409` "That username is taken", `400` for a weak password or a bad name, and `403` "Sign-up is closed" when the app sets `one_account` and its account exists |
| `consent` | Checks the consent `csrf` and its `user`; `decision=allow` stores a code and redirects, `decision=deny` redirects with `access_denied` | `302`; `403` page for a bad `csrf`; `400` for any other decision |
| `passkey` (only with `CBASE_OAUTH_PASSKEYS=1`) | Checks the login `csrf`, then the assertion in `passkey_id`, `passkey_client_data`, `passkey_auth_data`, `passkey_signature`, `passkey_user_handle` (section 4.2) | `200` consent page, as a password's; `401` login page "That passkey did not work. Try again, or sign in with your password"; `403` page for a bad `csrf` |
| `passkey_add` (only with `CBASE_OAUTH_PASSKEYS=1`) | Checks the consent `csrf` and its `user`, then the new credential in `passkey_client_data` and `passkey_attestation` (section 4.2) | `200` consent page again; `400` consent page with "The passkey could not be added. Try again, or continue without one"; `403` page for a bad `csrf` |

Any other step is `400`, and so are `passkey` and `passkey_add` while passkeys are off (the same page as any unknown step); a body that is not a form is `415`.
The pages carry `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` and `Pragma: no-cache`; a page that carries the passkey client has the policy of section 4.2, and a page that shows a product's mark adds `img-src 'self'` (section 4.3).
A client's name is always shown as its own claim ("An app that calls itself ...", "The app chose this name"), because anyone can register any name; the host of the redirect URI is beside it on both pages, because the server knows that one.
A refused login or sign-up gives back the username as it was typed, escaped, for a known and an unknown name alike; the password never comes back, and a name in the query of a GET fills in nothing.
The login and consent pages add the request's validated redirect URI to `form-action` (`form-action 'self' http://127.0.0.1:57002/callback`), with or without a passkey: Chrome and Safari hold `form-action` to the redirect that follows a form's POST, and the POST to `/authorize` ends in the 302 to the client.
It is the exact URI, because a loopback port changes per request (RFC 8252): its scheme, host, port and path, the query left out, with `;`, `,` and any other byte outside a path's characters percent-encoded (`oauth_pages.h` `cb_page_csp`).
`example/mcp_todo/test/oauth_browser.mjs` signs in through headless Chrome and must reach a loopback listener with the code.

### 3.5 `POST /token`

Body: a form of at most 4096 bytes.
The address's bucket (120 per 5 minutes) is taken first; past it the answer is `429 temporarily_unavailable` with `Retry-After`.
The answers carry `Cache-Control: no-store`, `Pragma: no-cache` and `Access-Control-Allow-Origin: *`.

Client authentication: a client registered with `none` is known by its `client_id` (PKCE is the proof).
A confidential client sends its secret as HTTP Basic or as `client_secret`; either is accepted for either registered method.
A failure is `401 invalid_client`, with `WWW-Authenticate: Basic realm="oauth"` when Basic was used.

`grant_type=authorization_code`: `code`, `redirect_uri`, `code_verifier` (43 to 128 characters of `A-Za-z0-9-._~`), and optionally `resource`.
The code is taken atomically, so it is spent whatever happens next.
The checks, each `400 invalid_grant` unless said: the code exists, was not used, is not past its life, was issued to this client, to this `redirect_uri`, and the verifier matches the S256 challenge; a `resource` that is not this server's is `invalid_target`; missing fields are `invalid_request`.
A second use of a code revokes the session its first use made and is logged as a warning.

`grant_type=refresh_token`: `refresh_token` (the `o1.` token), optionally `resource` and `scope`.
A refresh may narrow the scope and never widen it (`invalid_scope`), and a `resource` other than the grant's is `invalid_target`.
A dead or reused token is `invalid_grant`; a client that did not register for the grant is `unauthorized_client`.

Other errors: `unsupported_grant_type`, `invalid_request` (a missing `grant_type`, a repeated parameter, a bad escape).
The `200` body is in section 2, step 8.

### 3.6 `POST /revoke` (RFC 7009)

Body: `token` and the client's authentication, as at `/token`; the bucket and the headers are the same.
An access token or an `o1.` refresh token ends its session.
An unknown token, a dead one and another client's are answered `200` like a revoked one, so the answer says nothing.
`token_type_hint` is not read.
`400 invalid_request` when `token` is missing, `401 invalid_client` for a failed authentication.

### 3.7 `cb_oauth_require`, the protect helper

```c
bool cb_oauth_require(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res, const char *scope, cb_user *who);
```

Call it first in the app's own route and go on only when it returns true.
`scope` is the scopes the route needs, blank-separated, every one required (NULL or "": none); `who` (may be NULL) gets the token's user, with `aud` and `scope`.
On false the answer is already written in `res`:

| Case | Status and `WWW-Authenticate` (the resource path `/mcp`) |
|---|---|
| A first call, before the client holds a token | `401`, `Bearer resource_metadata="<issuer>/.well-known/oauth-protected-resource/mcp", scope="mcp"`, body `unauthorized` |
| A token that is invalid, expired, revoked, of an ended session, first-party, or for another audience | `401`, `Bearer error="invalid_token", resource_metadata="<issuer>/.well-known/oauth-protected-resource/mcp", scope="mcp"`, body `invalid token` |
| A valid token that lacks a scope (here the route asked for `mcp extra`) | `403`, `Bearer error="insufficient_scope", scope="mcp extra", resource_metadata="<issuer>/.well-known/oauth-protected-resource/mcp"`, body `insufficient scope` |
| The check could not run (the store, a busy pool) | `5xx`, or the request runs again on the pool; never `401`, so a failed check never signs a client out |
| The app did not declare `oauth_server` | `503`, logged as a misconfiguration |

The `error` attribute appears only when a token was presented (RFC 6750 section 3.1).
The `scope` of a `401` is the route's required scope, so a client learns what to ask for.
Every answer carries `Cache-Control: no-store`.
Each string above was read off a running server.
The platform's MCP route (`cb_app.mcp_tools`, docs/PLATFORM.md 2.13) calls it with the scope `mcp`, after its Origin rule and before anything else.

## 4. Settings, and turning it on

An app turns the feature on with one field of its `cb_app`, and protects a route with one call.
This is a whole app; it compiles and runs as the program `build/cbase` of a product whose Makefile names its `src/` directory (docs/PLATFORM.md section 2).

```c
#include "cbase/app.h"     // cb_app, cb_route
#include "net/http.h"      // cb_http_req, cb_http_res, cb_res_text
#include "oauth/oauth.h"   // cb_oauth_require

static void h_whoami(cb_ctx *ctx, const cb_http_req *req, cb_http_res *res) {
    cb_user who;
    if (!cb_oauth_require(ctx, req, res, "mcp", &who)) return;   // it wrote the 401 or 403 itself
    cb_res_text(res, 200, who.username);
}

static const cb_route ROUTES[] = {
    { .method = "GET", .pattern = "/mcp", .flags = CB_ROUTE_POOL, .fn = h_whoami },
};
static const cb_route_list ROUTE_LIST = { ROUTES, 1 };
static const cb_route_list *const ROUTE_LISTS[] = { &ROUTE_LIST };

static const cb_app APP = {
    .name = "whoami",
    .routes = ROUTE_LISTS,
    .n_route_lists = 1,
    .oauth_server = true,                 // the endpoints of this document
    .account_domain = "whoami.local",     // accounts are made with the platform's rules
};

const cb_app *const cb_main_app = &APP;
```

The OAuth endpoints work whether or not the app sets `auth_routes`: the platform's accounts are all they need.
`auth_routes` adds `POST /v1/auth/signup`, `signin` and the rest for the app's own clients.
`example/mcp_todo` is the full version: JSON-RPC in its one JSON file, two tools, and a table of per-person rows.

The server needs `CBASE_PUBLIC_URL` (the issuer) and `CBASE_JWT_SECRET` (at least 32 characters) outside `CBASE_DEV=1`.
The settings:

| Setting | Default | Meaning |
|---|---|---|
| `CBASE_PUBLIC_URL` | derived from `CBASE_LISTEN` in dev mode, required otherwise | The issuer, and the host of the resource. Written as the person types it, `https://mcp.example.com`, or with the path prefix a proxy strips (`https://mcp.example.com/openloops`, section 4.1). Outside dev mode boot refuses to serve unless it is `https://` in lowercase, a host, an optional port and an optional path of segments written with letters, digits and `-` `.` `_` `~` (no trailing slash, no empty or dot segment, no query or fragment) and nothing after (the MCP spec wants every authorization server endpoint on HTTPS); dev mode allows http |
| `CBASE_OAUTH_RESOURCE_PATH` | `/mcp` | The protected resource's path on this host. Starts with `/`, a path alone, at most 128 bytes. The resource is the issuer plus this |
| `CBASE_OAUTH_REDIRECT_ALLOW` | `https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback,http://localhost,http://127.0.0.1` | The redirect URIs a client may register, a comma list of prefixes compared on parsed parts (scheme, host, port, path), never as a string. The two loopback entries accept any port. At most 1024 bytes |
| `CBASE_OAUTH_SCOPES` | `mcp` | The scopes the server grants, space-separated |
| `CBASE_OAUTH_ALLOW_SIGNUP` | `0` | `1` makes the login page offer "Create account". It needs the app's `account_domain`. An app that sets `one_account` offers it only while the store holds no account |
| `CBASE_OAUTH_CODE_TTL_S` | `60` | An authorization code's life in seconds, 10 to 600 |
| `CBASE_OAUTH_REGISTER_BURST` | `20` | Client registrations an hour from one address, 1 to 10000 |
| `CBASE_OAUTH_PASSKEYS` | `0` | `1` makes the login page offer "Sign in with a passkey" beside the password, and the consent page offer "Add a passkey for next time" to an account that has none (section 4.2). It needs a store that keeps passkeys (the SQLite store does; the DynamoDB store does not, and the server refuses to start with a log line naming this setting). `0` leaves the pages, the routes and the steps exactly as they were |
| `CBASE_SIGNUP_INVITES` | `0` | `1` makes every new account take an invite: the login page's "Create account" and `POST /v1/auth/signup` (section 4.4) |
| `CBASE_MAX_ACCOUNTS` | `0` (no cap) | The most accounts the server holds, 1 to 1000000000; past it sign-up is "Sign-up is full" (section 4.4) |
| `CBASE_RECOVERY_CODES` | `0` | `1` gives every new account ten recovery codes, and the login page "Use a recovery code" (section 4.4) |
| `CBASE_TRUSTED_PROXIES` | empty | A comma list of IPv4 and IPv6 addresses and CIDRs (at most 16), the reverse proxies in front of `cbase serve` that the operator runs. A request whose socket peer is in the list has its `Forwarded` (`for=`) or `X-Forwarded-For` header read for the client's address, taking the right-most entry that is not itself in the list; any other peer's header is ignored. Empty means no forwarded header is ever believed. A bad entry refuses the start with a sentence naming it |

### 4.1 Behind a path prefix

An app can be served under a path of a shared host, for example `https://shared.example.com/openloops`, by a reverse proxy that strips the prefix.
`CBASE_PUBLIC_URL` is then written with the prefix, `https://shared.example.com/openloops`, and it is the issuer.
Every URL the server writes is built from it:

| What | URL |
|---|---|
| The issuer, and the `iss` of a redirect | `https://host/openloops` |
| The authorize, token, register and revoke endpoints | `https://host/openloops/authorize`, `/token`, `/register`, `/revoke` |
| The action of the login and consent forms | the authorize URL, `https://host/openloops/authorize` |
| The resource (issuer plus `CBASE_OAUTH_RESOURCE_PATH`) | `https://host/openloops/mcp` |
| The `resource_metadata` of a 401 (RFC 9728 section 3.1: the well-known segment goes between the host and the path) | `https://host/.well-known/oauth-protected-resource/openloops/mcp` |
| The server's metadata a client builds from the issuer (RFC 8414 section 3.1, the same insertion) | `https://host/.well-known/oauth-authorization-server/openloops` |

With no path in the issuer the 401's `resource_metadata` is what it was before issuers could carry a path, byte for byte (`<issuer>/.well-known/oauth-protected-resource<resource path>`), and no route is added.

What the proxy must route:

| Request | To the app as |
|---|---|
| `/openloops/*` | the same path with `/openloops` removed (`/openloops/authorize` is `/authorize`, `/openloops/mcp` is `/mcp`) |
| `/.well-known/oauth-protected-resource/openloops/*` | unchanged |
| `/.well-known/oauth-authorization-server/openloops` | unchanged |

Anything else under the host is not this app's, and a client that follows only the URLs above never asks for it.
The app answers the protected resource's document at `/.well-known/oauth-protected-resource`, at that plus the resource path and at that plus the issuer's path and the resource path, and the server's document at `/.well-known/oauth-authorization-server` and at that plus the issuer's path; each is one route, and two spellings that are the same string (an issuer with no path) are registered once.
The proxy sets the client's address for serve as in RUNBOOK.md section 6 (`CBASE_TRUSTED_PROXIES=127.0.0.1`).

A Caddyfile for it, validated with `caddy validate` (Caddy 2.11.9):

```
shared.example.com {
    handle_path /openloops/* {
        reverse_proxy 127.0.0.1:8642 {
            header_up -Forwarded
            header_up X-Forwarded-For {remote_host}
        }
    }
    handle /.well-known/oauth-protected-resource/openloops/* {
        reverse_proxy 127.0.0.1:8642 {
            header_up -Forwarded
            header_up X-Forwarded-For {remote_host}
        }
    }
    handle /.well-known/oauth-authorization-server/openloops {
        reverse_proxy 127.0.0.1:8642 {
            header_up -Forwarded
            header_up X-Forwarded-For {remote_host}
        }
    }
}
```

`example/mcp_todo/test/smoke_mcp_todo.c` check (17) plays the whole trip through a small proxy that does exactly this routing and answers 404 to every other path, so a URL of the flow that leaves the prefix fails the test.

The address matters because every limit above and the sign-in buckets are per address: behind a proxy, `CBASE_TRUSTED_PROXIES` is what lets each person have an address of their own, and left empty every person shares the proxy's.
`CBASE_JWT_SECRET` also derives the form-token key (section 7); `CBASE_JWT_TTL` (3600) is the access token's life.

### 4.2 Passkeys

The server's side is `webauthn.c`, the store and the two steps of `oauth_authorize.c`; the browser's side is the browser client (`client/hosts/cdom/oauth_login/login.c`, a C app on cdom), which the pages that offer a passkey carry.

With `CBASE_OAUTH_PASSKEYS=1` a person can sign in on the login page with a passkey (a WebAuthn discoverable credential) instead of the password, and can add one from the consent page after a password sign-in.
It is off by default, and with it off the login and consent pages are byte for byte the pages before passkeys existed, and the two steps are refused as any unknown step is (`off_pages_match_the_golden`, `off_endpoint_pages_are_as_before`, `off_has_no_steps` in `core/test/unit_oauth_passkey.c`).

The relying party:

| What | Value |
|---|---|
| RP ID | The issuer's host in lowercase, with the port and the path left off: `api.example.com` for `https://api.example.com/openloops` |
| Origin | The issuer's scheme, host and port as a browser writes an origin: `https://api.example.com` (a default port is dropped) |

A passkey belongs to the host, as a cookie does, so two apps under path prefixes of one host share an RP ID.
An RP ID must be a domain: a browser refuses an IP address, so a development issuer of `http://127.0.0.1:8642` has no working passkeys, and `http://localhost:8642` does.
Boot logs a warning when `CBASE_OAUTH_PASSKEYS=1` is set with an IP address as the issuer's host, and when the app declares no `oauth_server` (there is no login page then).

What a ceremony asks for and what the server holds it to (`core/src/auth/webauthn.h` says why, and `webauthn.c` names the step of WebAuthn Level 3 sections 7.1 and 7.2 at each check):

- A discoverable credential (`residentKey: "required"`) and user verification every time (`userVerification: "required"`): the UP and UV flags must both be set.
  BE and BS are read and stored, never required; a credential's BE may not change after registration.
- ES256 (COSE -7) and EdDSA (COSE -8) only; `pubKeyCredParams` lists exactly those, and RS256 or any other key is refused.
- `clientDataJSON` is read strictly (a member given twice is refused, by any spelling); its `type` is exactly `webauthn.create` or `webauthn.get`, its `origin` is exactly the origin above, `crossOrigin: true` is refused, and any `topOrigin` is refused (the pages are never framed).
- Attestation `"none"` is requested; whatever format comes back is recorded and its statement is not verified (section 7).
- The challenge is 32 bytes from the platform's CSPRNG, stored as its SHA-256, single use (taken in the write that reads it), valid 5 minutes, and bound to its ceremony (register or authenticate), to the authorization request it was shown for (the hash of client id, redirect URI, PKCE challenge, resource, scope and state that the form tokens use) and, to register, to the account.
- The signature counter is stored.
  When the stored count and the new one are not both zero, the new one must be greater, or the sign-in is refused and logged as a warning (a cloned passkey).
  The counter moves by compare and set, so with a counting authenticator two sign-ins with one assertion cannot both pass.
  A synced passkey keeps both counters at 0, and then neither the rule nor the compare and set stops a replay of an assertion: the single-use challenge does, because an assertion answers one challenge, taken once.
- The `userHandle` of an assertion must be the credential's account (the 16 bytes of its id).

The flow:

1. The login page (`GET /authorize`, and every login page but a `429`, which takes the address's login bucket first) issues an authenticate challenge and shows a second form, "Sign in with a passkey", with `step=passkey`.
   The form carries the challenge and the RP ID as `data-` attributes and is `hidden` until the browser's client shows it, so a browser without it or without WebAuthn shows the password form alone.
2. The browser's client calls `navigator.credentials.get`, writes the answer into the form's hidden fields as base64url, and submits the form to the authorize URL.
   No other request is made and no JSON is sent: the hidden fields are the whole wire.
3. A passkey that holds signs its account in exactly as a password does: the answer is the consent page.
4. After a password sign-in, the consent page of an account with no passkey issues a register challenge and shows "Add a passkey for next time" (`step=passkey_add`, with the consent `csrf` and `user`).
   The browser's client calls `navigator.credentials.create` and submits; a passkey that holds is stored and the consent page is shown again, now without the offer.
5. Any refusal is the page's error line; the log line names the check that refused (`oauth passkey: client <id>: refused: <check>`), never a challenge, a credential id or a signature.

Every passkey step is a `POST /authorize`, so it takes the address's login bucket (20 per 5 minutes) like a password attempt.
With passkeys on, the login page's `GET /authorize` takes the same bucket, because it writes a challenge row: a page past the bucket is a `429` that writes none.
#### The browser client

The pages stay the server's: `oauth_pages.c` renders them, and the client draws nothing.
It is a C app (`client/hosts/cdom/oauth_login/login.c`, about 7 KB of WebAssembly) that does four things:

1. It shows the passkey form (`hidden` until now) when the browser has `PublicKeyCredential` and the page is a secure context (https, or `localhost`), and otherwise leaves the page as served.
2. On a click of that form's button, a user gesture, it reads the form's `data-` attributes, decodes each base64url value strictly with `lib/b64` (the codec the server checks with), and calls `navigator.credentials.get` (login) or `create` (consent).
3. It writes the answer into the form's hidden fields as base64url (`passkey_id`, `passkey_client_data`, `passkey_auth_data`, `passkey_signature`, `passkey_user_handle`, or `passkey_client_data` and `passkey_attestation`) and submits the form, which is the whole wire.
   A field that would pass 2048 characters, the server's form cap, is never written and the form is not submitted.
4. A cancelled prompt leaves the page as it is; a browser that refuses or cannot do the ceremony hides the passkey form, and the password form is what remains.

How the client reaches the page: the page carries two inline scripts just before `</body>`, the string table and then the browser framework's shim with the module bundled into it as a `data:` URL, the one file `core/src/oauth/oauth_client.html`.
That file is a build product kept in the tree, so the server's own build is C and make alone: `make -C client gen-oauth-client` writes it from `client/hosts/cdom/oauth_login`, and `make -C client check-oauth-client` (in `check-host-cdom`) builds it again and refuses a file that is not what the sources make on the pinned toolchain (`tools/wasm_toolchain`); every `make check` holds it to its inputs stamp (`core/src/oauth/oauth_client.inputs`) with no toolchain at all (`client/hosts/cdom/README.md`).
`cbase.mk` embeds it as `cbase_oauth_client_html`.
A page that offers no passkey (the passkeys setting off, a login page answered `429`, a consent page with nothing to offer) is the page without it, byte for byte, with the policy of section 4.1.

The policy of a page that carries the client names each script by the SHA-256 of its text, worked out from the same file the page carries (`oauth_pages.c`, `cb_page_csp`), so the two cannot differ:

```
Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-<table>' 'sha256-<shim>' 'wasm-unsafe-eval'; connect-src data:; form-action 'self' <the request's redirect URI>; frame-ancestors 'none'; base-uri 'none'
```

- `script-src` holds the two hashes and `'wasm-unsafe-eval'` (the policy's word for compiling WebAssembly, which does not allow `eval` of text); `'unsafe-inline'` stays `style-src`'s alone, and the hashes are the only script sources, so a script a route of the app serves is never run by these pages.
- `connect-src data:` is the module's own fetch: it is a `data:` URL inside the page, and no network address is contacted.
- Chosen over serving `/oauth/client.js` and `/oauth/client.wasm` from fixed routes (which would add two routes, `script-src 'self'` and `connect-src 'self'`) by measurement: the client adds 35,018 bytes to a page that offers a passkey (15,581 gzipped, 13,867 with brotli), against a login page of about 5 KB; a person meets it once per authorization, never on an API call, and the pages are `no-store` whichever way they carry it.
- The hashes change when the client is rebuilt (`gen-oauth-client`); nothing else changes.

A passkey field is at most 2048 characters of base64url (the form reader's value cap), so a client data or an attestation object is at most 1536 bytes.

### 4.3 A product's own look

The pages are the platform's: one layout, the same forms, the same headers.
A product gives its name, its mark, its colors and the words for what its tools do in `cb_app.oauth_look`, a `cb_oauth_look` (`core/include/cbase/app.h` documents every field):

```c
static const cb_oauth_look_row DOES[] = {
    { "Sees", "All your notes" },
    { "Changes", "Adds, edits and deletes them" },
};
static const cb_oauth_look_colors COLORS = {
    .dark = true, .bg = "#0d0f12", .field = "#15181c", .text = "#d9dde2", .muted = "#8b929b", .line = "#23272c",
    .edge = "#3a4048", .button = "#d9dde2", .on_button = "#0d0f12", .error = "#e95048",
};
static const cb_oauth_look LOOK = {
    .name = "notes", .mark = "/brand/mark.svg", .mark_w = 250, .mark_h = 110,
    .does = DOES, .n_does = 2, .font = "Menlo, monospace", .font_px = 13, .radius_px = 2, .colors = &COLORS,
};
// in the cb_app: .oauth_look = &LOOK
```

`name` alone is a look; every other field has a neutral default.
A product that sets no `oauth_look` gets pages with neutral colors, light or dark by the person's setting, that say "your account".

The mark is a file that the product serves itself, loaded as an image from the issuer's address (`CBASE_PUBLIC_URL` and the path, so it works behind a prefix).
The page's policy then gains `img-src 'self'`, and nothing else; a product with no mark keeps the policy without it.
An image takes no color from the page, so an SVG mark carries its own ink instead of `currentColor`.

`does` says what the scope `mcp` allows.
Every other granted scope is still shown by its name, so a look cannot hide one.
The app's name as a claim, the host, "Keeps", the account and the warning about an app on this computer are always the platform's.

Boot checks the whole struct (`cb_oauth_look_check`) and refuses to serve with a sentence: colors are `#rrggbb`, the font is a plain list of names, the mark is a path of this server.

`cb_page_notice(ctx, res, status, heading, text)` (`core/src/oauth/oauth_pages.h`) answers with one page in the same look and with the same headers.
It is what the error pages use, and a product can call it for a page of its own, such as the end of a sign-in with another service.
Both texts are escaped; keep a token, a code or a state out of them.

### 4.4 Invites, the account cap, recovery codes and the operator's reset

Four things for a server that lets strangers make accounts, each off by default.
With all of them off the pages, the routes and their bytes are what they were before them.
Each is a setting and a field of the app's `cb_app` that is its default (`signup_invites`, `max_accounts`, `recovery_codes` in `core/include/cbase/app.h`); a variable that is given, `0` included, wins over the field.
They live in the SQL store (schema 14: the tables `invites`, `recovery_codes` and `password_resets`).
The DynamoDB store keeps none of them, and a server on it with any of the three settings on refuses to start, with a sentence naming the setting.
The operator's reset is the one part that needs no setting; on DynamoDB it answers that the store does not implement it.

Invites (`CBASE_SIGNUP_INVITES=1`).
Every new account takes an invite: the login page shows an "Invite code" field beside "Create account", and `POST /v1/auth/signup` reads one more `str8` after the name and the password (`client/include/cbase/auth_wire.h`).
The operator makes them with `POST /admin/api/invites` (`{"n": 1..100}`, no body for one), which answers `{"invites": [...], "expires_at": ms}`, or with `cbase invite [n]` at the server's shell, which prints one a line.
An invite is 20 characters of Crockford's base32 (100 random bits) in groups of five, read back in any case, with or without its dashes, `O` as `0` and `I` or `L` as `1`.
It is good once, for 14 days.
The store keeps only its SHA-256 (with a domain string of its own), and it is used in the same transaction that inserts the account, so a sign-up that fails for any other reason (a taken name, the cap) spends none, and two sign-ups racing for one invite make one account.
The store reads the invite before the name, so a wrong, used or expired invite is one answer, "That invite code does not work" (403, `CBW_ACCOUNT_E_INVITE` on the wire), whether or not the name is taken.
A sign-in with Apple carries no invite, so with invites on an Apple identity that no account has makes no account (`CBW_ACCOUNT_E_INVITE`); one that has an account signs in as before.

The account cap (`CBASE_MAX_ACCOUNTS=N`).
The store counts the accounts inside the insert's own transaction and refuses the one past `N`: "Sign-up is full" on the page (403), `CBW_ACCOUNT_E_FULL` on the wire.
Every way of making an account is held to it (a password sign-up, an Apple identity), but an import is not.
A deleted account frees its place.
The per-address and per-process sign-up limits (`CB_LIMIT_SIGNUP_IP`, `CB_LIMIT_SIGNUP_ALL`) stand beside the cap.

Recovery codes (`CBASE_RECOVERY_CODES=1`).
A new account gets ten codes, made in the same transaction as the account, each 100 random bits in the invite's format; the store keeps each one's SHA-256 under a domain string and the account's id.
The login page shows them once, on a page of their own after "Create account" ("Save your recovery codes", with "I saved these codes" to go on), and says that an account with no password, no passkey and no code left can be opened again only by the server's operator.
`POST /v1/auth/signup` gives them once in its answer (`CBW_SESSION_CODES`: the session's fields, then the codes).
A code signs in once, and only together with a new password: the login page's "Use a recovery code" (a form behind a `<details>`, `step=recover`) and `POST /v1/auth/recover` (`CBW_RECOVER_CODE`) take the name, the code and the new password, and in one write use the code, set the password and end every session and refresh token of the account; the page then goes on to consent.
Every wrong answer (a wrong code, a used one, a name with no account) is "Wrong username or recovery code" (401), and every attempt hashes the new password first, so the time says nothing either.
Five wrong codes at one name in an hour stop that name's codes for an hour, the right one too; a name with no account is counted the same way.
An address may try five times an hour (`CB_LIMIT_RECOVER_IP`).
A signed-in person makes a new set with `POST /v1/auth/codes` (bearer, their current password, counted as a password change is), and the new set voids the old one in the same write.

The operator's reset.
`POST /admin/api/users/reset` (`{"id": "<uuid>"}`) or `cbase reset-user <name or id>` gives the account a one-time password, shown once (in the answer, or on stdout).
In the same write it ends every session and refresh token, deletes every passkey and every recovery code of the account, and marks it.
The next sign-in with that password does not sign in: the login page asks for a new password at once ("Choose a new password", `step=reset`, a form token bound to the account for 15 minutes), and `POST /v1/auth/signin` answers 403 `CBW_ACCOUNT_E_MUST_RESET`, after which the client sends `POST /v1/auth/recover` (`CBW_RECOVER_RESET`) with the one-time password and the new one.
Guessing the one-time password is counted as guessing a password is.
A password change with the one-time password as the current one (`POST /v1/auth/password`, from a session that a linked Apple identity began) clears the mark in the same write.
The reset keeps the account's linked identities: a person who signs in with Apple still does.
If an identity that the person does not know is linked to the account, the operator deletes the account; the reset does not remove that access.
`cbase reset-user` refuses while a `cbase serve` holds the database, since serve keeps live sessions in its memory that another process's write would not end: stop serve, or use the admin call on the running one.
`cbase invite` is safe beside a running serve.

A password change by any path ends every other session and refresh token: `POST /v1/auth/password` keeps only the caller's own session, and a recovery code, the reset's new password and the reset itself keep none.
No code, invite or password is written to the log: the log says how many invites were made and which account was reset or recovered.

## 5. Storage

Three row families, on both stores, each read by its key alone:

| Family | What | Lives |
|---|---|---|
| `oauth_clients` / `OAUTHCLIENT#<client_id>` (sk `CLIENT`) | A registered client: id, the SHA-256 of its secret (empty for a public client), name, redirect URIs, application type, auth method, whether it may refresh, scope, created and expiry times | 30 days unused; the consent step moves the expiry on |
| `oauth_codes` / `OAUTHCODE#<code hash>` (sk `CODE`) | An authorization code: client, redirect URI, PKCE challenge, resource, scope, user, the session its exchange made, `used`, `valid_until` | `valid_until` is the code's life (60 s); the row is kept 10 minutes longer so a second use is seen |
| `oauth_grants` / `OAUTHGRANT#<session id>` (sk `GRANT`) | What an OAuth session was issued for: client, resource, scope | The session's end (180 days at most) |

A code is stored as the lowercase hex SHA-256 of its text, and so are a client's secret and a refresh token (`cb_oauth_sha256_hex` is the one place the first two are hashed).
The code is compared by hash, the secret and the PKCE verifier in constant time.
Nothing in the rows is a secret in the clear, so the admin console may browse them.
`oauth_code_take` is atomic: it marks the row used and returns it as it was, so the second of two racing exchanges sees `used`.

Passkeys (section 4.2) are two more tables on SQLite, `passkeys` (by credential id: the account, the COSE public key, its algorithm, the signature counter, the backup flags, the attestation format, created and last used times) and `passkey_challenges` (by the challenge's SHA-256: its ceremony, the authorization request's binding, the account to register, its expiry), `CB_SCHEMA_VERSION` 13.
A challenge row is removed when it is taken and at the next put past its expiry; a passkey is removed with its account.
The item layout (DynamoDB) leaves the six passkey entries of `cb_store_ops` unset, and `CBASE_OAUTH_PASSKEYS=1` refuses to start on it; the decision is made on the store's entries, never its name.
`providers/local/test/unit_schema13.c` holds the rules of the six entries on SQLite.

Grants are a family of their own, so existing sessions and refresh rows keep their layout and a live table's columns stay as they were.
SQLite: three tables in `providers/local/sql/schema.sql` (`CREATE IF NOT EXISTS`), `CB_SCHEMA_VERSION` 11; an older database gets them at the next open, and a database newer than the binary is refused.
DynamoDB: the three item families above in the one table, with `expires_at` as the TTL attribute; `providers/aws/src/aws_json.h` ("THE ITEM LAYOUT") is the owner, and every read is by key, so the table's two indexes are as they were.
Rows past their time are read as gone, and each table sweeps at its next write.
A conformance suite (`core/test/conformance/auth.c`: `oauth_client_rows`, `oauth_code_rows`, `oauth_code_double_take`, `oauth_grant_rows`) runs on both stores.

## 6. Tokens

The access token is the platform's fixed binary layout under an HMAC-SHA256, base64url (`core/src/auth/jwt.c` owns it).
Version 1 is the first-party token: version, user id, session id, `iat`, `exp`, email, username.
Version 2, the OAuth token, appends `aud_len u8 | aud | scope_len u8 | scope` after the username, under the same MAC.
The audience is this server's resource and is never empty in a version 2 token; the scope is space-separated.
Both are bytes `0x21..0x7e` (single spaces inside a scope), at most 255 bytes each.

The audience rule has one owner in each direction:
- `cb_auth_verify_bearer` and `cb_auth_verify_token` (the platform's first-party routes) refuse a token with a non-empty audience;
- `cb_auth_verify_oauth_bearer` and `cb_auth_verify_oauth_token`, which `cb_oauth_require` calls, refuse a token with an empty audience, and `cb_oauth_require` then compares the audience with this server's resource.

The tests that hold it are `audience_rule` in `core/test/unit_auth.c` and `require_refuses_what_is_not_a_token_for_this_resource` in `core/test/unit_oauth_http.c`.

A refresh token issued at `/token` is `o1.` and 43 base64url characters, hashed whole.
`cb_auth_refresh` (behind `/v1/auth/refresh`) takes only the first-party kind (43 characters), and `cb_auth_oauth_refresh` takes only `o1.` tokens, so a token of one kind finds no row in the other (`the_two_kinds_of_refresh_token_never_cross`).
The refresh at `/token` reads the session's grant for the resource and scope and mints a version 2 token from them.
Rotation, the 10 second retry grace, reuse detection (the whole session ends) and the 180 day cap are the platform's existing session code; an OAuth session is a session.

Existing tokens keep working: `cb_jwt_verify` accepts versions 1 and 2, and `recorded_v1_token_verifies` in `core/test/unit_jwt.c` checks a token recorded before the change.
Foolish's, amgi's and every first-party client's tokens are version 1 and are verified as before.

## 7. The threat model

| Threat | Defence | Tests |
|---|---|---|
| Open redirect | The client and the redirect URI are judged first, and a miss is an error page, never a redirect. The URI is compared byte for byte against the registered ones. Registration accepts only URIs the allow list holds, compared on parsed parts (`http://localhost.evil.test` and `http://127.0.0.1@evil.test` fail), https or loopback http only, and a fragment or userinfo is refused | `redirect_and_client_are_judged_first` (`unit_oauth_flow.c`), `registerable_refuses`, `equal_exact` (`unit_oauth_redirect.c`), `fz_oauth_authorize`, smoke (3) |
| Code interception, PKCE downgrade | S256 only, a challenge shape check, a verifier shape check, and a constant-time compare of the hash; `plain` is refused and advertised nowhere | `plain_never_works`, `code_exchange_refusals`, `later_errors_redirect`, `unit_oauth_pkce.c` (the RFC 7636 vector) |
| Code replay | The code is spent atomically on first use; a second use revokes the session the first made; a code lives 60 seconds and is bound to its client and redirect URI | `replay_revokes_the_session`, `code_exchange_refusals`, `oauth_code_double_take` (conformance), smoke (7) and (13) |
| CSRF on login and consent | Each form carries a stateless HMAC token (key derived from `CBASE_JWT_SECRET`, domain-separated) bound to the authorization request and, for consent, to the account that just proved its password; checked in constant time; 15 and 5 minutes. The flow keeps its state in these tokens alone, so it sets no cookie for a forged request to ride | `csrf_is_required_and_bound` (`unit_oauth_flow.c`), `form_tokens_*` (`unit_oauth.c`), `fz_oauth_form` |
| Clickjacking | `X-Frame-Options: DENY` and `frame-ancestors 'none'` on every page | `pages_escape_and_carry_headers`, `fz_oauth_authorize` (the headers on every page) |
| XSS through the client's name, `state` or any field | One escape function is the only way text enters the markup; the markup is fixed text with one inline style (and, on a page that offers a passkey, the browser client's two scripts, which carry no page data), and the CSP is `default-src 'none'` with `style-src 'unsafe-inline'` and the scripts' hashes | `pages_escape_and_carry_headers` (a name and a state holding `<script>`), `fz_oauth_authorize` |
| Credential guessing and lockout | The login takes the platform's sign-in buckets (20 per address, 10 per account in 5 minutes) and the account lockout (5 failures, then 30 seconds doubling to 15 minutes), and the address's login bucket (20 per 5 minutes) | `lockout_through_the_form`, `authorize_is_rate_limited`, smoke (15) |
| User enumeration by answer or timing | A wrong password, an unknown name and a malformed name give the same page byte for byte, and an unknown name costs one bcrypt verify against a dummy hash. The token endpoint spends the same hash and compare for an unknown client id | `login_failures_look_alike`, `client_authentication` |
| Token audience confusion | A version 2 token names its resource as `aud`; `cb_oauth_require` refuses another audience; one rule with one owner in each direction (section 6) | `audience_rule`, `require_refuses_what_is_not_a_token_for_this_resource` |
| First-party token used as an OAuth token, and the reverse | The first-party entries refuse any token with an audience, the OAuth entries refuse one without; refresh tokens of the two kinds find no row in the other's entry | `audience_rule`, `the_two_kinds_of_refresh_token_never_cross`, smoke (11) |
| Open registration abuse | Registration is unauthenticated by design, so it is bounded: a 4 KiB body, at most 5 redirect URIs of at most 255 bytes, allow-listed URIs, unused clients expire in 30 days, and a per-address bucket (`CBASE_OAUTH_REGISTER_BURST`) | `register_refusals`, `register_is_limited_per_address` (`unit_oauth_http.c`), `oauth_client_rows` (conformance), `fz_oauth_register` |
| Refresh token theft and rotation | A refresh token is stored as its hash and rotates on every use; a spent token presented after the 10 second retry grace ends the whole session; a refusal caused by the ask (wrong client, resource or scope) gives the token back, so a wrong client id cannot burn another client's token; a refresh may narrow a scope and never widen it | `oauth_reuse_past_the_grace_revokes_the_session`, `oauth_refresh_refusals`, `oauth_refusals_give_the_token_back` (`unit_auth.c`), `refresh_rotation_and_mismatches`, smoke (9) |
| Log leakage | Log lines carry client ids and outcomes, never a code, a verifier, a token, a password or the redirect URI's query | `logs_hold_no_secrets` |
| Edge caching of a secret | Every answer of every OAuth route is `Cache-Control: no-store`; the edge's cache key is the path alone and caches only the paths an app lists in `cached_paths`, so none of these routes belongs there | `every_token_answer_is_no_store`, smoke (14) |
| Spoofed forwarded headers | No forwarded header is read unless `CBASE_TRUSTED_PROXIES` lists the socket's peer, and then the right-most entry that is not itself a trusted proxy is the client | `viewer_key_behind_a_proxy`, `viewer_key_with_no_proxies` (`unit_trusted_proxy.c`), `fz_forwarded`, smoke (15) |
| Passkey phishing and relay | A passkey's signature covers the client data, whose `origin` must be the issuer's origin byte for byte and whose RP ID hash must be the issuer's host; `crossOrigin` and `topOrigin` are refused | `client_data_refusals`, `assertion_refusals` (`unit_webauthn.c`), `sign_in_refusals` (`unit_oauth_passkey.c`) |
| Apps under path prefixes of one host | Nothing separates them: every app under a path prefix of one host has the same RP ID and the same origin, so the passkey picker offers the credentials of all of them together, and a page of any app on that host can run `navigator.credentials.get` for them. A passkey proves the host, never the app, so one host is one trust domain; give an app its own host name where that matters | `relying_party_of_the_issuer` shows the shared RP ID and origin |
| Passkey lifecycle | A password change or an "end all sessions" leaves the account's passkeys in place, there is no way for the person to list or remove one, and a phished password can add the attacker's passkey on the consent page of an account that has none (the offer is made to any account with none). A person who suspects either has the operator reset the account, which deletes every passkey (section 4.4), or delete it | partly covered: section 9 |
| Passkey challenge replay | A challenge is single use (taken atomically), lives 5 minutes, and is bound to its ceremony, its authorization request and (to register) its account; a used, expired, foreign or never-issued challenge is refused | `sign_in_refusals`, `add_refusals`, `challenges_are_taken_once_and_expire` (`unit_schema13.c`) |
| A cloned authenticator | The signature counter must move forward when either count is in use; a refusal is a warning in the log; the counter moves by compare and set. With both counters 0 (a synced passkey) neither the rule nor the compare and set stops a replay of an assertion; the single-use challenge does | `assertion_refusals`, `sign_in_refusals`, `passkeys_register_once_count_and_move_by_cas` |
| A passkey without a person | UP and UV are both required, every time | `registration_refusals`, `assertion_refusals`, `sign_in_refusals` |
| Attestation | Attestation `"none"` is requested and no attestation statement is verified: the format is recorded, and nothing about the authenticator's make or model is trusted. A passkey proves possession of its key and user verification as the authenticator reports it, and that is all it is taken to prove | `registration_passes` (a `packed` format accepted and recorded) |
| Malformed passkey bytes | A strict CBOR reader (definite lengths, shortest form, no tags or floats, no duplicate map keys, depth and size limits) and a strict authenticator data reader; RS256 and unknown algorithms refused | `lib/cbor/cbor_test.c`, `auth_data_reader`, `add_refusals`, `fz_cbor`, `fz_webauthn` |
| Script on the login page | Only on a page that offers a passkey, and only the browser client's two inline scripts, each named in `script-src` by its SHA-256 (never `'unsafe-inline'`, never `'self'`); every other page is `default-src 'none'` with a style | `on_the_pages_offer_a_passkey`, `check_page` (`unit_oauth_passkey.c`), `oauth_browser.mjs` (a real browser: no policy violation) |
| SSRF | Not applicable: every answer is built from the store and the configuration, and a URL a client names is compared and redirected to, never fetched (Client ID Metadata Documents, which would fetch one, are left out, section 9) | not applicable |

The smoke numbers are the assertions in `example/mcp_todo/test/smoke_mcp_todo.c`.
Every test above is mutation-checked; the records are in `docs/mutation_checks.md`.

## 8. The spec revision implemented

MCP authorization revision `2026-07-28`, the newest at modelcontextprotocol.io when the plan was written (2026-12-01); earlier ones are 2024-11-05, 2025-03-26, 2025-06-18 and 2025-11-25.
Claude's own documentation still cites 2025-11-25, and Claude's behaviour below fits both.

Where the spec and the original brief differed, the spec won:

| The brief said | The spec says | What is built |
|---|---|---|
| DCR is the registration route | DCR is deprecated in 2026-07-28 (kept for at least 12 months); Client ID Metadata Documents (CIMD) are a SHOULD | DCR is built, since Claude falls back to it. CIMD is left out (section 9) |
| "S256 only" | Only S256 is required, and `code_challenge_methods_supported` is required in the metadata | `["S256"]` is advertised and `plain` is refused |
| Nothing on `iss` | The server SHOULD return `iss` on authorization responses (RFC 9207), and clients MUST validate it | `iss` is returned on every redirect, success and error, and `authorization_response_iss_parameter_supported` is `true` |
| Nothing on `application_type` | DCR clients MUST send it (SEP-837) | Accepted and stored, `web` when absent (Claude's DCR may not send it yet) |
| `serve` may terminate TLS | `cbase serve` speaks plain HTTP | A reverse proxy or relay terminates TLS (RUNBOOK.md) |
| A refresh token is always issued | Clients MUST NOT assume one; public clients MUST get rotation | A refresh token is always issued, and rotates |

What Claude's connector does, as read from Claude's documentation on 2026-12-01 (https://claude.com/docs/connectors/building/authentication):
- Redirect URI `https://claude.ai/api/mcp/auth_callback` for web, Desktop, mobile and Cowork.
  `https://claude.com/api/mcp/auth_callback` is **unverified** (the support article that named it is gone); it is on the default allow list because it costs nothing.
- Claude Code uses loopback redirects, `http://localhost:<port>/callback` and `http://127.0.0.1:<port>/callback`, any port (RFC 8252).
- Registration: CIMD when the metadata advertises `client_id_metadata_document_supported` and `none` among the token endpoint methods; else DCR through `registration_endpoint`; else the person's own client id and secret ("Advanced").
  DCR registers a new client on every fresh connection, so `/register` is called often and its limit allows that (20 an hour per address by default).
- Token endpoint: a public client (`none`) for DCR; a pasted secret goes as `client_secret_post`, which is **unconfirmed** outside Enterprise Managed Auth, so `client_secret_basic` is accepted too.
  The token endpoint takes form bodies.
- Scopes: the `scope` of the 401 challenge, else the resource document's `scopes_supported`; Claude appends `offline_access` when the server metadata lists it.
  The server lists `offline_access` in its own metadata only and always issues a refresh token.
- `resource` is sent on the authorize and token requests in canonical form (lowercase scheme and host, the trailing slash, fragment and default port dropped), and the resource document's `resource` must equal the URL the person typed.
- A `401` is required (a `WWW-Authenticate` on a `200` is ignored); only the first `authorization_servers` entry is used.
  A `403` with `error="insufficient_scope"` triggers re-authorization; any other `403` is terminal.
- Timeouts: 10 seconds for discovery, registration and token, 30 seconds for refresh.
  A dead refresh token must answer `invalid_grant`, and does.
- Claude's outbound addresses are `160.79.104.0/21` and `153.61.208.0/20` (IPv4 only).
  The server does not filter on them; RUNBOOK.md has the optional firewall note.

Nothing in this section has been run against Claude's connector itself.

## 9. Left out on purpose

- **Client ID Metadata Documents.**
  They need an outbound fetch with request-forgery guards and HTTP caching, and Claude falls back to DCR when the metadata does not advertise them.
  Every client lookup goes through the one `cb_oauth_client_find`, so CIMD slots in there later.
- **Sign in with Apple on the login page.**
  The page is a plain password form of HTML and CSS, and Apple's web flow needs script.
  An account made with Apple has no password, so the page cannot sign it in; the owner account of an MCP server is a password account made ahead of time.
- **`/.well-known/openid-configuration`.**
  Clients read RFC 8414's document first, and it is answered.
- **CORS preflights beyond the router's.**
  The router has no per-route CORS policy.
  An `OPTIONS` request is answered `200` only for an `Origin` the app lists (`cb_app.cors_origins`, or `CBASE_ALLOWED_ORIGINS`) or the origin of `CBASE_PUBLIC_URL`, and its `Access-Control-Allow-Headers` is `authorization, content-type` (`core/src/net/router.c`).
  A browser-based client therefore needs its origin in the app's `cors_origins`, and a request header beyond those two is refused by the preflight: `MCP-Protocol-Version` is not allowed, so a browser page that sends it to the MCP route or the metadata cannot pass the preflight.
  This is a known limit, and nothing here changes the router.
  The metadata documents and the token answers carry `Access-Control-Allow-Origin: *`, so a simple cross-origin `GET` of the metadata works; a client that calls from a server, as the SDK's does, sends no `Origin` and meets no preflight.
  Observed on a running example: an `OPTIONS` to `/mcp` with `Origin: https://app.example` and no origin listed is `403`.
- **Signup from the page** exists behind `CBASE_OAUTH_ALLOW_SIGNUP` (default off).
  An app that serves one person sets `one_account` (`core/include/cbase/app.h`): the store then refuses every account after the first, in the insert's own transaction, and the page stops offering sign-up once that account exists (RUNBOOK.md "One account, enforced by the server").
- **Managing passkeys.**
  A person can add a passkey on the consent page and sign in with it; listing, naming and removing passkeys is for an account page the platform does not have yet.
  An account's passkeys are removed with the account and by the operator's reset (section 4.4), which deletes every passkey of the account; a password change and "end all sessions" leave them, so a phished password that adds a passkey on the consent page of an account with none keeps access until the operator resets the account.
  The threat model names this; revoking them, and listing and removing one, wait for the same account page.
- **Attestation verification.**
  Section 7 says why: nothing here would act on the authenticator's make, so no format is verified and no trust anchor is kept.

## 10. Conformance

The end-to-end smoke runs in `make check`, through the `mcp-todo-smoke` target (`make -C example/mcp_todo smoke gates`): `example/mcp_todo/test/smoke_mcp_todo.c` starts the example's real `cbase serve` on a TCP port over a real SQLite file, and plays the client and the person's browser through the whole trip (its header lists the sixteen numbered assertions).
`make -C example/mcp_todo smoke` runs it alone, and `make -C example/mcp_todo gates` runs the source gates over the example.

The official MCP TypeScript SDK's client is a second oracle, kept out of `make check` because it downloads the SDK from the npm registry (it needs the network, node and npm).
Start the example, make its owner account (RUNBOOK.md has the recipe), and run:

```
CONFORMANCE_USER=owner CONFORMANCE_PASSWORD='<the owner password>' tools/oauth_conformance.sh http://127.0.0.1:8642/mcp
```

The script installs `@modelcontextprotocol/sdk` (version 1.32.2, pinned; `SDK_VERSION` overrides it) with `--ignore-scripts` into a fresh temporary directory, runs `tools/oauth_conformance/driver.mjs` against it, removes the directory on exit, and exits 0 only when the driver prints `PASS`.
The driver connects, follows the 401 through discovery, registration and the authorization redirect, signs in on the login page, allows, exchanges the code, initializes, lists the tools and calls `list_todos`.

Recorded outcome: PASS with `@modelcontextprotocol/sdk` 1.32.2 on the example (2026-12-02, and run again for this document).
