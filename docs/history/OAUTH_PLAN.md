# OAuth 2.1 authorization server: the plan

Written 2026-12-01, before any code.
The goal: cbase acts as an OAuth authorization server, so an MCP client (Claude custom connectors first) can register, send a person to a login page, and get tokens for a protected `/mcp` route.

## 1. The spec revision implemented

MCP authorization, revision `2026-07-28` (the newest at modelcontextprotocol.io on 2026-12-01; earlier ones are 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25).
The authorization spec is four pages under `/specification/2026-07-28/basic/authorization`.
Claude's own docs still cite 2025-11-25, and Claude's behaviour below fits both.

Where the spec and the task brief differ, the spec wins:

| Brief said | Spec says | What is built |
|---|---|---|
| DCR is the registration route | DCR is deprecated in 2026-07-28 (kept for at least 12 months); Client ID Metadata Documents (CIMD) are SHOULD | DCR is built (Claude falls back to it, and the brief asks for it). CIMD is a follow-up, see section 8 |
| "S256 only" | the spec only requires S256 and requires `code_challenge_methods_supported` in the metadata | advertise `["S256"]` and refuse `plain` |
| nothing on `iss` | the AS SHOULD return `iss` on authorization responses (RFC 9207), and clients MUST validate it | return `iss` on every redirect, success and error, and advertise `authorization_response_iss_parameter_supported: true` |
| nothing on `application_type` | DCR clients MUST send it (SEP-837) | accepted and stored, defaulted to `web` when absent (Claude's DCR may not send it yet) |
| serve may terminate TLS | `cbase serve` speaks plain HTTP only (Caddy in front, `net/http.h`) | a reverse proxy or relay is required; the RUNBOOK says so |
| a refresh token is always issued | clients MUST NOT assume one; public clients MUST get rotation | refresh tokens are always issued, and rotate (the existing session machinery) |

## 2. What Claude's connector does (verified 2026-12-01, https://claude.com/docs/connectors/building/authentication)

- Redirect URI: `https://claude.ai/api/mcp/auth_callback` for web, Desktop, mobile and Cowork.
  `https://claude.com/api/mcp/auth_callback` is unverified (the old support article is gone) and is allowlisted too because it costs nothing.
- Claude Code: loopback `http://localhost:<port>/callback` and `http://127.0.0.1:<port>/callback`, any port (RFC 8252).
- Registration: CIMD when the metadata advertises `client_id_metadata_document_supported` and `none` in `token_endpoint_auth_methods_supported`; else DCR via `registration_endpoint`; else the person's own client id and optional secret ("Advanced").
  DCR registers a new client on every fresh connection, so `/register` is called often and its rate limit must allow that.
- Token endpoint: public client (`none`) for DCR and CIMD; with a pasted secret, `client_secret_post` (unconfirmed outside Enterprise Managed Auth, so `client_secret_basic` is accepted too).
  The token endpoint takes form bodies.
- Scopes: the `scope` of the 401 challenge, else the PRM `scopes_supported`; Claude appends `offline_access` when the AS metadata lists it.
  The server must tolerate scope omitted and an unknown `offline_access`: this plan lists `offline_access` in the AS metadata `scopes_supported` only, never in the PRM or the challenge, and always issues a refresh token.
- `resource` is sent on the authorize and token requests, canonical (lowercase scheme and host, no trailing slash, no fragment, no default port, path kept).
  The PRM `resource` must equal the URL the person typed.
- A 401 is required (a `WWW-Authenticate` on a 200 is ignored); only the first `authorization_servers` entry is used.
  A 403 with `error="insufficient_scope"` triggers re-auth; any other 403 is terminal.
- Timeouts: 10 s for discovery, registration and token, 30 s for refresh.
  A dead refresh token must answer `invalid_grant`.
- Outbound IPs 160.79.104.0/21 and 153.61.208.0/20 (IPv4 only).
  Used in the RUNBOOK as an optional firewall note; the server does not filter on them.

## 3. Endpoints

All on when `cb_app.oauth_server` is true and `CBASE_PUBLIC_URL` is given (https outside dev).
Off, no route is registered (404), and a test proves the router and every other answer are unchanged.

| Method and path | What |
|---|---|
| `GET /.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp` (the suffix is `CBASE_OAUTH_RESOURCE_PATH`, default `/mcp`) | RFC 9728 document: `resource`, `authorization_servers`, `scopes_supported`, `bearer_methods_supported: ["header"]` |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 document: `issuer` = `CBASE_PUBLIC_URL`, the four endpoints, `response_types_supported ["code"]`, `grant_types_supported ["authorization_code","refresh_token"]`, `code_challenge_methods_supported ["S256"]`, `token_endpoint_auth_methods_supported ["none","client_secret_post","client_secret_basic"]`, `scopes_supported`, `authorization_response_iss_parameter_supported true`, `revocation_endpoint` |
| `POST /register` | RFC 7591 DCR, JSON in and out, allowlist and rate limit |
| `GET /authorize` | validate, then login page, then consent page |
| `POST /authorize` | login submit and consent submit (hidden `step` field), CSRF checked |
| `POST /token` | `authorization_code` and `refresh_token` |
| `POST /revoke` | RFC 7009 |
| `cb_oauth_require(ctx, req, res, scope)` | helper an app calls in its own route |

`/.well-known/openid-configuration` is not served (the client falls back from RFC 8414 first, which we answer).
Every response of these routes carries `Cache-Control: no-store`, and none is listed in `cached_paths` (the edge key is the path alone).

## 4. Storage

New store ops (in `cb_store_ops`), implemented in SQLite and DynamoDB, with a conformance test run on both:

- `oauth_client_put`, `oauth_client_get`: a registered client (id, optional secret hash, name, redirect URIs, application_type, created_at, expires_at).
  Unauthenticated DCR rows expire (TTL 30 days, refreshed on use) so the table cannot grow without bound.
- `oauth_code_put`, `oauth_code_take`: the code by its SHA-256 hash.
  Row: client_id, redirect_uri, code_challenge, resource, scope, user_id, expires_at (60 s), used.
  `oauth_code_take` is atomic: it marks the row used and returns it as it was, so a second take sees `used = true`.
  Replay then revokes the session that code created (the row also records `session_id` once issued).
- `oauth_grant_put`, `oauth_grant_get`: per session, the client_id, resource and scope an OAuth session was issued for.
  A separate row family, so existing sessions and refresh rows keep their layout and no column is added to a live table.

SQLite: three new tables in `providers/local/sql/schema.sql` (`oauth_clients`, `oauth_codes`, `oauth_grants`), idempotent `CREATE IF NOT EXISTS`, `CB_SCHEMA_VERSION` 10 to 11.

DynamoDB (new rows in "THE ITEM LAYOUT", `aws_json.h`):

```
OAUTHCLIENT#<client_id>  CLIENT   a registered client (TTL expires_at)
OAUTHCODE#<code hash>    CODE     an authorization code (TTL expires_at, a minute)
OAUTHGRANT#<session id>  GRANT    the client, resource and scope of an OAuth session (TTL the session's end)
```

No new index is needed (every read is by key), so `cbase.yaml` needs no change; `unit_dynamo.c`'s template check must still pass.

## 5. The token change

`jwt.c` today writes version 1: sub, session, iat, exp, email, username.
Version 2 appends `aud_len u8 | aud | scope_len u8 | scope` after the username, under the same HMAC.

- Version 1 tokens (foolish, amgi, every first-party client) verify exactly as before: `cb_jwt_verify` accepts 1 and 2, and a test checks a recorded v1 token still verifies.
- `cb_jwt_claims` gains `aud[]` and `scope[]`, empty for v1.
- Audience confusion in both directions is closed by one rule with one owner:
  `cb_auth_verify_bearer` (first-party routes) refuses a token with a non-empty `aud`;
  `cb_oauth_require` refuses a token with an empty `aud`, or an `aud` that is not this resource.
- A refresh token issued by `/token` carries the prefix `o1.`; `cb_auth_refresh` through `/v1/auth/refresh` refuses it, and `/token` refuses a token without it.
  A stripped prefix changes the hash, so it finds no row.
  The refresh at `/token` reads the session's grant row for the resource and scope and mints a v2 token from it.
- `cb_auth` gets two small entries: a sign-in with a username and password that returns the user (no session, for the login page, so lockout, the dummy bcrypt and the password rules are the existing path), and a session begin / refresh that take the audience and scope.
  The 180-day cap, rotation, reuse detection and revocation are the existing code, unchanged.

## 6. Security details

- Redirect URIs compared as exact strings.
  The registration allowlist is prefix based (`CBASE_OAUTH_REDIRECT_ALLOW`, default `https://claude.ai/api/mcp/auth_callback,https://claude.com/api/mcp/auth_callback,http://localhost,http://127.0.0.1`), and for the two loopback entries any port is accepted.
  The prefix check is on a parsed URI (scheme, host, port, path), not a string prefix, so `http://localhost.evil.test` and `http://127.0.0.1@evil.test` fail.
  A redirect URI with a fragment, userinfo or a non-https non-loopback scheme is refused.
- `/authorize`: an error with a bad client or redirect URI renders a page and never redirects.
  Other errors redirect with `error`, `state` and `iss`.
- Pages: no script and no third-party resource, one inline `<style>`, plus `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
  CSP is `default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.
- CSRF: the login page carries a token that is an HMAC (key derived from `CBASE_JWT_SECRET`, domain-separated) over the authorization request's hash and an expiry; stateless, checked in constant time, bound to the request it was shown for.
  The consent step carries a second token bound to the signed-in user, issued after the password check.
  The consent step is a short-lived signed blob (user id, request hash, expiry), so no session cookie exists.
- Codes and client secrets compared in constant time and stored as SHA-256.
  PKCE verifier compared in constant time.
- Logs carry client ids and outcomes, never a code, verifier, token or password.
- Rate limits (existing token buckets, new kinds): `CB_LIMIT_REGISTER_IP`, `CB_LIMIT_AUTHORIZE_IP` (login attempts), `CB_LIMIT_TOKEN_IP`.
  Sign-in through `/authorize` also takes the existing `SIGNIN_IP` and `SIGNIN_NAME` buckets and the table's per-account lockout.
- Viewer address: `cb_viewer_key` today trusts a header only with the origin secret or on Lambda, and never reads `X-Forwarded-For`.
  New setting `CBASE_TRUSTED_PROXIES` (comma list of IPs and CIDRs, default empty).
  A request whose socket peer is in the list has the standard `Forwarded` header (`for=`) or `X-Forwarded-For` read, taking the right-most entry that is not itself a trusted proxy.
  Default empty means no forwarded header is ever believed.
  Tests: a spoofed header from an untrusted peer is ignored; a trusted peer's header is used; the list's parse refuses bad entries; fuzz target for the parser.
- Dynamic registration is unauthenticated by design, so every unauthenticated surface is bounded: body cap 4 KiB, at most 5 redirect URIs of at most 255 bytes, client rows expire, per-address bucket.

## 7. Where each piece reuses existing code

| Piece | Reuses |
|---|---|
| Routes | `cb_router_add_all`, `cb_route` flags (as `auth_http.c`) |
| Passwords, lockout, dummy bcrypt | `cb_auth_signin` internals in `auth.c` |
| Sessions, rotation, reuse detection, revoke | `issue`, `begin_session`, `cb_auth_refresh`, `cb_auth_logout` |
| Rate limits | `rate_limits.c` rules |
| Config | `config.c` with `num_parse_i64` |
| JSON | `core_json.c` (new section, "OAuth") and the gate in `unit_json_gate.c` |
| Random | `cb_random_bytes` (codes, client ids, secrets); no other source |
| Time | `cb_auth_now` and times passed in |
| Fuzz | `core/fuzz/fz_*.c` and the `corpus/` replay |
| Tests | `t.h`, `lib_proc`, `lib_client`, `lib_auth_fakestore` |

## 8. Left out on purpose

- Client ID Metadata Documents: needs an outbound fetch with SSRF guards and HTTP caching, and Claude falls back to DCR when we do not advertise it.
  The registration code is kept behind one `cb_oauth_client_lookup` so CIMD slots in later.
- Sign in with Apple on the login page: the page is a plain password form, and the owner account is made ahead of time.
  Not added, to keep the page free of script (Apple's web flow needs JS).
- `/.well-known/openid-configuration`.
- Signup from the page exists behind `CBASE_OAUTH_ALLOW_SIGNUP` (default off).

## 9. Order of work

1. Config: `oauth_server`, `CBASE_OAUTH_*`, `CBASE_TRUSTED_PROXIES` and the viewer-key change, with tests.
2. Pure parts: PKCE, redirect URI parse and allowlist, form and query parsers, JSON in `core_json.c`, each with unit tests and fuzz targets.
3. Token v2 and the audience rule, with the v1 compatibility test.
4. Store ops, SQLite then DynamoDB, with the conformance suite.
5. Endpoints and pages, with the unit tests.
6. The example app and the end-to-end test; the SDK conformance run (kept out of `make check`).
7. Docs: `docs/OAUTH.md`, DESIGN, README, RUNBOOK, `mutation_checks.md`.
8. `make check` and `make check-asan`, then the PR.
