# fake_claude

A connector session as Claude plays it, in C: one run walks a whole OAuth trip against an MCP server and then uses it.
It is a test tool and is never shipped.
It talks plain HTTP to loopback only (a URL naming any other host is refused before a socket exists), so it runs on loopback alone.
docs/OAUTH.md section 8 ("What Claude's connector does") is the behaviour it imitates, and tools/oauth_conformance/driver.mjs is the SDK-based walk it does at least all of.

It is the oracle an MCP product on cbase runs in its own CI, and the base for a passkey test later.
The only other end-to-end client, tools/oauth_conformance.sh, downloads the MCP TypeScript SDK, so it stays out of `make check`.

JSON appears here because it is the wire format of OAuth and MCP; tools/ is outside the JSON gate (tools/fake_stripe/README.md says why).
The files:

| File | What it holds |
|---|---|
| `fake_claude.c` | The twelve steps, the page reader and the command line |
| `fc_json.c`, `fc_json.h` | A strict JSON reader of its own, and a string quoter |
| `fc_http.c`, `fc_http.h` | The loopback HTTP/1.1 client and a growable string |
| `test/` | `test_units.c`, `test_stub.c`, `test_trip.c` and their `harness.h` |

It includes nothing from core/ or providers/ (the repository gate keeps every C file under tools/ to tools/ and lib/); it takes lib/rng.h, lib/fnv.h, lib/num_parse.h, lib/sha256.c and lib/b64/b64.c.

## Running it

```
fake_claude --mcp-url URL --user NAME --password PW
            [--redirect-uri URI] [--client-name NAME] [--seed NAME] [--consent allow|deny]
            [--steps LIST] [--call NAME ARGS_JSON]... [--grace-ms N]
```

- `--mcp-url` is the MCP endpoint as the person would type it into Claude, for example `http://127.0.0.1:8642/mcp`, or `http://127.0.0.1:8080/openloops/mcp` behind a path prefix.
- `--user` and `--password` are the account that signs in on the login page.
- `--redirect-uri` defaults to `https://claude.ai/api/mcp/auth_callback`, and `--client-name` to `Claude`.
  The redirect URI is never visited: it is Claude's, and the fake takes the code from the `Location` header.
- `--seed` names the generator of the PKCE verifier and the state (default `fake_claude`).
  The generator is lib/rng.h's splitmix64, seeded from the name through lib/fnv.h, so the same seed draws the same verifier and state.
  Nothing here is a secret: the fake and the server are both under test.
- `--consent deny` presses Deny instead of Allow.
- `--call NAME ARGS_JSON` calls a tool once the session is open; it may be given up to eight times, and `ARGS_JSON` must be a JSON object.
- `--grace-ms` is how long a spent refresh token counts as a retry and not as reuse (default 10500: cbase's grace is 10 s, `CB_AUTH_REUSE_GRACE_MS`).
  Against a server with no grace, `--grace-ms 0` skips the wait.
- Exit status 0 and `PASS` as the last line when every step that was asked for held; 1 and one line `FAIL <step>: <what was expected> / <what came back>` for the first that did not; 2 for a usage error or a URL that is not loopback http.
- Every step that holds prints one `ok <step>: ...` line first, so a test can see what was checked and the URLs that were used.
  Tokens and the code are never printed.

`--steps LIST` runs some of the steps: names or numbers, comma separated, a range as `A-B`.
Steps run in their order whatever the list says.
A step that needs what an earlier one learned says so (`FAIL login: a login page from the authorize step / the authorize step has not run`), except `resource`, which builds the RFC 9728 URL from the MCP URL when `challenge` did not run.

## The steps

| # | Name | What it does and checks |
|---|---|---|
| 1 | `challenge` | `POST` of an `initialize` with no token: `401`, `WWW-Authenticate: Bearer` with `resource_metadata="..."`; the `scope` is kept when there is one |
| 2 | `resource` | `GET` of that URL (RFC 9728): `200` JSON, `resource` equal to the MCP URL in canonical form (lowercase scheme and host, default port, trailing slash and fragment dropped), the first `authorization_servers` entry as the issuer, `scopes_supported` |
| 3 | `asmeta` | `GET` of `<origin>/.well-known/oauth-authorization-server<issuer path>` (RFC 8414 section 3.1) and, when that is not `200`, `<issuer>/.well-known/oauth-authorization-server`, as Claude falls back: `issuer` equal to the issuer, `S256` in `code_challenge_methods_supported`, the authorization, token, registration and (when listed) revocation endpoints each inside the issuer (the issuer and then `/`, so under the prefix) and a path of ordinary segments (a `.` or `..` segment, plain or percent-encoded with `%2e` in any case, is refused), whether `offline_access` and `authorization_response_iss_parameter_supported` are advertised |
| 4 | `register` | `POST` of the registration (RFC 7591) as Claude sends it: `client_name`, `redirect_uris`, `grant_types` `authorization_code` and `refresh_token`, `response_types` `code`, `token_endpoint_auth_method` `none`; `201` and only `201` (RFC 7591 section 3.2.1) with a `client_id`, the redirect URI echoed, and no other auth method |
| 5 | `authorize` | `GET` of the authorization endpoint: `response_type=code`, `client_id`, `redirect_uri`, an S256 `code_challenge`, `state`, `scope` (the challenge's, else `scopes_supported`, plus `offline_access` when advertised) and `resource` (the MCP URL, canonical); `200` and a page with a post form and no script; the cookies it sets are kept |
| 6 | `login` | the form's `action` resolved as a browser does, against the URL the page came from, held inside the issuer, and a path of ordinary segments (a `.` or `..` segment, plain or percent-encoded, is refused; a root-absolute action behind a prefix is a failure); every hidden input in order, `username`, `password` and `step=login`, with `Origin` (the issuer's origin) and the cookies; `200` and a consent page with Allow and Deny buttons, else the page's error text is reported |
| 7 | `consent` | the consent form posted the same way with `decision=allow` (or `deny`); `302` or `303` to the redirect URI, not followed. With `--consent deny` the redirect must carry `error=access_denied`, the same `state` and, when the metadata advertises it (or when it is there at all), the issuer as `iss` (RFC 9207 section 2); that is reported (`ok consent: Deny came back as error=access_denied with the same state`), and the step then fails, because there is no code to go on with |
| 8 | `code` | the redirect's `code`, `state` equal to the one sent, and `iss` equal to the issuer (required when the metadata advertises it) |
| 9 | `token` | `POST` of the code exchange: `code_verifier`, `redirect_uri`, `client_id`, `resource`; `200` with `Cache-Control: no-store` (RFC 6749 section 5.1), `token_type` Bearer, an `access_token`, a positive integer `expires_in`, a `refresh_token` and a non-empty `scope` |
| 10 | `mcp` | with `Authorization: Bearer`, `Accept: application/json, text/event-stream` and `Content-Type: application/json`: `initialize` (the protocol version is kept, and sent as `MCP-Protocol-Version` and the session id as `Mcp-Session-Id` from then on), `notifications/initialized` (`202` and only `202`), `tools/list`, then each `--call` as `tools/call`; every answer must be JSON-RPC 2.0 with the request's id and a `result` (a JSON body, or in an event stream the event that is the response to the request: the `data:` lines of an event joined with a newline, notifications and requests of the server's own skipped), and `isError` must not be true; each result is printed |
| 11 | `refresh` | `POST` of the refresh grant: a new pair, a rotated refresh token, and the new access token works at the MCP endpoint; then, once `--grace-ms` has passed since the first use, the spent refresh token is presented again and must be refused with `400` and `error` `invalid_grant` (RFC 6749 section 5.2; `invalid_client`, `invalid_request` and a `401` are failures) |
| 12 | `revoke` | `POST` to the revocation endpoint (RFC 7009) with the refresh token and `client_id`: `200`; a refresh with it is then refused (`400` `invalid_grant`), and the access token gets `401` at the MCP endpoint |

Two details of steps 11 and 12 come from cbase's session code (docs/OAUTH.md sections 3.5 and 7).
A spent refresh token presented again inside the grace is a retry and gets a new pair, so the rotation check has to wait the grace out, and past it the reuse ends the whole session.
Step 12 therefore signs in again (steps 5 to 9) for a live session when step 11 spent the first one, and says so (`ok revoke: the refresh step spent this session, signing in again for a live one`); run alone or after step 10 it revokes the session it has.

## What the HTML reader reads

Only the first `<form method="post">`: its `action`, its hidden `<input>`s (name and value, in order) and its `<button name="decision">`s; and the text of a `<p class="error">`.
Comments are skipped, and a `<script>` tag anywhere is a failure.
Attribute values may be double-quoted, single-quoted or bare, and the five entities `cb_page_escape` writes (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&#39;`) are decoded.

## Build and test

- `make build/fake_claude` from the repository root builds the fake with nothing of cbase linked in.
- `make fake-claude-test` (part of `make check`, a few seconds beyond the 10 s the refresh rotation waits out) builds the example server with its own Makefile (`make -C example/mcp_todo build/cbase`, unchanged) and runs three programs:
  - `test_units.c` holds the strict JSON reader (what it reads and each thing it refuses), the loopback-only URL rule (a blank or a control byte in the target is refused), the form and percent coding, the HTTP client's framing (by length, which must be exact, chunked, by the close) and the `WWW-Authenticate` parameter reader (a quoted string is one unit);
  - `test_stub.c` runs the fake against a stub server that checks what the fake sends (the authorization request's parameters, the PKCE proof, `Origin`, the cookie, the token request's fields, the protocol header) and is right in the baseline cases and wrong in one thing in each of the others: a 401 with no `resource_metadata`, a state that does not come back, a form action outside the issuer, a refresh token that is not rotated, and so on through every step; each case asserts the step the `FAIL` line names and what it expected;
  - `test_trip.c` runs it against the real example server (`example/mcp_todo`, `CBASE_DEV=1`, a temporary database, an owner made through `POST /v1/auth/signup`): the whole trip at the root of an origin (through a proxy that forwards every path) and behind `/openloops` through tools/prefix_proxy (its README.md: strips the prefix, forwards the two inserted well-known paths unchanged and answers 404 to every other path); every port is bound to port 0 by its owner (the proxy in the test, the server in its own process, which reports it in its startup line) and read back, so none is chosen before it is bound (RUNBOOK.md "Under a path prefix"); a wrong password (`FAIL login`), a denied consent (`FAIL consent`), the seed, `--steps` and the loopback rule.
- `make fake-claude-asan` is the same with the fake and the tests built under AddressSanitizer and UBSan.
- Every case is mutation-checked (docs/mutation_checks.md, "The fake Claude connector").

## Not imitated

- HTTPS, and any host that is not `127.0.0.1` or `localhost`.
- Client ID Metadata Documents, and the person's own client id and secret ("Advanced"): registration is always dynamic (docs/OAUTH.md section 9).
- Claude's timeouts (10 s for discovery, registration and token, 30 s for a refresh): every call waits up to 15 s.
- A `403` with `error="insufficient_scope"` triggering a new authorization.
- The MCP specification's fallback to the well-known protected resource metadata URL when a `401` carries no `resource_metadata`: the fake fails at `challenge` instead, which is stricter than Claude.
- A fallback to `/.well-known/openid-configuration` when the OAuth authorization server metadata is not found.
- Any protocol version but the one pinned in `PROTOCOL_VERSION` (`2025-06-18`), sent in the `initialize` and as `MCP-Protocol-Version`.
- A browser: no script runs, no redirect is followed, no `Referer` is sent, and the pages' CSS is not read.
- Anything of the MCP protocol past `initialize`, `notifications/initialized`, `tools/list` and `tools/call` (no streaming `GET`, no sessions beyond echoing an `Mcp-Session-Id` the server sets).
- Nothing in this tool has been run against Claude itself; it is a reading of Claude's documented behaviour, and where that is unconfirmed (docs/OAUTH.md section 8) the fake is the strict side.
