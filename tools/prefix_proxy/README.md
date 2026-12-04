# prefix_proxy

A proxy for tests that does what a Caddy `handle_path /openloops/*` in front of an app does, and nothing more.
It is the one copy of that proxy: tools/fake_claude's test_trip, the example/mcp_todo smoke (case 17) and a product's own test use it.

## What it imitates

Caddy's `handle_path PREFIX/*` plus the two well-known rewrites of docs/OAUTH.md section 4.1.
A request goes one of three ways:

- A path under the prefix goes upstream with the prefix removed, query string kept.
  The bare prefix is the root (`/openloops?a=1` becomes `/?a=1`).
  A path that only starts with the prefix's letters (`/openloopsX`) is not under it.
- The two paths that RFC 9728 and RFC 8414 build by inserting the well-known segment before the prefix go upstream unchanged:
  `/.well-known/oauth-protected-resource<prefix>/...` and `/.well-known/oauth-authorization-server<prefix>`.
- Every other path is answered `404` by the proxy itself, so a URL of the flow that leaves the prefix fails the test.
- A target of 2048 bytes or more is answered `414` and counted as refused; it is never cut short and sent on.

An empty prefix forwards every path unchanged.

Upstream gets the client's headers as sent (Host included, as Caddy does), with `X-Forwarded-For: 198.51.100.77` in place of any the client sent, and `Connection: close`.
When the upstream cannot be reached, or closes without answering, the client gets `502 Bad Gateway` (as Caddy answers), so a test's failure says the server was not there.
One request per connection, one at a time.
It listens on 127.0.0.1 only and connects to 127.0.0.1 only.
It uses no randomness and no JSON.

## The program

```
build/prefix_proxy --upstream PORT --prefix /openloops [--port-file FILE]
```

It binds 127.0.0.1 port 0, writes the port it got to FILE once it listens, and runs until SIGTERM (exit 0).
It prints one line per request to stderr: `routed <path>` or `refused <path>`.
A product builds it from its cbase submodule as it builds `build/fake_claude`: `make -C cbase build/prefix_proxy`.

## The library

prefix_proxy.h and prefix_proxy.c: `pp_start(prefix, upstream_port)` starts a proxy on a thread of its own, `pp_port` reads back its port, `pp_set_upstream` sets the upstream once the server behind it has reported its own, `pp_count` and `pp_entry` read what it routed or refused, `pp_stop` ends it.
`pp_route` is the rule alone.

## Test

`make prefix-proxy-test` (part of `make check`) runs test/test_prefix_proxy.c against a stub upstream.
Its mutants are in docs/mutation_checks/2026-12-04-prefix-proxy.md.
