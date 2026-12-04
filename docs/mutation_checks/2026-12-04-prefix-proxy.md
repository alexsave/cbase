# tools/prefix_proxy: the one prefix-stripping proxy, extracted from smoke_mcp_todo (17) and test_trip

Each line: the file, the mutation, and the assertion of tools/prefix_proxy/test/test_prefix_proxy.c that went red.
Each mutant was written over the file, the test rebuilt and run, and the file then rewritten from the original (no git checkout) and the test seen green.
The assertions are quoted as the test prints them.

- tools/prefix_proxy/prefix_proxy.c: no `/` boundary after the prefix: "/openloopsX is refused with 404 (got 200)".
- prefix_proxy.c: the bare prefix goes upstream as "" and not "/": "the bare prefix is the root".
- prefix_proxy.c: the bare prefix drops its query: "the bare prefix keeps its query".
- prefix_proxy.c: a stripped path drops its query: "the query string is kept".
- prefix_proxy.c: the RFC 8414 path accepts a longer path (`pl >=`): "/.well-known/oauth-authorization-server/openloops/x is refused with 404".
- prefix_proxy.c: the RFC 9728 path accepts the bare prefix with no slash after it: "/.well-known/oauth-protected-resource/openloops is refused with 404".
- prefix_proxy.c: the RFC 9728 path of another prefix of the same length accepted: "/.well-known/oauth-protected-resource/xpenloops/mcp is refused with 404".
  The first form of this mutant survived: the refused path was shorter than the prefix, so the old check failed by length alone.
  The same-length "xpenloops" paths were added to the test, and the mutant then went red.
- prefix_proxy.c: the RFC 8414 path of another prefix of the same length accepted: "/.well-known/oauth-authorization-server/xpenloops is refused with 404" (it survived in the same way until the same-length path was added).
- prefix_proxy.c: the inserted well-known paths counted as stripped: "counts: 7 stripped, 0 unchanged, 0 refused".
- prefix_proxy.c: every other path routed and not refused: "/authorize is refused with 404 (got 200)".
- prefix_proxy.c: an empty prefix refuses: "an empty prefix forwards every path".
- prefix_proxy.c: a refusal forwarded upstream and not answered 404: "/authorize is refused with 404 (got 200)".
- prefix_proxy.c: the client's X-Forwarded-For kept: "X-Forwarded-For is replaced, not appended".
- prefix_proxy.c: X-Forwarded-For not set (header renamed): "X-Forwarded-For is replaced, not appended".
- prefix_proxy.c: `Connection: close` not sent: "Connection: close is set".
- prefix_proxy.c: the Host header dropped: "the client's Host is kept".
- prefix_proxy.c: the request body not forwarded: "the body is forwarded".
- prefix_proxy.c: pp_set_upstream does nothing: "an upstream set after the start is used".
- prefix_proxy.c: refusals not counted: "refused count 0" (the count of refusals).
- prefix_proxy.c: the log of requests not kept: "entry 7 is the first refusal".
- tools/prefix_proxy/main.c: --port-file not written: "--port-file holds the bound port".
- main.c: SIGTERM ignored: "SIGTERM ends the program with exit 0".
- main.c: no trace printed: "stderr has a routed line".
- main.c: a missing --upstream accepted: "no --upstream is a usage error".
  The first run of this mutant hung the test (the program ran for ever); the test now waits 5 s and kills it, and the mutant is red.

The two callers are held by their own assertions, which the library now serves: smoke_mcp_todo (17) (`refused == 2`, `unchanged == 2`, `stripped == 11`) and test_trip (2) (`refused == 0`, `stripped > 6 && unchanged >= 2`, the well-known and form-action URLs).
Those are the old assertions with the old proxy replaced; checked: the strip mutant (the prefix not removed) turned smoke_mcp_todo (17) and test_trip (2) red (the 401 and the challenge URL assertions), and both were green again after the file was rewritten.
