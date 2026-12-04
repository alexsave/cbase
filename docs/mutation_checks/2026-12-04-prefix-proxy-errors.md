# tools/prefix_proxy: 414 for a target too long, 502 for an upstream that is not there (prefix-proxy-errors)

The proxy cut a target over 2047 bytes short (sscanf's width) and sent the cut target on, and it closed the client's connection without a word when the upstream was down.
It now answers 414 to a target of 2048 bytes or more (counted as refused) and 502 when no byte of an answer came back from the upstream.
The tests are `test_long_target` and `test_upstream_down` in tools/prefix_proxy/test/test_prefix_proxy.c.

Each mutant was built and run on the Mac with the binaries deleted first (make misses a rebuild when the restored file has the same second as the binary), then the file was restored and the test seen green.

- The whole of prefix_proxy.c as it was before (3ec08ea7), the hypothesis: "a 2048-byte target is refused with 414 (got 200)", "a 2048-byte target never reaches the upstream", "the long target is counted refused (0)", "a dead upstream is answered 502 (got -1)".
- prefix_proxy.c: the 502 never sent (`if (answered == (size_t)-1)`): "a dead upstream is answered 502 (got -1)".
- prefix_proxy.c: the long target recorded as stripped: "the long target is counted refused (0)".
- prefix_proxy.c: the long target answered 404 and not 414: "a 2048-byte target is refused with 414 (got 404)".

The 2047-byte case ("a 2047-byte target goes upstream") holds the limit from the other side: a rule that refused at 2047 would turn it red.
