# router: the public URL's own origin is always allowed (upgrade-own-origin)

A page served under `CBASE_PUBLIC_URL=https://<host>/<prefix>` opened its socket at `wss://<host>/<prefix>/ws` with `Origin: https://<host>`, and the upgrade was answered 403 "origin not allowed", because only `cors_origins` and `CBASE_ALLOWED_ORIGINS` were read.
The origin of the public URL is now worked out once by `cb_config_load` (`cb_config_public_origin_set` into `cfg->public_origin`) and allowed by `cb_config_origin_allowed`, the one owner the router's CORS answers, its preflights, a socket's upgrade and MCP's origin rule all read.
The passkeys' relying-party origin (`cb_oauth_passkey_rp`) now reads the same `cb_config_url_origin`.

The tests are `upgrade_public_origin` and `url_origins` in core/test/unit_http.c, `the_origin_rule_comes_first` in core/test/unit_mcp.c, `public_origin_at_load` in core/test/unit_config.c and `upgrades_by_origin` in core/test/unit_server_edges.c (over a real socket).
Before the fix they failed: unit_http 31 checks, unit_mcp 4, unit_config 5, unit_server_edges 1.

Each mutant was applied to core/src/config.c, the five test programs rebuilt and run on the Mac, and the file restored byte for byte from a copy, then slept 1.2 s and touched so make rebuilt it.

- M1, `cb_config_origin_allowed` without the public origin (`(false && own_origin(...)) || origin_listed(...)`, the old rule): unit_http.c:728 `upgrade_status(&ctx, "https://us-east-3.example.com") == 101`, unit_mcp.c:1001 `send_rq(... .origin = "https://api.example" ...) == 200`, unit_config.c:712 `cb_config_origin_allowed(&c, "https://us-east-3.example.com")`, unit_server_edges.c:644 `fd >= 0`.
- M2, `cb_config_load` without `cb_config_public_origin_set`: unit_config.c:711 `c.public_origin == "https://us-east-3.example.com"`.
- M3, the default port kept (`port = -1` for 443 and 80 removed): unit_http.c:729 `upgrade_status(&ctx, "https://us-east-3.example.com:443") == 101`, unit_http.c:750 `cfg.public_origin == "https://us-east-3.example.com"`, unit_mcp.c:1003 the `:443` origin `== 200`, unit_config.c:716, unit_oauth_passkey.c:889 `origin == CASES[i].origin`.
- M4, `own_origin` comparing exactly only (another spelling never read through `cb_config_url_origin`): unit_http.c:729 the `:443` origin `== 101`, unit_http.c:730 `"HTTPS://US-East-3.Example.com"` `== 101`, unit_http.c:756 `"http://h.example:80"` `== 101`, unit_mcp.c:1003.
- M5, scheme and host not lowercased: unit_http.c:730 `"HTTPS://US-East-3.Example.com"` `== 101`, unit_http.c:803 `out == OK[i].origin`, unit_oauth_passkey.c:888 `rp == CASES[i].rp_id`.
- M6, `own_origin` reading an Origin with a path (the slash check removed): unit_http.c:735 `upgrade_status(&ctx, no[i]) == 403` for `https://us-east-3.example.com/` and `https://us-east-3.example.com/prefix`.
- M7, the path prefix not cut (`alen = strlen(auth)`): unit_http.c:727 `cfg.public_origin == "https://us-east-3.example.com"`, unit_mcp.c:1001, unit_config.c:711, unit_server_edges.c:644, unit_oauth_passkey.c:887.
- M8, userinfo let through (`'@'` not refused): unit_http.c:810 `!cb_config_url_origin(bad[i], out, sizeof out)` for `https://u@h.example`.

End to end, the example's `build/cbase serve` on 127.0.0.1 with `CBASE_PUBLIC_URL=https://us-east-3.example.com/openloops` answered a WebSocket upgrade to `/ws` with `Origin: https://us-east-3.example.com` 403 under M1 and 101 with the fix; `Origin: https://evil.example` was 403 and no Origin was 101 under both.
