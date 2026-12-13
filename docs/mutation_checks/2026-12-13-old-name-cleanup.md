# The Mac server: the old public name us-east-3.alexsave.com is removed (OLD2)

Status: RECORD. Each mutant was made on a copy of the file in providers/local/ops, the test named was run, and the file was restored.
All tests are in providers/local/ops/test.
The checks of 2026-12-12-mac-tunnel.md that name mac_Caddyfile now apply to mac_Caddyfile_public, which mac_caddy_tunnel_test.sh runs.

| File | Mutant | Test | Failing check |
|---|---|---|---|
| mac_Caddyfile | `auto_https off` deleted | mac_caddy_door_only_test.sh | the Caddyfile turns automatic HTTPS off |
| mac_Caddyfile | a `{$CBASE_MAC_DOMAIN}` site added | mac_caddy_door_only_test.sh | the Caddyfile has no public-name placeholder |
| mac_Caddyfile | `bind 127.0.0.1` deleted | mac_caddy_door_only_test.sh | every Caddy listener is on 127.0.0.1 |
| mac_Caddyfile | `admin 127.0.0.1:2019` deleted | mac_caddy_door_only_test.sh | the admin API is named on 127.0.0.1 |
| mac_Caddyfile | `client_ip_headers` deleted | mac_caddy_door_only_test.sh | the door names the visitor Cloudflare names |
| mac_Caddyfile | the catch-all `respond 404` deleted | mac_caddy_door_only_test.sh | the door turns other names away |
| mac_Caddyfile_public | the sites import deleted | mac_caddy_tunnel_test.sh | the door names the visitor Cloudflare names |
| mac_setup.sh | the default source made mac_Caddyfile_public | mac_setup_args_test.sh | the default branch installs mac_Caddyfile |
| mac_setup.sh | the unknown-argument refusal made a no-op | mac_setup_args_test.sh | the old command line (a public name as second argument) is refused |
| mac_setup.sh | the `--public-name` needs-a-name check deleted | mac_setup_args_test.sh | --public-name without a name is refused |
| mac_setup.sh | the removal of the domain file made `true` | mac_setup_args_test.sh | a run with no public name removes the domain file |
| mac_setup.sh | the plist domain insert made unconditional | mac_setup_args_test.sh | the plist gets CBASE_MAC_DOMAIN only when a public name is given (a line added in OLD2) |
| mac_caddy.plist | a CBASE_MAC_DOMAIN key added | mac_setup_args_test.sh | the plist template names no public name |
| mac_app.sh | app_health made to call health() only | mac_app_test.sh | the door's health is asked with the app's name |
| mac_app.sh | app_health made to call door_health and health | mac_app_test.sh | upgrade of an app with a host site does not ask the public name or its prefix |
| mac_app.sh | the `PUBLIC_SITES` refusal of an install with no --host deleted | mac_app_test.sh | an install with no --host is refused: this Caddyfile serves apps at their own names only |
| mac_app.sh | ORIGINS always names the public name | mac_app_test.sh | a new env file allows the app's origin alone |
| mac_app.sh | door_health does not compare the two bodies | mac_app_test.sh | a door that does not answer with the app fails install |
| mac_app.sh | door_health sends no Host header | mac_app_test.sh | the door's health is asked with the app's name |
| mac_watchdog.sh | an openssl s_client of the domain put back | mac_watchdog_test.sh | a certificate that ends within 10 days is not asked for, so no alarm; in tunnel mode no certificate is asked for; no-router: no certificate is asked for |
| mac_tunnel.sh | DOOR_SITE put back to `http://{$CBASE_MAC_DOMAIN}:PORT` | mac_tunnel_test.sh | the tunnel-only Caddyfile has the tunnel's door (a line added in OLD2) |

Survivors that stay:

- mac_app.sh: the `[ -f "$ROOT$HSNIP" ] || return 0` line of door_health.
  app_health calls door_health only when that file exists, so the line cannot change a result.
