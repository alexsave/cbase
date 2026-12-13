# The Mac server: the old public name us-east-3.alexsave.com is removed (OLD2)

Status: PLANNED. No mutation has been made yet. The dispatcher runs each check after the build, and replaces PLANNED with the results.

All in providers/local/ops. Note: the checks of 2026-12-12-mac-tunnel.md that name mac_Caddyfile now apply to mac_Caddyfile_public, which test/mac_caddy_tunnel_test.sh runs.
For each check: make the change in the tree, run the test named, read the failing assertion, restore the file from a copy, and compare it byte for byte.

mac_app.sh and test/mac_app_test.sh:

- mac_app.sh: app_health made to call health() only -> `upgrade of an app with a host site asks its own name at the door` and `upgrade asks no public name and no prefix` (in the tunnel-only section too).
- mac_app.sh: app_health made to call health() and then door_health -> `upgrade of an app with a host site does not ask the public name or its prefix`.
- mac_app.sh: the `PUBLIC_SITES = 1` die of a --host-less install deleted -> `an install with no --host is refused: this Caddyfile serves apps at their own names only`.
- mac_app.sh: the prefix site written in tunnel-only mode too (the `PUBLIC_SITES = 1` guard on the snippet dropped) -> `no prefix site is written`.
- mac_app.sh: ORIGINS made always `https://$APP_HOST,https://$HOST` -> `a new env file allows the app's origin alone`.

mac_Caddyfile, mac_setup.sh and test/mac_caddy_door_only_test.sh:

- mac_Caddyfile: the line `auto_https off` deleted -> `the Caddyfile turns automatic HTTPS off`.
- mac_Caddyfile: a `{$CBASE_MAC_DOMAIN} { respond 200 }` site added -> `the Caddyfile has no public-name placeholder`, `the Caddyfile has no site on port 80 or 443` and `no Caddy listener is on port 80 or 443`.
- mac_Caddyfile: the `bind 127.0.0.1` of the catch-all deleted -> `every Caddy listener is on 127.0.0.1`.
- mac_Caddyfile: the line `admin 127.0.0.1:2019` deleted -> `the admin API is named on 127.0.0.1`.
- mac_Caddyfile: `client_ip_headers Cf-Connecting-IP` deleted -> `the door names the visitor Cloudflare names`.
- mac_Caddyfile: the catch-all's `respond 404` deleted -> `the door turns other names away`.
- mac_setup.sh: CADDYFILE_SRC made always `mac_Caddyfile_public` -> test/mac_setup_args_test.sh `the default branch installs mac_Caddyfile` and `mac_Caddyfile_public is installed only in the branch that tests the public name`.
- mac_setup.sh: the refusal of an unknown second argument deleted -> test/mac_setup_args_test.sh `the old command line (a public name as second argument) is refused`.

mac_watchdog.sh and test/mac_watchdog_test.sh:

- mac_watchdog.sh: the removed certificate check put back (`openssl s_client -connect 127.0.0.1:443 -servername "$domain"`) -> `a certificate that ends within 10 days is not asked for, so no alarm`, `in tunnel mode no certificate is asked for`, `with no public name no certificate is asked for` and `no-router: no certificate is asked for`.

test/mac_setup_lib_test.sh:

- mac_setup_lib.sh: install_caddyfile's validate made a no-op -> `a file validate refuses is not installed` (unchanged check), and the new `the real caddy accepts mac_Caddyfile (tunnel only) with no public name` stays green only with the empty public name.
- mac_Caddyfile: a placeholder `{$CBASE_MAC_DOMAIN}` as a site address added, the empty public name kept -> `the real caddy accepts mac_Caddyfile (tunnel only) with no public name` red.
