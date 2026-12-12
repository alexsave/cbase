# The Mac server: openloops at its own name through a Cloudflare Tunnel (#155)

All in providers/local/ops: mac_tunnel.sh with its tests test/mac_tunnel_test.sh, mac_watchdog.sh's tunnel mode with test/mac_watchdog_test.sh, and mac_Caddyfile's tunnel door with mac_app.caddy and test/mac_caddy_tunnel_test.sh (the real caddy in a scratch directory).
Each mutant was made in the tree, the test run, and the file restored from a copy and compared byte for byte.

- mac_tunnel.sh: the door grep's `|| die` made a no-op -> `a Caddyfile without the tunnel's door is refused`.
- mac_tunnel.sh: the cert.pem test made always false -> `a second install does not log in again`.
- mac_tunnel.sh: tunnel_id's `$2 == n` dropped -> `an existing tunnel of another name is not taken`.
- mac_tunnel.sh: the credentials made 644 -> `the credentials are the user's, 0600`.
- mac_tunnel.sh: `--overwrite-dns` dropped -> `the record is pointed at the tunnel, replacing an A record`.
- mac_tunnel.sh: the ingress rule check's `|| die` made a no-op -> `a config that does not send the name to the door is refused`.
- mac_tunnel.sh: the job step's cmp short-circuit made always false -> `a second install leaves the job running`.
- mac_tunnel.sh: the capped-logs grep made always false -> `the tunnel's log is capped once`.
- mac_tunnel.sh: remove's rm of the marker made a no-op -> `remove turns tunnel mode off`.
- mac_watchdog.sh: the tunnel guard dropped from the A record check -> `tunnel mode: the A record is not asked`.
- mac_watchdog.sh: the router door's elif made a separate if -> `tunnel mode: the router's door is not asked`.
- mac_watchdog.sh: the cloudflared kickstart made a no-op -> `tunnel mode: a disconnected cloudflared is kickstarted`.
- mac_watchdog.sh: the second readiness test's `!` dropped -> `tunnel mode: still disconnected checks in to /fail`.
- mac_watchdog.sh: the tunnel front door's `!` dropped -> `tunnel mode: a name that does not answer through Cloudflare checks in to /fail`.
- mac_watchdog.sh: the tunnel guard dropped from the Wi-Fi address check -> `tunnel mode: healthy checks in to the plain URL`.
- mac_watchdog.sh: the cloudflared block's guard made always true -> `router mode: cloudflared is not asked`.
- mac_watchdog.sh: the `tunnel=` addition to the status line made a no-op -> `tunnel mode: the status line names the tunnel`.
- mac_Caddyfile: `client_ip_headers Cf-Connecting-IP` deleted -> `the door names the visitor Cloudflare names`.
- mac_app.caddy: `{client_ip}` put back to `{remote_host}` -> the same.
- mac_Caddyfile: the servers block's listener address dropped (trust on every listener) -> `HTTPS does not believe Cf-Connecting-IP`.
- mac_Caddyfile: the door's catch-all for other names deleted -> `the door turns other names away`.
- mac_Caddyfile: the door's site block deleted -> the test's precheck, `the scratch Caddyfile has no door`.

Then an app at its own name (mac_app.sh --host, mac_app_host.caddy; mac_app_test.sh, now 122 assertions) and a tunnel serving several names:

- mac_app.sh: the CBASE_ALLOWED_ORIGINS line not appended -> `a new env file allows the public name's origin`.
- mac_app.sh: --host's public URL made the public name's prefix -> `a new env file's issuer is the app's name`.
- mac_app.sh: install's door_health dropped -> `a door that does not answer with the app fails install`.
- mac_app.sh: door_health returning at once -> the same.
- mac_app.sh: the hosts import check made always false -> `a Caddyfile that does not import the hosts refuses --host`.
- mac_app.sh: the name-taken die made a no-op -> `another app at the same name is refused`.
- mac_app.sh: remove leaving the host site -> `remove deletes the host site`.
- mac_app.sh: the env lines to set not printed -> `and says which lines to change`.
- mac_app.sh: --host equal to the public name allowed -> `a --host that is the public name is refused`.
- mac_app.sh: an env file at the app's name read as holding the prefix -> `an install without --host keeps the host site`.
- mac_app_host.caddy: `{client_ip}` put back to `{remote_host}` -> `an app's own name gets the whole path, the visitor's address, ...`.
- mac_Caddyfile: the hosts import deleted -> the same.
- mac_app_host.caddy: the site made `https://__APP_HOST__` -> `an app's own name is not served on HTTPS`.
- mac_watchdog.sh: the names read from the tunnel file's first line -> `tunnel mode: each listed name is asked`.
- mac_watchdog.sh: the fallback to the public name dropped -> `tunnel mode: the front door is asked by the name alone`.
- mac_watchdog.sh: the per-name check's `!` dropped -> `tunnel mode: the /fail line names the app's name`.
- mac_tunnel.sh: the ingress rules written for the first name alone -> `the config has a rule for each name, to the door`.
- mac_tunnel.sh: the twice-given check made always true -> `a name given twice is refused`.
- mac_tunnel.sh: the tunnel file without the names -> `tunnel mode lists the tunnel, then the names`.

Then the review of 558f1816 (H1-H4, M1-M6, L1-L4) and the dispatcher's changes; each mutant made in the tree, the test run, the file restored from a copy and compared byte for byte:

- mac_tunnel.sh: the readiness die made a no-op -> `not ready: DNS untouched`.
- mac_tunnel.sh: the tunnel file written before the DNS loop -> `the tunnel file is written only after DNS`.
- mac_tunnel.sh: ingress validate of the new config skipped -> `a config cloudflared refuses stops the install`.
- mac_tunnel.sh: the job reloaded only when not loaded -> `a second install reloads the job, so it runs the config just written`.
- mac_tunnel.sh: the installed names left out of the union -> `a new name is added to the installed ones`.
- mac_tunnel.sh: --replace ignored -> `--replace drops the names not given`.
- mac_tunnel.sh: the installed tunnel's name not enforced -> `a --name other than the installed tunnel's is refused`.
- mac_tunnel.sh: the link test dropped from the staged credentials -> `credentials that are a link are refused, nothing copied`.
- mac_tunnel.sh: config.yml written through instead of renamed -> `a link at config.yml is replaced, its target untouched`.
- mac_tunnel.sh: the {remote_host} refusal made a no-op -> `a site that names the visitor by {remote_host} is refused`.
- mac_tunnel.sh: the DNS state line dropped -> `it says which names moved, which failed and which were not tried`.
- mac_tunnel.sh: the records before not kept -> `the records before are kept`.
- mac_tunnel.sh: the copied credentials 0440 -> `the credentials are the serving user's alone to read`; owned by root:group -> the same.
- mac_tunnel.sh: the re-run's mode fix 0440 -> `a re-run puts the installed credentials back to the user's alone`.
- mac_tunnel.sh: the directory owned by the user -> `the directory is root's, so the user cannot replace the credentials or link in their place`.
- mac_tunnel.sh: dns-before 0600 -> `the config and the records before are root's, the group may read`.
- mac_tunnel.sh: -f dropped from the page through Cloudflare -> `a Cloudflare error page fails Verify`.
- mac_tunnel.sh: remove's DNS lines dropped -> `remove prints each name's DNS now and before`.
- mac_tunnel.sh: the user's staged credentials left -> `the user's copy of the credentials is removed`.
- mac_tunnel.sh: the public-name refusal made always false -> `the server's own public name is refused without --public-name`.
- mac_tunnel.sh: the tunnel named for the first name instead of the server -> `it creates the tunnel, named for the server, ...`.
- mac_tunnel.sh: same_page made always true -> `a page Cloudflare rewrote fails Verify`.
- mac_tunnel.sh: the login's deletion made a no-op -> `once Verify passes the account login is deleted`.
- mac_tunnel.sh: --keep-login ignored -> `--keep-login keeps the account login, and says to delete it`.
- mac_tunnel.sh: a failed Verify going on to delete the login -> `a failed Verify keeps the login for the re-run`.
- mac_app.sh: upgrade's prefix from the env file alone -> `upgrade asks the health under the installed site's prefix`.
- mac_app.sh: install's site-prefix branch skipped -> `an install without --prefix after the issuer moved keeps the site's own prefix, not the default`.
- mac_app.sh: the door's health label dropped -> `in tunnel mode the health line names the door`; the door's request made 443's -> `in tunnel mode the health is asked at the door with the public name`.
- mac_app.sh: the reload made a no-op -> `an install that changes nothing still reloads Caddy`.
- mac_app.sh: remove leaving the name in the tunnel file -> `remove takes its name out of the tunnel file, keeping the tunnel's name`.
- mac_app.sh: the site-prefix refusal made a no-op -> `another app at the moved app's prefix is refused, by its site`.
- mac_app.sh: both origins reduced to the public name's -> `a new env file allows both origins`; phase 1 never said -> `and says phase 1`; phase 1 always said -> `with phase 1 done, only phase 2 is said`; phase 2 never said -> `and phase 2, the issuer once the name answers from outside`.
- mac_watchdog.sh: public_tunneled always 1 -> `app name only: the public name's A record is still asked`, `... router door ...`, `... a private Wi-Fi address still checks in to /fail`; the loop's != made = -> the first of those.
- mac_watchdog.sh: the certificate's checkend "!" dropped -> `a certificate that runs out within 21 days checks in to /fail`; CERT_WARN_DAYS 0 -> the same; CERT_WARN_DAYS 60 -> `a certificate with 30 days left is not an alarm yet`; the cert_end guard dropped -> `no certificate to read is not an alarm here`; the public_tunneled guard dropped -> `the public name in the tunnel: its certificate is not asked`.
- mac_watchdog.sh: a fallback to the public name for a file with no names put back -> `a tunnel file with no names left keeps the public name's router checks`.
- mac_setup_lib.sh: the five mutations listed in test/mac_setup_lib_test.sh's header.
- mac_app_host.caddy: {client_ip} put back to {remote_host} -> `the app gets the visitor's address with the upgrade`; `request_header -Upgrade` added -> `a WebSocket upgrade through the door comes back 101`.

Then the second review of 67457b9b (N1-N10) and the credential layout it settled (the directory root:<group> 0750, only <id>.json the user's 0400):

- mac_tunnel.sh: STOP_WAIT_S 30 -> `the reload waits for an old job that drains for 45 s (ExitTimeOut 40)`.
- mac_tunnel.sh: BOOTSTRAP_TRIES 1 -> `a bootstrap that fails twice is tried again`.
- mac_tunnel.sh: the DOWN line made a no-op -> `a bootstrap that keeps failing says the tunnel is DOWN and how to start it`.
- mac_tunnel.sh: same_page without the two 200 checks -> `two error pages that match do not pass Verify`.
- mac_tunnel.sh: same_page without the non-empty checks -> `two empty pages do not pass Verify`.
- mac_tunnel.sh: the staged credentials' id check dropped -> `staged credentials that are not this tunnel's (a link elsewhere) are refused, nothing copied`.
- mac_tunnel.sh: dns_now asking 1.1.1.1 -> `the records before and Verify ask the zone's own name server`.
- mac_tunnel.sh: VERIFY_TRIES 1 -> `Verify waits for a slow zone instead of failing`.
- mac_tunnel.sh: config.yml's names not read -> `a re-run with one name keeps the other one of the stopped install`.
- mac_tunnel.sh: a login that existed before deleted too -> `a login that existed before the run is kept, with the step to delete it`.
- mac_tunnel.sh: the directory made the user's -> `the directory is root's, so the user cannot replace the credentials or link in their place`.
- mac_watchdog.sh: no-router left out of router_checks -> `no-router: the public name's A record is not asked`, `no-router: a router door that cannot answer and a private Wi-Fi address are not alarms`.
- mac_watchdog.sh: the certificate check under router_checks -> `no-router: the certificate is still asked`.
- mac_app.sh: the last name's message always the install -> `remove of the tunnel's last name says to remove the tunnel, not an install with no names`.
- mac_tunnel.sh: the staged credentials read as root -> `a hard link to a file the user cannot read gets nothing, even one naming the tunnel`; the deletes made as root -> `the staged credentials are read, and they and the login deleted, with the user's rights`; cloudflared run as root -> `every cloudflared the script runs, it runs as the user`.
- mac_tunnel.sh: same_page without the cf-ray header -> `a page that did not come through Cloudflare (no cf-ray) does not pass Verify`.
- mac_tunnel.sh: remove leaving config.yml -> `an install after a remove does not bring the removed names back`.
- mac_setup_lib.sh: public_route reading the tunnel file's first line too -> `the tunnel's own name line is not a name it serves`; its grep without -x -> `a name that only contains the public name is not it`; no no-router branch -> `no-router: neither the router nor Cloudflare is expected`.

Then a change of internet provider. These were made on scratch copies of providers/local/ops, never in the tree:

- mac_tunnel.yml: edge-ip-version left out -> `the config takes IPv4 or IPv6 as the network offers them, and names no address but loopback`.
- mac_tunnel.plist: KeepAlive false -> `launchd keeps cloudflared running: at boot, and again whenever it exits (no network at its start)`.
- mac_tunnel.sh: remove without the house's address now -> `remove says the house's address now, beside the record from before`.
- mac_watchdog.sh: cloudflared not restarted -> `new provider: a tunnel still down after the gap is restarted, and the check-in is healthy`.
- mac_watchdog.sh: the house's address written in -> `new provider: the status line carries the new address`, `new provider with a router that forwards: the old A record is an alarm that names the new address`.
- A LAN address in mac_tunnel.yml, a public one in MAC_RUNBOOK.md, the Tailscale one in mac_watchdog.sh -> `no file holds a house's address`; a 2601: address in mac_pf.conf -> `no file holds a global IPv6 address` (mac_network_test.sh).

Then the third review of ebce4ca0 (W1-W3), on scratch copies as well:

- mac_tunnel.sh: zone_ns starting at the name itself -> `the new name is never asked of the public resolver, only its zone is`; starting at the parent even when that is a top-level domain -> `a name that is the zone itself asks its own zone's name server`.
- mac_tunnel.sh: the script's login not recorded, or its record left behind -> `a login made by a run whose Verify failed is deleted by the later run that passes, with its record`; the record believed without comparing the checksum -> `a login that has replaced the script's since is not the script's, and stays`; any login taken for the script's -> `a login from before any run stays through a failed run and the one that passes`.
- mac_tunnel.sh: remove not asking whether the job is gone, or going on when it is not -> `a job that will not unload: remove says so, not unloaded, and changes nothing`; not waiting for it -> `remove waits for a job that drains for 45 s`.
- mac_tunnel.sh: remove not reading dns-before -> `a second remove lists the DNS names again, and says the job was not loaded`.
