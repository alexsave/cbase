# Mac server runbook

A MacBook run as an unattended server for the local provider: it comes back on the network by itself after any reboot, and is reached and watched from anywhere for months with nobody at the keyboard.
The first one is `us-east-3`.

## Quick start

1. `brew install tailscale batt`
2. Make a check in healthchecks.io: period 5 minutes, grace 10 minutes, and copy its ping URL.
3. In a Terminal window: `sudo providers/local/ops/mac_setup.sh us-east-3`
4. In the Tailscale admin console, open the machine and choose Disable key expiry.
5. System Settings > Users & Groups > Automatically log in as: your account (offered once FileVault has finished decrypting).
6. Once the setup's Verify block shows SSH password login off: in the Xfinity app (WiFi > View WiFi equipment > Advanced settings > Port forwarding), forward TCP 22 to this Mac.
   The gateway holds 3 rules, so the plan is 22, 80 and 443; staging reaches cbase through Caddy on 443, not its own 8080.
7. Plug in power (and Ethernet, when there is a port for it), leave the lid open, and reboot once to prove it comes back: `sudo reboot`, then `ssh us-east-3` from another tailnet machine.

## State (2026-12-02)

`us-east-3` is a MacBook Pro 13" M1 (2020, `MacBookPro17,1`) on macOS 26.2, on Wi-Fi.
Every root command asks for the user's password.

## What mac_setup.sh does, and why

Each step answers one way an unattended laptop goes dark.

| failure | answer |
|---|---|
| A reboot stops at the FileVault unlock screen, before the network is up | FileVault off (`fdesetup disable`); the disk is then readable by whoever holds the laptop |
| The Mac sleeps (idle, lid closed, standby, Power Nap) | `pmset -a sleep 0 standby 0 powernap 0 disablesleep 1` |
| A hibernation image the size of RAM (8 GB here) for a sleep that never comes | `pmset -a hibernatemode 0`, and the image deleted |
| A kernel freeze | `systemsetup -setrestartfreeze on` |
| A power cut | the battery carries it; at 8% the watchdog shuts down cleanly, and the Mac boots again when power returns (`nvram auto-boot=true`, no `BootPreference`) |
| Months at 100% charge swell the battery | `batt limit 80`, a root daemon |
| The Mac sits behind NAT, or changes networks | Tailscale as a system daemon (`brew services`), up at boot before anyone logs in, with `--ssh`, as `<hostname>` |
| The Tailscale login expires after 180 days | Disable key expiry in the admin console (quick start step 4) |
| The server's DNS follows Tailscale's | `--accept-dns=false` |
| Wi-Fi drops, or the router hangs | the watchdog cycles Wi-Fi after 10 minutes offline and reboots after 30, at most once every 6 hours and never in the first hour of uptime |
| `tailscaled` dies or wedges | the watchdog kickstarts it |
| Nobody learns that it is down | the watchdog checks in to healthchecks.io every 5 minutes, which emails when check-ins stop; on battery, with the disk over 90% or with Tailscale down, it checks in to `/fail` instead |
| Tailscale itself breaks (its login, its account, a wedged tailscaled) | a second, unrelated way in: OpenSSH straight to the Mac's public IPv6 address, keys only, `MaxAuthTries 3`, and pf blocking for a day any source that opens connections faster than 5 a minute |
| The second way in needs the address, and Comcast can change it | every check-in carries `ipv6=<the stable address>`, so the healthchecks.io dashboard shows the current one |
| Something else (Internet Sharing, an update) reloads pf and drops our rules | the watchdog owns pf: every run it enables pf, reloads the anchor when it is empty, and expires day-old blocks |
| A prompt that only the GUI can answer | Screen Sharing, which pf answers only from Tailscale |
| A reboot locks the login keychain, so Claude Code and gh lose their logins | automatic login (quick start step 5) |
| An outage drains the battery | Low Power Mode on battery only (`pmset -b lowpowermode 1`); plugged in it runs at full speed |
| A security fix waits for someone to click | security and minor macOS updates install by themselves; with FileVault off, their restart comes back on its own |

Every service is a LaunchDaemon, so the server works at the login window with nobody logged in.
Automatic login is what keeps the login keychain unlocked after a reboot, and with it every tool that keeps its login there (Claude Code, gh).

## Remote work

Claude Code's Remote Control server starts at login (`com.cbase.mac-claude`, a LaunchAgent made from `mac_claude.plist`), in `~/Dev`, named after the host: open the Claude app or claude.ai/code and pick it to start a session there.
It runs in auto permission mode; whatever needs approval asks in the app.
Its log is `~/Library/Logs/cbase-mac-claude.log`, and `launchctl kickstart -k gui/$(id -u)/com.cbase.mac-claude` restarts it.
The first time, trust `~/Dev` once: `cd ~/Dev && claude`, accept, and exit.

Long jobs (a Claude Code session, a build) run inside tmux, so a dropped connection leaves them running: `ssh us-east-3`, then `tmux new -A -s work`.
Claude Code's login is in the login keychain, so it works over SSH once automatic login has unlocked it at boot.
Heavy load heats a closed laptop: leave the lid open.

Root work is done with `sudo` and the user's password, typed in a real terminal (`ssh us-east-3`, or Terminal on the Mac).
That covers restarting tailscaled, batt or the watchdog (`sudo launchctl kickstart -k system/<label>`), `sudo softwareupdate -l` and `sudo softwareupdate -i -a`, `sudo reboot`, reading the pf rules or `sudo /usr/sbin/sshd -T`, and removing `/etc/cbase-mac/wifi-mac`.
A session opened from the phone cannot do any of it.

## The front door

Caddy (`com.cbase.mac-caddy`, from `mac_caddy.plist` and `mac_Caddyfile`) listens on 80 and 443 for the public name passed to `mac_setup.sh`, gets and renews its HTTPS certificate from Let's Encrypt by itself, and hands each name to its local service.
It runs as the user, not root: it faces the internet, and its binary is under `/opt/homebrew`, which the user can change; macOS lets any user listen on 80 and 443.
It needs the public name's A record to point at the house's IPv4 address and the router to forward TCP 80 and 443 to the Mac.
Its log is `~/Library/Logs/cbase-mac-caddy.log`; its certificates are in `~/Library/Application Support/Caddy`.
Every request, to the public name or to the bare address (scanners), goes on one line of `~/Library/Logs/cbase-mac-caddy-access.log`, which Caddy starts afresh past 5 MiB, keeping the last 2 gzipped.

## The Cloudflare Tunnel

Where the router cannot forward 80 and 443 to the Mac (the eero at the second house may be manageable only through TDS), the public name is served through a Cloudflare Tunnel instead.
`cloudflared` (`com.cbase.mac-tunnel`, from `mac_tunnel.plist` and `mac_tunnel.yml`) keeps outbound connections open to Cloudflare's nearest data center (Newark, about 16 ms from the house), and each visitor's request comes down one of them to Caddy's tunnel door, `127.0.0.1:8780`.
Nothing connects in to the house, so the router, the house's address, its changes and the Mac's Wi-Fi address stop mattering to the website.
SSH and Screen Sharing stay on Tailscale.

Quick start (Alex, once):

1. Cloudflare dashboard: Add a site, `alexsave.com`, Free plan; check that the imported records include the apex and `www` (Squarespace) and `us-east-3`, and add any that are missing.
2. Squarespace, Domains, `alexsave.com`, DNS settings, Nameservers: Use custom nameservers, the two Cloudflare named; wait for Cloudflare's "active" email (minutes to hours).
3. Cloudflare, SSL/TLS, Overview: Full; Edge Certificates: Always Use HTTPS on, Automatic HTTPS Rewrites on; Speed, Optimization: Rocket Loader off; Security, Bots: Bot Fight Mode off (it challenges the MCP and OAuth clients, which are not browsers).
4. On the Mac (`ssh us-east-3`): `brew install cloudflared`, then `sudo providers/local/ops/mac_setup.sh us-east-3 us-east-3.alexsave.com` (the current Caddyfile, with the tunnel door), then `sudo providers/local/ops/mac_app.sh install openloops --binary <the live build> --port 8642 --prefix /openloops` (the site file's `{client_ip}`).
5. `sudo providers/local/ops/mac_tunnel.sh install us-east-3.alexsave.com openloops.alexsave.com` (every name the tunnel serves; an app's own name needs its host site first, "An app at its own name" below): it prints a Cloudflare login URL once; open it in a browser on any machine, choose `alexsave.com`, and the script carries on by itself.
6. Read its Verify block: every line OK.

What `mac_tunnel.sh install` does, each step left alone when already right:

| step | what |
|---|---|
| login | `cloudflared tunnel login` as the user, once: `~/.cloudflared/cert.pem`, the account's permission to make tunnels and DNS records in the zone |
| tunnel | `cloudflared tunnel create <host>` once; its credentials, the tunnel's secret, in `/etc/cbase-mac/cloudflared/<id>.json`, the user's, 0600, in a 0700 directory |
| config | `/etc/cbase-mac/cloudflared/config.yml` from `mac_tunnel.yml`: the public name to `http://127.0.0.1:8780`, anything else 404; checked by `cloudflared tunnel ingress validate` and `ingress rule` |
| DNS | `cloudflared tunnel route dns --overwrite-dns`: the public name becomes a proxied CNAME to `<id>.cfargotunnel.com`, replacing the A record to the house |
| job | `com.cbase.mac-tunnel`, as the user, at boot, restarted when it exits; its log `~/Library/Logs/cbase-mac-tunnel.log`, capped by the watchdog |
| watchdog | `/etc/cbase-mac/tunnel` (the tunnel's name, then one name per line) turns tunnel mode on: each run asks cloudflared's `http://127.0.0.1:20241/ready` and kickstarts it when not connected, and asks each `https://<name>/` by name; the A record, the router's door and the Wi-Fi address are no longer checked; the status line ends `tunnel=<name>` |

`sudo providers/local/ops/mac_tunnel.sh status` prints the job's state, whether it is connected, and the watchdog's mode.

The tunnel's door:

- Caddy serves the same site there as on 443 (the `public_site` snippet in `mac_Caddyfile`), over plain HTTP on loopback: Cloudflare holds the visitor's HTTPS, and cloudflared to Cloudflare is its own TLS.
- Only that listener believes the visitor's address that Cloudflare names in `Cf-Connecting-IP`, and only from `127.0.0.1` (the `servers 127.0.0.1:8780` block): `{client_ip}` is the visitor there and the peer everywhere else, and the app sites pass it on as `X-Forwarded-For`, replacing any the client sent.
  So `cbase serve` (`CBASE_TRUSTED_PROXIES=127.0.0.1`) sees the real client, and its per-address limits work as before.
- `test/mac_caddy_tunnel_test.sh` runs the real Caddyfile and site template in a scratch Caddy and checks all of it.
- The issuer and every public URL stay `https://us-east-3.alexsave.com/...`: the visitor's Host is passed on unchanged.

What changes with Cloudflare in front:

- Cloudflare decrypts each request at its edge and serves its own certificate for the name.
  Caddy's Let's Encrypt certificate (expiring 2027-02-24) only matters for the 443 door, which nothing reaches through the TDS router; it stops renewing, harmlessly, and comes back by itself if the router ever forwards 80 and 443 again.
- A request body over 100 MB is refused at Cloudflare (Free plan).
- A response that sends no bytes for 100 seconds ends in a 524 at Cloudflare; WebSockets and server-sent events work, as long as a long-lived stream sends something (a comment line, a ping) at least that often.
- Cloudflare caches by file extension only (images, scripts, styles, fonts); HTML and API answers are never cached unless a rule says so, and none is set.
- Video streaming (Jellyfin) is against the Free plan's terms: it stays on Tailscale.

Undo (back to the router, where it can forward): `sudo providers/local/ops/mac_tunnel.sh remove` unloads the job and turns the watchdog back to router mode; in Cloudflare's DNS replace the name's CNAME with an A record to the house's address, DNS only (grey cloud); forward TCP 80 and 443 at the router.
The tunnel and its credentials stay for a later `install`.

## An app at its own name

An app can also be served at the root of a name of its own, `https://openloops.alexsave.com`, through the tunnel: no path prefix, so its issuer has no path, its OAuth metadata sits at the root where RFC 9728 and RFC 8414 put it for such an issuer, and Caddy hands it every request as it came.
`mac_app.sh install <name> ... --host <its name>` writes the site from `mac_app_host.caddy` into `/etc/cbase-mac/hosts/<name>.caddy`, on Caddy's tunnel door alone (`127.0.0.1:8780`): the name has no block on 443, so Caddy never asks Let's Encrypt for it, and Cloudflare holds its HTTPS.
The prefix site under the public name stays (`https://us-east-3.alexsave.com/openloops/`), for Tailscale and for a rollback.
A new env file then names `CBASE_PUBLIC_URL=https://<its name>` and `CBASE_ALLOWED_ORIGINS=https://<public name>` (the page under the prefix opens its socket from that origin); an env file that exists is never rewritten, and install prints the two lines to set by hand.
Install ends with the health check through the door as well: `http://127.0.0.1:8780/health` with the app's name as Host must answer what the app answers itself.
`remove` takes the host site out with the prefix site.

What a name of its own changes for a cbase app (openloops, on cbase `1aa94082`):

| what | at the root of its own name | under `/openloops` of the public name, after the issuer moves |
|---|---|---|
| the page and its assets | served at `/`; the page's paths are relative to its own directory (`brand/...`), and the client sends requests and the socket under the page's directory (cbase `client/hosts/cdom/cbc_cdom.h`, THE BASE PATH), which is empty at the root | still served; same page, base `/openloops` |
| `/v1/...` and the sockets `/ws`, `/ws/public` | at the root | under the prefix; the socket's upgrade is checked against the allowed origins (`cb_config_origin_allowed`), so the public name's origin must be in `CBASE_ALLOWED_ORIGINS` |
| sessions | the page keeps its session in the browser's storage for each site (IndexedDB, `openloops.session`), so a new name signs in once; cbase sets no cookies, so there is no cookie path | kept: first-party tokens do not name the public URL |
| OAuth issuer, `/authorize`, `/token`, `/register`, `/mcp` | `https://<its name>`, `https://<its name>/authorize`, ... | the metadata documents still answer under the prefix, but name the new issuer and resource: a client that starts here is told to go to the new name |
| the two metadata documents | `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource/mcp` at the root | the prefix-inserted forms still route to the app, and name the new issuer |
| OAuth tokens | a token's audience is `<issuer>/mcp` (docs/OAUTH.md), so tokens issued before the move are refused (`401 invalid_token`), and so are their refreshes: a connector is removed and added again at the new name | the same |
| openloops' Google sign-in (`OL_GOOGLE_CLIENT_ID`) | its redirect URI is `CBASE_PUBLIC_URL` + `/v1/google/callback` (openloops `src/server/gconnect.c`), so `https://<its name>/v1/google/callback` must be an authorized redirect URI of the Google OAuth client | the old URI stops being sent |

The move of openloops to `openloops.alexsave.com`, in order (ALEX marks a step Alex does himself):

1. ALEX, Google Cloud Console, the OAuth client of `OL_GOOGLE_CLIENT_ID`: add `https://openloops.alexsave.com/v1/google/callback` to the authorized redirect URIs, keeping the old one.
2. ALEX: Cloudflare zone active for `alexsave.com` (the quick start of "The Cloudflare Tunnel", steps 1 to 3).
3. ALEX on the Mac: `brew install cloudflared`, then `sudo providers/local/ops/mac_setup.sh us-east-3 us-east-3.alexsave.com` (the Caddyfile with the door and the hosts import).
4. ALEX: `sudo providers/local/ops/mac_app.sh install openloops --binary <the live build> --port 8642 --prefix /openloops --host openloops.alexsave.com`; it writes the host site, reloads Caddy and prints the two env lines.
5. ALEX: `sudo -e /etc/cbase-mac/apps/openloops.env`: `CBASE_PUBLIC_URL=https://openloops.alexsave.com` and `CBASE_ALLOWED_ORIGINS=https://us-east-3.alexsave.com`; then `sudo launchctl kickstart -k system/com.cbase.app.openloops`.
6. ALEX: `sudo providers/local/ops/mac_tunnel.sh install us-east-3.alexsave.com openloops.alexsave.com` (the Cloudflare login URL once), and its Verify block.
7. ALEX, claude.ai: remove the openloops connector and add it again as `https://openloops.alexsave.com/mcp`.
8. The checks from outside below.

Rollback, in order:

1. ALEX: the env file back to `CBASE_PUBLIC_URL=https://us-east-3.alexsave.com/openloops` (the allowed-origins line can stay), and kickstart the job.
2. ALEX, claude.ai: the connector back to `https://us-east-3.alexsave.com/openloops/mcp` (a new sign-in).
3. The host site may stay (it answers only through the tunnel); `sudo providers/local/ops/mac_tunnel.sh remove` if the tunnel goes too, then the DNS of "The Cloudflare Tunnel"'s undo.
4. The Google redirect URI can keep both entries.

Checks from outside (a phone on cellular, Tailscale off; or cbase-vm through SSM Run Command):

- `curl -sI https://openloops.alexsave.com/` answers 200 with a `cf-ray` header; the page loads and signs in in a browser.
- `curl -s https://openloops.alexsave.com/.well-known/oauth-authorization-server` names `"issuer":"https://openloops.alexsave.com"`, and `curl -s https://openloops.alexsave.com/.well-known/oauth-protected-resource/mcp` names `"resource":"https://openloops.alexsave.com/mcp"`.
- `curl -si -X POST https://openloops.alexsave.com/mcp` answers 401 with `resource_metadata="https://openloops.alexsave.com/.well-known/oauth-protected-resource/mcp"`.
- The connector added at the new name signs in and lists the tools.
- The socket: the page shows live updates; `curl -si -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Origin: https://openloops.alexsave.com' https://openloops.alexsave.com/ws/public` answers 101 (Cloudflare passes WebSockets); with `Origin: https://evil.example` it is refused.
- The visitor's address reaches serve: in `~/Library/Logs/cbase-mac-caddy-access.log` the request's client_ip is the phone's address, not 127.0.0.1; repeated bad sign-ins from it are limited while another address is not.
- `curl -s -o /dev/null -w '%{http_code}' https://openloops.alexsave.com/nothing` is the app's 404, and a name the tunnel does not route answers Cloudflare's 404.
- Over Tailscale, `https://us-east-3.alexsave.com/openloops/` still loads, signs in and opens its socket.
- After a rollback, the same checks against `https://us-east-3.alexsave.com/openloops`.

## Running a cbase app

An app built on cbase runs on this Mac as a LaunchDaemon behind Caddy, under a path prefix of the public name: openloops is `https://us-east-3.alexsave.com/openloops`.
`mac_app.sh` puts it there with one command, the same way every time.

Quick start:

1. `sudo providers/local/ops/mac_setup.sh us-east-3 us-east-3.alexsave.com`
2. `sudo providers/local/ops/mac_app.sh install openloops --binary <the app's cbase build> --port 8642 --prefix /openloops`
3. `curl https://us-east-3.alexsave.com/openloops/health`

Step 1 is needed once, for the Caddyfile that imports the apps' sites; `mac_app.sh` refuses to go on while the installed Caddyfile lacks that import.
`--prefix` defaults to `/<name>`, and `--user` (the serving user) to the account that ran `sudo`.
The prefix follows the issuer path rule of `CBASE_PUBLIC_URL`: one or more `/segment`, each of letters, digits, `-`, `.`, `_` and `~`, none `.` or `..`, no trailing slash.
A port or a prefix that another app's env file already holds is refused.
Then make the owner account against `http://127.0.0.1:8642` (RUNBOOK.md "Creating the owner account").

The other verbs:

- `sudo providers/local/ops/mac_app.sh upgrade openloops --binary <the new build>` swaps the binary by rename (the running process keeps its old file), restarts the job with `launchctl kickstart -k` and checks the health.
- `sudo providers/local/ops/mac_app.sh status openloops` prints the job's state, the log's last 20 lines and the health check.
- `sudo providers/local/ops/mac_app.sh remove openloops` takes the site out of Caddy, unloads the job and deletes its plist and binary; the data directory, the env file and the log stay, and it says where.

Every verb is safe to re-run: `install` changes only what differs from what it would write, and restarts the job only when its plist or binary changed.
Each ends with the health check through Caddy on this Mac (`curl --resolve <name>:443:127.0.0.1`), so it proves the proxy, the certificate and the app together.

What each file is, for an app `<name>`:

| file | from | what |
|---|---|---|
| `/usr/local/cbase/<name>/bin/cbase` | `--binary` | the app's binary, root's, 0755 |
| `/usr/local/cbase/<name>/data/` | | the working directory and the SQLite database (`CBASE_DB=<name>.sqlite` there), the serving user's, 0700 |
| `/etc/cbase-mac/apps/<name>.env` | `mac_app.env` | `CBASE_ENV_FILE`: the public URL, the listen address on loopback, the database, the trusted proxy and a new `CBASE_JWT_SECRET`, the serving user's, 0600; written once and never again, so edits to it stay |
| `/Library/LaunchDaemons/com.cbase.app.<name>.plist` | `mac_app.plist` | the job: `cbase serve` as the serving user at boot, restarted when it exits, umask 077; the comment at its top says what it takes from `cbase.service` |
| `/var/log/cbase-mac/<name>.log` | | the job's output; launchd keeps it open, so the watchdog caps it (a line in `/etc/cbase-mac/capped-logs`) |
| `/etc/cbase-mac/sites/<name>.caddy` | `mac_app.caddy` | the site: the prefix stripped for everything under it, the two OAuth well-known paths handed over unchanged (RUNBOOK.md "Under a path prefix"), validated with the whole Caddyfile before it goes in, then `caddy reload` |

## Finding a Wi-Fi spot

1. At the Mac's screen, run `open providers/local/ops/mac_wifi.command`.
2. Carry the Mac to a spot with a power outlet, lid open, and wait 10 seconds.
3. Keep the spot with the best 10 second average, then plug the Mac in.

The window shows the live signal in dBm, with labels in Russian and English; closer to 0 is better.
-65 or better is good, and -73 or worse is weak.
On 2026-12-12 a move of `us-east-3` took it from -67 to -29 dBm, and its link from 288 to 1200 Mbit/s.

## Getting in

- `ssh vlad@us-east-3` through Tailscale SSH, with your tailnet login.
- OpenSSH on port 22 with the keys in `~/.ssh/authorized_keys`; once that file has a key, password login is off (`/etc/ssh/sshd_config.d/050-cbase-mac.conf`).
- When Tailscale is down: `ssh vlad@<ipv4>`, with the house's address from the last check-in on the healthchecks.io dashboard (`ipv4=`); the router forwards TCP 22 to the Mac.
  Checked from outside on 2026-11-26: it works.
- Over IPv6 it does not work: the Xfinity gateway's port forwarding covers IPv4 only, and its IPv6 firewall can be opened only for the whole network.
  Checked on 2026-11-26 from cbase-vm (native IPv6, all egress allowed) through SSM Run Command: port 22 on both of the Mac's global addresses was closed.
  The check-in still carries `ipv6=`, for a gateway that forwards IPv6.
- Screen Sharing: `vnc://us-east-3` from Finder (Go, Connect to Server), from a machine on the tailnet.
  It works only once Screen Sharing is switched on in System Settings > General > Sharing at the Mac itself: `mac_setup.sh` starts the listener, but since macOS 12.1 a viewer is told "Screen Sharing is not permitted" until then (seen on 2026-11-29).
  So switch it on before the Mac leaves your hands.

## Where things are

| what | where |
|---|---|
| watchdog | `/usr/local/libexec/cbase-mac/mac_watchdog.sh`, run by `/Library/LaunchDaemons/com.cbase.mac-watchdog.plist` |
| its log | `/var/log/cbase-mac.log`, rotated by `/etc/newsyslog.d/cbase-mac.conf` |
| its state | `/var/db/cbase-mac/` (`offline_runs`, `last_watchdog_reboot`, `last_report`: the last status line) |
| SSH logins, accepted and refused | `/var/log/cbase-mac-ssh.log`, copied from the system log as they happen by `com.cbase.mac-sshlog` (from `mac_sshlog.plist`) and capped by the watchdog |
| web requests | `~/Library/Logs/cbase-mac-caddy-access.log` |
| the tunnel | `/etc/cbase-mac/cloudflared/` (config and credentials), `/Library/LaunchDaemons/com.cbase.mac-tunnel.plist`, its log `~/Library/Logs/cbase-mac-tunnel.log`; tunnel mode is `/etc/cbase-mac/tunnel` |
| pf rules | `/etc/cbase-mac/pf.conf` (from `mac_pf.conf`) in the anchor `com.apple/250.cbase-mac`: `sudo pfctl -a com.apple/250.cbase-mac -s rules`, blocked sources `sudo pfctl -a com.apple/250.cbase-mac -t cbase_ssh_abuse -T show` |
| the check-in URL | `/etc/cbase-mac/healthcheck-url` (mode 0600) |
| Tailscale | `sudo brew services info tailscale`, `tailscale status` |
| battery limit | `batt status` |

The watchdog's check-in is one plain-text POST, so a cbase endpoint on the VM can take healthchecks.io's place later by changing the URL file.

## Testing

`make ops-test` runs `test/mac_watchdog_test.sh`: the watchdog against stub macOS commands, on Linux as on macOS.
It runs `test/mac_tunnel_test.sh`, `mac_tunnel.sh` with `--root` against stub `cloudflared`, `launchctl`, `curl` and `dig` (macOS, for `plutil`), and `test/mac_caddy_tunnel_test.sh`, the real Caddyfile in a scratch Caddy on spare loopback ports (skipped without Caddy).
It also runs `test/mac_app_test.sh`: `mac_app.sh` with `--root` in a scratch directory, against stub `launchctl`, `caddy` and `curl`, on macOS (it needs `plutil`); with Caddy installed, the real `caddy validate` checks the main Caddyfile with the snippet, on copies in the scratch directory.
After a change to `mac_setup.sh`, re-run it on the Mac and read its Verify block, then reboot and check in from another machine.
