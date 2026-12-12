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

## State (2026-12-12)

`us-east-3` is a MacBook Pro 13" M1 (2020, `MacBookPro17,1`) on macOS 27.2.1, on Wi-Fi.
Every root command asks for the user's password.

The DNS of `alexsave.com` is at Cloudflare since 2026-12-12 11:55 ET (name servers `lennox.ns.cloudflare.com` and `meadow.ns.cloudflare.com`, DS empty); Squarespace keeps the registration and the website.
The `us-east-3` A record holds the house's public address of that day, 64.35.206.153, which changes with the provider.
No `openloops` record exists yet: `mac_tunnel.sh install` creates it.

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

Where the router cannot forward 80 and 443 to the Mac, names are served through a Cloudflare Tunnel instead.
`cloudflared` (`com.cbase.mac-tunnel`, from `mac_tunnel.plist` and `mac_tunnel.yml`) keeps outbound connections open to Cloudflare's nearest data center (Newark, about 16 ms from the house), and each visitor's request comes down one of them to Caddy's tunnel door, `127.0.0.1:8780`.
Nothing connects in to the house.
SSH and Screen Sharing stay on Tailscale.

At a house whose router cannot forward ports, the public name's route through the router can only fail, and its check would keep every check-in on `/fail`, hiding a real alarm such as the tunnel down: `sudo touch /etc/cbase-mac/no-router` turns off the watchdog's A-record, router and Wi-Fi-address checks (the certificate check stays), and `mac_setup.sh`'s Verify skips the router line; delete the file where the router forwards again.

The server's own public name, `us-east-3.alexsave.com`, stays out of the tunnel unless `--public-name` says otherwise: it keeps its A record to the house, DNS only, so it is a way back that does not depend on Cloudflare, and the watchdog keeps every check of its own route (the A record, the router's door, the Wi-Fi address, its certificate).

Cloudflare's side is done (2026-12-12 11:55 ET, the dispatcher with Alex): the zone `alexsave.com`, Free plan, its name servers set at Squarespace (the registrar) to Cloudflare's two.
Every record is now changed at Cloudflare, never at Squarespace.

| name | type | value | whose |
|---|---|---|---|
| `alexsave.com` (the apex) | A | 198.185.159.144 | Squarespace's website |
| `www` | CNAME | `ext-sq.squarespace.com` | Squarespace's website |
| `_domainconnect` | CNAME | `_domainconnect.domains.squarespace.com` | Squarespace's |
| `us-east-3` | A | the house's public address ("State"; "When the internet provider changes") | the Mac |

All four are DNS only (grey cloud), so the website and the old name are served exactly as before.
There was no MX, TXT or CAA record to keep.
An app's own name gets its record, the only proxied one, from `mac_tunnel.sh install`; no script touches any other.

The zone's settings, each because it would change what the Mac sends or refuse who calls it:

| setting | value | why |
|---|---|---|
| SSL/TLS mode | Full | |
| Always Use HTTPS | on | |
| Automatic HTTPS Rewrites, Email Address Obfuscation, Rocket Loader, Web Analytics | off | each rewrites the page's bytes or adds a script to it |
| Bot Fight Mode, AI Labyrinth, Bot Preference Sync | off | the MCP and OAuth clients, Claude's connector included, are not browsers |
| AI search, training and agents | allowed | the same |
| Site insights sharing | off | |
| DNSSEC | off | turning it on later needs its DS record at Squarespace, the registrar |

`mac_tunnel.sh`'s Verify compares each page through Cloudflare with the page at Caddy's door, byte for byte, so a setting that rewrites the page shows as a FAIL.
Check the zone from any machine: `dig +short NS alexsave.com @1.1.1.1` names the two servers above ("State"), and `dig +short DS alexsave.com @1.1.1.1` is empty.

`sudo providers/local/ops/mac_tunnel.sh install <name>...` (the order is in the script's header; each step is safe to re-run after any failure):

| step | what |
|---|---|
| names | the installed ones (`/etc/cbase-mac/tunnel`, and `config.yml`'s after a first install that stopped early) and the ones given; `--replace` drops the others, and only it; the public name only with `--public-name`; refused while any Caddy site still names the visitor by `{remote_host}` |
| login | `cloudflared tunnel login` as the user, once: `~/.cloudflared/cert.pem`, which can make tunnels and DNS records anywhere in the zone; it prints a URL to open in a browser on any machine |
| tunnel | `cloudflared tunnel create <server>` once, its credentials written into the user's `~/.cloudflared`, read with the user's rights (no link, soft or hard, reaches a file the user cannot read) and checked to name this tunnel's id, then put into `/etc/cbase-mac/cloudflared/<id>.json`: the user's, 0400, so only that user (and root) can read the tunnel's secret; the directory is root's (0750, the user's group may enter), so the user can neither replace the file nor put a link in its place; `config.yml` and `dns-before` are root's, 0640 |
| config | `config.yml` from `mac_tunnel.yml`, one rule per name to `http://127.0.0.1:8780`, anything else 404; written beside it, checked by `cloudflared tunnel ingress validate` and `ingress rule` for each name, then renamed into place; a refused one leaves the installed one as it is |
| job | `com.cbase.mac-tunnel`, as the user, (re)loaded on every install so it runs this config: the old job given up to 60 s to drain (`ExitTimeOut` 40 s for cloudflared's 30 s grace period), the bootstrap tried 3 times, and if it still fails the tunnel is down and install says so with the command that starts it; its log `~/Library/Logs/cbase-mac-tunnel.log`, capped by the watchdog; then `http://127.0.0.1:20241/ready` waited for: without it, install stops with DNS and the watchdog untouched |
| DNS | each name's records before, from its zone's own name server, kept in `/etc/cbase-mac/cloudflared/dns-before` (once per name); then `cloudflared tunnel route dns --overwrite-dns`: a proxied CNAME to `<id>.cfargotunnel.com`; a failure says which names moved, which failed and which were not tried |
| watchdog | `/etc/cbase-mac/tunnel` (the tunnel's name, then the names), written only after DNS: each run asks `/ready` and kickstarts cloudflared when not connected, and asks each `https://<name>/` by name; the public name keeps its own checks unless it is listed, or `/etc/cbase-mac/no-router` says the router cannot forward (below); the status line ends `tunnel=<name>` |
| Verify | each check asked again for up to 3 minutes: the name's zone (its own name server, never a resolver's cache) sends it to Cloudflare, and its page through Cloudflare (with the `cf-ray` header only Cloudflare adds) and at Caddy's door are each exactly 200, not empty, and the same bytes (decoded): an error page or a rewritten page fails; then, when every line is OK, a `cert.pem` the script made, in this run or in an earlier one whose Verify failed (its checksum is in `/etc/cbase-mac/cloudflared/login`), is deleted, as the user; any other, or `--keep-login`, is left, with the step to delete it |

`sudo providers/local/ops/mac_tunnel.sh status` prints the job's state, whether it is connected, and the watchdog's names.

The tunnel's door:

- Caddy serves the public name's site there as on 443 (the `public_site` snippet in `mac_Caddyfile`), and each app's own name (`/etc/cbase-mac/hosts`), over plain HTTP on loopback: Cloudflare holds the visitor's HTTPS, and cloudflared to Cloudflare is its own TLS.
- Only that listener believes the visitor's address that Cloudflare names in `Cf-Connecting-IP`, and only from `127.0.0.1` (the `servers 127.0.0.1:8780` block): `{client_ip}` is the visitor there and the peer everywhere else, and the app sites pass it on as `X-Forwarded-For`, replacing any the client sent.
  So `cbase serve` (`CBASE_TRUSTED_PROXIES=127.0.0.1`) sees the real client, and its per-address limits work as before.
- `test/mac_caddy_tunnel_test.sh` runs the real Caddyfile and site templates in a scratch Caddy and checks all of it, a WebSocket upgrade included.

What changes with Cloudflare in front:

- Cloudflare decrypts each request at its edge and serves its own certificate for each name it proxies.
- A request body over 100 MB is refused at Cloudflare (Free plan).
- A response that sends no bytes for 100 seconds ends in a 524 at Cloudflare; WebSockets and server-sent events work, as long as a long-lived stream sends something (a comment line, a ping) at least that often.
- Cloudflare caches by file extension only (images, scripts, styles, fonts); HTML and API answers are never cached unless a rule says so, and none is set.
- Video streaming (Jellyfin) is against the Free plan's terms: it stays on Tailscale.

Updating cloudflared: `brew upgrade cloudflared` (Homebrew owns the binary; `no-autoupdate` keeps cloudflared from replacing itself), then `sudo launchctl kickstart -k system/com.cbase.mac-tunnel` (it drains for up to 30 s, within the plist's `ExitTimeOut` 40 s), then `curl -s http://127.0.0.1:20241/ready` answers 200 within a few seconds and `sudo providers/local/ops/mac_tunnel.sh status` says connected.
If the new version will not connect: `brew uninstall cloudflared && brew install cloudflared@<the previous version>` where Homebrew still has it, or download the previous release from GitHub (cloudflare/cloudflared) into `/opt/homebrew/bin/cloudflared` after checking its SHA-256 against the release page, and kickstart again.

Undo: `sudo providers/local/ops/mac_tunnel.sh remove` unloads the job (one that will not unload stops it there, with nothing else changed), turns the watchdog's tunnel mode off, and deletes `config.yml`, and prints each name's DNS now and before, and the house's address now; then at Cloudflare's DNS each tunneled name is deleted, or goes back to what it was (the public name, if it was tunneled: an A record to the house's address now, DNS only, since the one in `dns-before` can be an earlier provider's).
A second `remove` prints the same names again, from `dns-before`.
The tunnel and its credentials stay for a later `install`.

## When the internet provider changes

The public address, the router, the Mac's LAN address and its Wi-Fi address all change; there can be IPv6, or an address shared with other customers (CGNAT).
No file here names any of them (`test/mac_network_test.sh`), so nothing is reinstalled.

What comes back by itself:

| what | why |
|---|---|
| the tunnel (`openloops.alexsave.com`) | cloudflared only dials out, from whatever address the Mac has, so CGNAT and a changed address do not matter, and its DNS record names the tunnel, not the house. `edge-ip-version: auto` takes IPv4 or IPv6. |
| Tailscale (SSH, Screen Sharing, the hosts line for the old name) | it dials out too, and the Mac keeps its Tailscale address |
| the watchdog's status line | it asks for the house's address on every run (`ipv4=`) |

Three things bring the tunnel back, each covering what the one before cannot:

1. cloudflared retries a connection it lost for as long as it runs, with a growing pause (read in its source on 2026-12-12: `supervisor.go` makes its backoff with `retryForever`).
2. It exits when its first connection at a start fails (the same file), so a start with no network ends the process: launchd starts it again 10 s later, every time (`KeepAlive`, `ThrottleInterval` 10), and at boot (`RunAtLoad`).
3. A cloudflared that runs but holds no connection is restarted by the watchdog within 5 minutes of the Mac being online (`/ready`), and reported on `/fail` if that does not help.

The tests cover 2's plist keys and 3 with stubs; cloudflared itself has not been run on this Mac, so 1 is proven the first time by `mac_tunnel.sh status` after Wi-Fi is switched off and on.

Before the switch, while the Mac can still be reached:

- The Mac must be able to join the new network with nobody at its keyboard: give the new router the old network's name and password, or connect Ethernet, or have someone at the house who can join it.
  Without one of these it stays offline, whatever the tunnel does.
- Expect the watchdog to turn Wi-Fi off and on after 10 minutes offline and to reboot after 30 (at most every 6 hours); healthchecks.io reports the silence.

After the switch:

1. `sudo providers/local/ops/mac_tunnel.sh status` says connected, and `https://openloops.alexsave.com/` loads from a phone on cellular.
   If not, read `~/Library/Logs/cbase-mac-tunnel.log`: the new router must let the Mac out on port 7844 (UDP, or TCP); a gateway firewall set to its strictest can block it.
2. The `us-east-3` A record still holds the old provider's address, which another customer can be given: change it by hand (Alex, at Cloudflare's DNS, DNS only) to the `ipv4=` of the last check-in.
   With `no-router` set the watchdog does not compare it, so nothing reminds you.
   Behind CGNAT (the router's own WAN address differs from `ipv4=`, or starts 100.64 to 100.127), or with no `ipv4=` at all, no A record can lead to the Mac: delete it; the hosts line and Tailscale do not use it.
3. Can the new router forward ports?
   - No: `/etc/cbase-mac/no-router` stays, and nothing else changes.
   - Yes, and the old name should be public again: reserve the Mac's LAN address in the router, forward TCP 80 and 443 (and 22) to it, then `sudo rm /etc/cbase-mac/no-router`.
     macOS uses another private Wi-Fi address on each network, so `/etc/cbase-mac/wifi-mac` must name the new one (`ifconfig en0 ether`), or go with the private address turned off.
     The watchdog then checks the A record, the forwards and the Wi-Fi address again, naming the new address in any alarm, and Caddy renews the old name's certificate by itself.

## The old name over Tailscale, and its certificate

How `us-east-3.alexsave.com` reaches the Mac over Tailscale today (checked on the Mac on 2026-12-12 with `tailscale dns status`): not through MagicDNS.
MagicDNS is on for the tailnet (suffix `tail1267a5.ts.net`), so `us-east-3` and `us-east-3.tail1267a5.ts.net` resolve to the Mac's Tailscale address, 100.79.167.97, on a device that uses Tailscale's DNS; but the tailnet has no split-DNS route for `alexsave.com` (its only route is `ts.net`), so the name itself resolves through public DNS, to the house's address, where the router forwards nothing.
It works only on a client with a hosts line, `100.79.167.97 us-east-3.alexsave.com` (Alex's laptop, since 2026-12-03); Caddy then answers on 443 with the Let's Encrypt certificate for the name.

That certificate expires on 2027-02-24, and Caddy renews it only through the router's ports 80 and 443, which are closed today (a router that forwards them again renews it by itself, and none of the below is needed).
The watchdog checks in to `/fail` from 21 days before (2027-02-03), naming the date, while the public name is not in the tunnel.
By 2027-02-01, Alex decides one of:

1. Recommended: retire `us-east-3.alexsave.com` as a way to the apps. Over Tailscale use `https://us-east-3.tail1267a5.ts.net/openloops/` with Tailscale's own certificate: switch on HTTPS Certificates in the Tailscale admin console (DNS page; today the tailnet has none: `CertDomains` is empty), let Caddy's user fetch it from tailscaled (tailscaled's `TS_PERMIT_CERT_UID` set to vlad's uid in its launchd environment; check this against Tailscale's and Caddy's current documentation when doing it), and add a site for that name on 443 (Caddy gets and renews Tailscale certificates for `*.ts.net` names from tailscaled by itself, with no ports opened). The prefix site and the rollback then use that name.
2. A certificate by DNS-01 for `us-east-3.alexsave.com` (no ports needed): a Caddy built with the Cloudflare DNS module (`xcaddy build --with github.com/caddy-dns/cloudflare`) and an API token scoped to the zone's DNS, kept like the other secrets. It keeps the name but adds a custom Caddy build and a token to keep.
3. Caddy's internal CA for the name, Tailscale-only: free and portless, but every client must trust Caddy's root certificate.

Until then the old name keeps working over Tailscale as it does today; after 2027-02-24, without one of the three, it does not (and neither does a rollback to it).

## An app at its own name

An app can also be served at the root of a name of its own, `https://openloops.alexsave.com`, through the tunnel: no path prefix, so its issuer has no path, its OAuth metadata sits at the root where RFC 9728 and RFC 8414 put it for such an issuer, and Caddy hands it every request as it came.
`mac_app.sh install <name> ... --host <its name>` writes the site from `mac_app_host.caddy` into `/etc/cbase-mac/hosts/<name>.caddy`, on Caddy's tunnel door alone (`127.0.0.1:8780`): the name has no block on 443, so Caddy never asks Let's Encrypt for it, and Cloudflare holds its HTTPS.
The prefix site under the public name stays (`https://us-east-3.alexsave.com/openloops/`), for Tailscale and for a rollback; every verb takes the prefix from that installed site, since after the move `CBASE_PUBLIC_URL` holds none.
A new env file names `CBASE_PUBLIC_URL=https://<its name>` and `CBASE_ALLOWED_ORIGINS=https://<its name>,https://<public name>`; an env file that exists is never rewritten, and install prints the lines to set by hand, in two phases (below).
Install, upgrade and status check the health through Caddy on this Mac: on 443 with the public name, or, in tunnel mode, at the door (the 443 certificate may have run out); and at the door with the app's name as Host.
Caddy is reloaded on every install.
`remove` takes out both sites and the app's name from the watchdog's tunnel names, and says what is left at the tunnel and at Cloudflare.

What a name of its own changes for a cbase app (openloops, on cbase `1aa94082`):

| what | at the root of its own name | under `/openloops` of the public name |
|---|---|---|
| the page and its assets | served at `/`; the page's paths are relative to its own directory (`brand/...`), and the client sends requests and the socket under the page's directory (cbase `client/hosts/cdom/cbc_cdom.h`, THE BASE PATH), which is empty at the root | still served; same page, base `/openloops` |
| `/v1/...` and the sockets `/ws`, `/ws/public` | at the root | under the prefix |
| a socket's Origin | checked against the allowed origins (`cb_config_origin_allowed`: `CBASE_PUBLIC_URL`'s own origin, and each of `CBASE_ALLOWED_ORIGINS`, an exact comma list) | the same rule: with both names listed, both work in both phases |
| sessions | the page keeps its session in the browser's storage for each site (IndexedDB, `openloops.session`), so a new name signs in once; cbase sets no cookies, so there is no cookie path | kept: first-party tokens do not name the public URL |
| OAuth issuer, metadata, `/authorize`, `/token`, `/register`, `/mcp` | all from `CBASE_PUBLIC_URL`: they name whichever issuer it holds, at either name | the same |
| the two metadata documents | `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource/mcp` at the root | the prefix-inserted forms |
| OAuth tokens | a token's audience is `<issuer>/mcp` (docs/OAUTH.md), so when the issuer moves, tokens issued before are refused (`401 invalid_token`), and so are their refreshes: the connector is removed and added again at the new name | the same |
| openloops' Google sign-in (`OL_GOOGLE_CLIENT_ID`) | its redirect URI is `CBASE_PUBLIC_URL` + `/v1/google/callback` (openloops `src/server/gconnect.c`), so `https://<its name>/v1/google/callback` must be an authorized redirect URI of the Google OAuth client before the issuer moves | the old URI stops being sent once it moves |

The move of openloops to `openloops.alexsave.com` is this one table, in order; every step is Alex's, on us-east-3 unless it says otherwise.
Stop at a step that does not show what it must, and go on only once it does.
Nothing public changes before step 8, and the issuer not before step 11.
Done before it, on 2026-12-12: Cloudflare's zone and settings ("The Cloudflare Tunnel"), and both Google redirect URIs (`https://openloops.alexsave.com/v1/google/callback` and the old one) in the OAuth client of `OL_GOOGLE_CLIENT_ID`; both stay registered.
`<merged sha>` is the full commit of cbase main that holds PR #155, and `<live sha>` the openloops build that is live.
Do not look `openloops.alexsave.com` up before step 8: a resolver remembers "no such name" for 30 minutes.

| # | command | must show | if not |
|---|---|---|---|
| 1 | `git -C /Users/vlad/Dev/cbase fetch origin`<br>`git -C /Users/vlad/Dev/cbase worktree add --detach /Users/vlad/Dev/wt/cbase-ops <merged sha>`<br>`git -C /Users/vlad/Dev/wt/cbase-ops status` | `HEAD detached at` and the start of `<merged sha>`, then `nothing to commit, working tree clean` | the worktree is there already: `git -C /Users/vlad/Dev/wt/cbase-ops checkout --detach <merged sha>`, which is also how it moves later. Nobody works in it: the commands below run its scripts as root |
| 2 | `brew install cloudflared`<br>`/opt/homebrew/bin/cloudflared --version` | a version | fix Homebrew first; nothing on the server changed |
| 3 | `sudo touch /etc/cbase-mac/no-router` | nothing | the router cannot forward, so the watchdog and the next step's Verify leave out its checks; on a router that forwards, skip this step |
| 4 | `sudo /Users/vlad/Dev/wt/cbase-ops/providers/local/ops/mac_setup.sh us-east-3 us-east-3.alexsave.com`<br>(Enter at the SSH keys question) | Verify: every line OK, among them `Caddy's tunnel door answers locally`, and a `--` line for the router. Caddy is away for a few seconds | a warning about the Caddyfile: the old one is in place and serving, so stop and read the warning. Another FAIL: that line names it; run the step again after the fix |
| 5 | `sudo /Users/vlad/Dev/wt/cbase-ops/providers/local/ops/mac_app.sh install openloops --binary /usr/local/cbase/openloops/bin/cbase --port 8642 --prefix /openloops --host openloops.alexsave.com` | two health lines with `: ok, ok cbase ` and the version (the old name, and the new one at the tunnel's door), and the two WARN lines of phase 1 and phase 2 | a refused Caddyfile changed nothing; a failed health line says what answered. Run it again after the fix |
| 6 | `sudo -e /etc/cbase-mac/apps/openloops.env`, the one line<br>`CBASE_ALLOWED_ORIGINS=https://openloops.alexsave.com,https://us-east-3.alexsave.com`<br>`sudo launchctl kickstart -k system/com.cbase.app.openloops`<br>`sudo /Users/vlad/Dev/wt/cbase-ops/providers/local/ops/mac_app.sh status openloops` | both health lines ok (phase 1: both names may open the socket) | a health line whose two answers differ only in `uptime_s`: run the last command again. Otherwise `/var/log/cbase-mac/openloops.log` names the bad line; put the env file right and kickstart again |
| 7 | Cloudflare dashboard, `alexsave.com`, SSL/TLS, Edge Certificates | `*.alexsave.com, alexsave.com` is Active | wait: a new zone's certificate can take hours. Without it step 8's Verify fails on the page |
| 8 | `sudo /Users/vlad/Dev/wt/cbase-ops/providers/local/ops/mac_tunnel.sh install openloops.alexsave.com`<br>(open the login URL it prints, in any browser, and choose `alexsave.com`) | every Verify line OK, the last one `the account login this script made is deleted` | stopped before its line `==> DNS: each name to the tunnel`: nothing public changed; fix what it names and run it again. `The tunnel is DOWN`: run the line it prints. Only Verify failed: run it again after a few minutes, or after 30 if somebody looked the name up before. To give up: `sudo /Users/vlad/Dev/wt/cbase-ops/providers/local/ops/mac_tunnel.sh remove`, and delete the `openloops` record at Cloudflare |
| 9 | on a phone on cellular, Tailscale off: `https://openloops.alexsave.com/`, then the phase 1 column of "Checks from outside" | the page loads, signs in, and shows live updates; the metadata still names the old issuer | `mac_tunnel.sh status` (step 8's path), and `~/Library/Logs/cbase-mac-tunnel.log`; the old name still works as before, so there is no hurry |
| 10 | read `~/ol-deploy.proposed.diff`, then set its line `OPS_SHA=` in `~/ol-deploy.proposed.sh` to the `<merged sha>` of step 1<br>`bash ~/ol-deploy.proposed_test.sh`<br>`cp -p ~/ol-deploy.sh ~/ol-deploy.before-move.sh`<br>`install -m 700 ~/ol-deploy.proposed.sh ~/ol-deploy.sh`<br>`sudo ~/ol-deploy.sh <live sha>` | `all passed`; then the deploy ends `== done: ok cbase ` and the version, and the line `to undo` | `nothing was changed`: the script stops unless `/Users/vlad/Dev/wt/cbase-ops` is clean, detached and at `OPS_SHA`. A failed deploy goes back by itself. Do not go on with the old script: after step 11 its health check fails and every deploy goes back |
| 11 | `sudo -e /etc/cbase-mac/apps/openloops.env`, the one line<br>`CBASE_PUBLIC_URL=https://openloops.alexsave.com`<br>`sudo launchctl kickstart -k system/com.cbase.app.openloops`<br>`curl -s https://openloops.alexsave.com/.well-known/oauth-authorization-server` | `"issuer":"https://openloops.alexsave.com"` (phase 2) | put the old value back and kickstart: `CBASE_PUBLIC_URL=https://us-east-3.alexsave.com/openloops` |
| 12 | `sudo cp -p /etc/cbase-mac/apps/openloops.env /usr/local/cbase/openloops/rollback/openloops.env` | nothing | run it again: until it is done, `ol-deploy.sh --back` refuses, since it would put the old issuer back |
| 13 | claude.ai: remove the openloops connector, add `https://openloops.alexsave.com/mcp`, sign in | the connector lists its tools | the phase 2 column of "Checks from outside": the two metadata rows and the 401 |
| 14 | `curl -s http://127.0.0.1:8642/v1/google/connect`, and open the link it prints within 10 minutes, in a browser that reaches `https://openloops.alexsave.com` | `Google connected as <the account>` | an expired or used link: run it again. A restart of openloops voids the link too. `redirect_uri_mismatch`: the new callback is missing from the OAuth client |
| 15 | the phase 2 column of "Checks from outside", then the old name over Tailscale | every row | the row's own line says what it needs |

About Google: a link uses the callback of the issuer that `CBASE_PUBLIC_URL` holds when it is made.
Alex linked it on 2026-12-12 (a poll succeeded at 12:03 ET) with the old one, and that link keeps working through the move: the callback is used only while linking.
The Google app is in Testing mode, whose links end after 7 days, so this one probably ends about 2026-12-19, and step 14 starts a new 7 days.
Publishing the app ends that, but Google wants a public home page and a privacy policy link for it, so it comes after the move.

Between steps 8 and 11, the new name serves the app with the old issuer: the page loads at `https://openloops.alexsave.com/`, signs in (same-origin requests, no issuer in them) and opens its socket (its origin is allowed since step 6); the OAuth metadata at the new name names the old issuer and resource (`https://us-east-3.alexsave.com/openloops`), so the connector stays at the old name until step 13; a Google link made then uses the old callback.

Rollback, in order (each Alex's):

1. Before step 11: nothing in openloops changed but the allowed origins. `sudo /Users/vlad/Dev/wt/cbase-ops/providers/local/ops/mac_tunnel.sh remove`, then delete the `openloops` record at Cloudflare (it prints the records before); the old name never left its A record.
2. After step 11: the env file back to `CBASE_PUBLIC_URL=https://us-east-3.alexsave.com/openloops` (the allowed-origins line can stay) and kickstart the job (or `sudo ~/ol-deploy.sh --back --allow-issuer-change` when the last deploy's copy has the old issuer); then step 1 if the tunnel goes too.
   The claude.ai connector cannot follow while the router forwards nothing: the old name is then not public (only clients with the hosts line reach it), and claude.ai reaches the connector from the internet. To make the old URL public, put the old name into the tunnel too: `sudo /Users/vlad/Dev/wt/cbase-ops/providers/local/ops/mac_tunnel.sh install us-east-3.alexsave.com --public-name` (its A record becomes the tunnel's CNAME); then the connector at `https://us-east-3.alexsave.com/openloops/mcp`, with a new sign-in.
3. Google: the link keeps working, and both redirect URIs stay registered; a new link after the rollback uses the old callback.
A rollback to the old name needs its certificate: until 2027-02-24, or after the step of "The old name over Tailscale, and its certificate".

Checks from outside (a phone on cellular, Tailscale off; or cbase-vm through SSM Run Command):

| check | phase 1 (after step 8) | phase 2 (after step 11) |
|---|---|---|
| `curl -sI https://openloops.alexsave.com/` | 200, with `cf-ray` | the same |
| the page, from Cloudflare and at the door (on the Mac): `curl -s --compressed https://openloops.alexsave.com/ \| shasum -a 256` and `curl -s --compressed -H 'Host: openloops.alexsave.com' http://127.0.0.1:8780/ \| shasum -a 256` | the same sum (`mac_tunnel.sh` Verify does this) | the same |
| sign in, in a browser; live updates (the socket) | works | works |
| `curl -s https://openloops.alexsave.com/.well-known/oauth-authorization-server` | `"issuer":"https://us-east-3.alexsave.com/openloops"` | `"issuer":"https://openloops.alexsave.com"` |
| `curl -s https://openloops.alexsave.com/.well-known/oauth-protected-resource/mcp` | its `resource` is the old one | `"resource":"https://openloops.alexsave.com/mcp"` |
| `curl -si -X POST https://openloops.alexsave.com/mcp` | 401 | 401, `resource_metadata="https://openloops.alexsave.com/.well-known/oauth-protected-resource/mcp"` |
| the connector at the new name: signs in, lists the tools | not yet | works |
| `curl -si -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Origin: https://openloops.alexsave.com' https://openloops.alexsave.com/ws/public` | 101 | 101; with `Origin: https://evil.example`, refused |
| the visitor's address reaches serve: `~/Library/Logs/cbase-mac-caddy-access.log` shows the phone's address as `client_ip`; repeated bad sign-ins from it are limited while another address is not | yes | yes |
| `https://openloops.alexsave.com/nothing`: the app's 404; a name the tunnel does not route: Cloudflare's 404 | yes | yes |
| over Tailscale (the hosts line), `https://us-east-3.alexsave.com/openloops/`: loads, signs in, opens its socket | yes | yes |

After a rollback: the old name's checks over Tailscale; the connector only once the old name is public again (rollback step 2).

Why step 10 replaces `~/ol-deploy.sh` (Alex's, not in this repo):

- The old one's `mac_app.sh` takes the prefix from `CBASE_PUBLIC_URL`, which holds none after step 11, so its health check would get Caddy's 404 and every deploy would go back by itself.
  The new one runs `mac_app.sh` from `/Users/vlad/Dev/wt/cbase-ops`, and only while that worktree is clean, detached and at its `OPS_SHA`: to move to a newer cbase, change both.
- The old one asks the health on 443, whose certificate ends on 2027-02-24; the new one asks the tunnel's door once openloops has its host site (step 5).
- The old one's `--back` would put an old issuer back without a word; the new one refuses, unless `--allow-issuer-change` is given.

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
| the tunnel | `/etc/cbase-mac/cloudflared/` (config, credentials, `dns-before`), `/Library/LaunchDaemons/com.cbase.mac-tunnel.plist`, its log `~/Library/Logs/cbase-mac-tunnel.log`; tunnel mode is `/etc/cbase-mac/tunnel` |
| pf rules | `/etc/cbase-mac/pf.conf` (from `mac_pf.conf`) in the anchor `com.apple/250.cbase-mac`: `sudo pfctl -a com.apple/250.cbase-mac -s rules`, blocked sources `sudo pfctl -a com.apple/250.cbase-mac -t cbase_ssh_abuse -T show` |
| the check-in URL | `/etc/cbase-mac/healthcheck-url` (mode 0600) |
| Tailscale | `sudo brew services info tailscale`, `tailscale status` |
| battery limit | `batt status` |

The watchdog's check-in is one plain-text POST, so a cbase endpoint on the VM can take healthchecks.io's place later by changing the URL file.

## Testing

`make ops-test` runs `test/mac_watchdog_test.sh`: the watchdog against stub macOS commands, on Linux as on macOS.
It runs `test/mac_tunnel_test.sh`, `mac_tunnel.sh` with `--root` against stub `cloudflared`, `launchctl`, `curl` and `dig` and a fake public DNS (macOS, for `plutil`), `test/mac_caddy_tunnel_test.sh`, the real Caddyfile and site templates in a scratch Caddy on spare loopback ports with a one-shot WebSocket stand-in (skipped without Caddy), `test/mac_setup_lib_test.sh`, the capped-logs list, the validated Caddyfile install and the public name's route of `mac_setup.sh`, and `test/mac_network_test.sh`, that no file holds the address of one house or provider.
It also runs `test/mac_app_test.sh`: `mac_app.sh` with `--root` in a scratch directory, against stub `launchctl`, `caddy` and `curl`, on macOS (it needs `plutil`); with Caddy installed, the real `caddy validate` checks the main Caddyfile with the snippet, on copies in the scratch directory.
After a change to `mac_setup.sh`, re-run it on the Mac and read its Verify block, then reboot and check in from another machine.
