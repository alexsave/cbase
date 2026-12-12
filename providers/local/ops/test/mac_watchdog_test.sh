#!/bin/bash
# mac_watchdog_test.sh - the Mac server's watchdog (mac_watchdog.sh) run against stub macOS commands
# (pmset, curl, ping, networksetup, tailscale, launchctl, df, sysctl, scutil, shutdown, sleep) and a scratch
# state and config directory. No network, no root, and it runs on Linux as on macOS.
#
# Covered: a healthy run checks in to the plain URL with the status line; on battery it checks in to /fail;
# at the shutdown level on battery it shuts down and does not check in; offline it counts runs, cycles Wi-Fi
# from the second, reboots at the sixth, and resets the count; the reboot waits out the first hour of uptime
# and the 6 hours since the last one; back online the count resets; Tailscale that does not answer is
# kickstarted, and /fail is used only when it stays down; a full disk checks in to /fail; with no URL set
# nothing is sent; pf is enabled and the anchor loaded when it is empty (macOS's main ruleset first when that is
# missing), left alone when loaded, a failed load checks in to /fail, the abuse table is expired every run, and
# with no rules file pf is not touched; the status line carries the stable IPv6 address, never the temporary one.
#
# Mutation checks (each change made to mac_watchdog.sh in turn, the test red on the assertion named, then
# restored): the shutdown -h line deleted -> "battery at 8% shuts down"; "-le" in the battery test made
# "-lt" -> "battery at 8% shuts down"; WIFI_CYCLE_AFTER=2 made 3 -> "the second offline run cycles Wi-Fi";
# the uptime condition deleted -> "no reboot in the first hour of uptime"; the reboot-interval condition
# deleted -> "no second reboot within 6 hours"; write_state offline_runs 0 on the online branch deleted ->
# "back online resets the count"; the kickstart line deleted -> "tailscale down is kickstarted"; the
# add_issue for a full disk deleted -> "a full disk checks in to /fail"; the boot time read with a greedy
# ".*sec = " (which matches usec) -> "no reboot in the first hour of uptime"; the anchor load line deleted ->
# "an empty anchor is loaded"; the pfctl -e deleted -> "a disabled pf is enabled"; the expire line deleted ->
# "the abuse table is expired"; /secured/ dropped from ipv6_address -> "the status line names ..."; the last_report write deleted ->
# "the status line is kept for mac_setup.sh"; last_report written before the issues are added -> "the kept
# status line carries the issues"; the address check dropped from public_ipv4 -> "an answer that is not an
# address is left out"; the "!=" made "=" -> "a record that points elsewhere checks in to /fail"; the
# [ -n "$dns_ipv4" ] guard dropped -> "no answer from DNS is not an alarm"; tail -c made head -c -> "the cut
# keeps the end"; the size test made -ge 0 -> "a log under the cap is left alone"; the front door's "!" dropped ->
# "a front door that does not answer checks in to /fail"; the address comparison made "=" -> "a private Wi-Fi
# address checks in to /fail"; the unblockapp line deleted -> "a daemon the firewall blocks is allowed by its real
# path"; realpath dropped (the link allowed, not the binary) -> the same; the wifi-mac branch made to compare
# with the hardware address -> "a private address named in wifi-mac checks in to the plain URL"; its "!=" made
# "=" -> "an address other than the one in wifi-mac checks in to /fail".
# Tunnel mode (mac_watchdog.sh with TUNNEL_FILE; each red on the assertion named): the tunnel guard dropped from the
# A record check -> "tunnel mode: the A record is not asked"; the elif made a plain if (the router door asked in
# tunnel mode too) -> "tunnel mode: the router's door is not asked"; the kickstart deleted -> "tunnel mode: a
# disconnected cloudflared is kickstarted"; the second readiness test's "!" dropped -> "tunnel mode: still
# disconnected checks in to /fail"; the front door's "!" dropped -> "tunnel mode: a name that does not answer
# through Cloudflare checks in to /fail"; the tunnel guard dropped from the Wi-Fi check -> "tunnel mode: healthy
# checks in to the plain URL"; the "[ -n "$tunnel_name" ]" around cloudflared made always true -> "router mode:
# cloudflared is not asked"; the tunnel= line deleted -> "tunnel mode: the status line names the tunnel"; the names
# read from the file's first line instead of the rest -> "tunnel mode: each listed name is asked"; a fallback to the
# public name put back for a file with no names -> "a tunnel file with no names left keeps the public name's router
# checks"; the per-name issue's "!"
# dropped -> "tunnel mode: the /fail line names the app's name". An app's own name only in the tunnel (the public name
# kept out): public_tunneled made always 1 -> "app name only: the public name's A record is still asked", "...
# router door is still asked", "... a private Wi-Fi address still checks in to /fail"; the "!=" in the public_tunneled
# loop made "=" -> "app name only: the public name's A record is still asked". The certificate: the checkend's "!"
# dropped -> "a certificate that runs out within 21 days checks in to /fail"; CERT_WARN_DAYS made 0 -> the same;
# CERT_WARN_DAYS made 60 -> "a certificate with 30 days left is not an alarm yet"; the
# [ -n "$cert_end" ] guard dropped -> "no certificate to read is not an alarm here"; the public_tunneled guard
# dropped -> "the public name in the tunnel: its certificate is not asked". no-router: its test dropped from
# router_checks -> "no-router: the public name's A record is not asked", "... a router door that cannot answer ...";
# the certificate's guard made router_checks -> "no-router: the certificate is still asked".
# The stub bodies are written to files and expand when the stub runs, so they are single-quoted.
# shellcheck disable=SC2016
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
watchdog="$here/mac_watchdog.sh"
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
export FAKE_LOG="$tmp/calls.log" FAKE_DIR="$tmp"

stub() {
    printf '#!/bin/bash\n%s\n' "$2" > "$tmp/bin/$1"
    chmod +x "$tmp/bin/$1"
}
stub pmset '
echo "pmset $*" >> "$FAKE_LOG"
if [ "$2" = ps ]; then echo "Now drawing from '\''$FAKE_POWER'\''"; else echo " -InternalBattery-0 (id=1)	$FAKE_BATT%; charging; present: true"; fi'
stub curl '
echo "curl $*" >> "$FAKE_LOG"
case "$*" in
    *captive.apple.com*) [ "$FAKE_ONLINE" = 1 ] && echo "<HTML>Success</HTML>"; exit 0 ;;
    *checkip.amazonaws.com*) echo "$FAKE_IPV4"; exit 0 ;;
    *--resolve*) [ "$FAKE_FRONT" = 1 ]; exit $? ;;
    *127.0.0.1:20241/ready*) [ "$FAKE_TUNNEL" = 1 ] || { [ -f "$FAKE_DIR/tunnel_kicked" ] && [ "$FAKE_TUNNEL_RECOVERS" = 1 ]; }; exit $? ;;
    *"-o /dev/null https://home.example.com/"*) [ "$FAKE_CF_FRONT" = 1 ]; exit $? ;;
    *"-o /dev/null https://app.example.com/"*) [ "${FAKE_CF_APP:-1}" = 1 ]; exit $? ;;
esac
url=""; data=""; prev=""
for a in "$@"; do
    [ "$prev" = --data-raw ] && data="$a"
    case "$a" in https://*) url="$a" ;; esac
    prev="$a"
done
echo "$url|$data" >> "$FAKE_DIR/checkins"'
stub ping 'echo "ping $*" >> "$FAKE_LOG"; [ "$FAKE_ONLINE" = 1 ]'
stub networksetup '
echo "networksetup $*" >> "$FAKE_LOG"
[ "$1" = -listallhardwareports ] && printf "Hardware Port: Ethernet\nDevice: en3\n\nHardware Port: Wi-Fi\nDevice: en0\n"
[ "$1" = -getmacaddress ] && echo "Ethernet Address: 74:8f:3c:c0:cc:af (Device: en0)"
exit 0'
stub tailscale '
if [ "$FAKE_TS" = 1 ] || { [ -f "$FAKE_DIR/kicked" ] && [ "$FAKE_TS_RECOVERS" = 1 ]; }; then
    [ "$1" = ip ] && echo 100.64.0.7
    exit 0
fi
exit 1'
stub launchctl '
echo "launchctl $*" >> "$FAKE_LOG"
case "$*" in
    kickstart*mac-tunnel*) touch "$FAKE_DIR/tunnel_kicked" ;;
    kickstart*) touch "$FAKE_DIR/kicked" ;;
esac
exit 0'
stub df 'printf "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/disk3s1 100 50 50 $FAKE_DISK%% /System/Volumes/Data\n"'
stub sysctl 'echo "{ sec = $FAKE_BOOT, usec = 0 } Thu Jan  1 00:00:00 2026"'
stub scutil 'echo us-east-3'
stub shutdown 'echo "shutdown $*" >> "$FAKE_LOG"'
stub sleep ':'
stub pfctl '
echo "pfctl $*" >> "$FAKE_LOG"
case "$*" in
    "-s Anchors") [ "$FAKE_PF_MAIN" = 1 ] && echo "  com.apple" ;;
    *"-s rules") [ "$FAKE_PF_LOADED" = 1 ] && echo "pass in proto tcp from any to any port = 22" ;;
    "-s info") [ "$FAKE_PF_ENABLED" = 1 ] && echo "Status: Enabled for 0 days" || echo "Status: Disabled" ;;
    *"-f "*/pf.conf) [ "$FAKE_PF_LOAD_FAILS" = 1 ] && exit 1 ;;
esac
exit 0'
stub dig 'echo "dig $*" >> "$FAKE_LOG"; [ -n "$FAKE_DNS" ] && echo "$FAKE_DNS"; exit 0'
stub socketfilterfw '
echo "socketfilterfw $*" >> "$FAKE_LOG"
case "$1" in
    --getglobalstate) [ "$FAKE_FW_ON" = 1 ] && echo "Firewall is enabled. (State = 1)" || echo "Firewall is disabled. (State = 0)" ;;
    --getappblocked) grep -qxF "$2" "$FAKE_DIR/fw_allowed" 2>/dev/null && echo "Incoming connection to $2 is permitted." || echo "Incoming connection to $2 is blocked." ;;
    --unblockapp) echo "$2" >> "$FAKE_DIR/fw_allowed" ;;
esac
exit 0'
# openssl: the certificate Caddy shows on 443 ends FAKE_CERT_END, FAKE_CERT_LEFT_S seconds from now; -checkend N
# fails, as the real one does, when that is N seconds or less.
stub openssl '
echo "openssl $*" >> "$FAKE_LOG"
cat > /dev/null
case "$*" in
    s_client*) echo "-----BEGIN CERTIFICATE-----" ;;
    *-enddate*) echo "notAfter=$FAKE_CERT_END" ;;
    *-checkend*) [ "$FAKE_CERT_LEFT_S" -gt "$4" ] ;;
esac'
stub route 'printf "   route to: default\ninterface: en0\n"'
stub ifconfig 'printf "\tether $FAKE_MAC\n\tinet6 fe80::1%%en0 prefixlen 64 secured scopeid 0xb\n\tinet6 2601:db8::5ec prefixlen 64 autoconf temporary\n\tinet6 2601:db8::abc prefixlen 64 autoconf secured\n"'

export MAC_WATCHDOG_PATH="$tmp/bin:/usr/bin:/bin"
export MAC_WATCHDOG_STATE_DIR="$tmp/state" MAC_WATCHDOG_CONF_DIR="$tmp/conf"
now=$(date +%s)

# Each case starts from a healthy, plugged-in, online Mac that booted 2 hours ago.
fresh() {
    rm -rf "$tmp/state" "$tmp/conf" "$tmp/kicked" "$tmp/tunnel_kicked" "$tmp/checkins" "$FAKE_LOG"
    mkdir -p "$tmp/conf"
    echo "https://hc.example/abc" > "$tmp/conf/healthcheck-url"
    echo "pass" > "$tmp/conf/pf.conf"
    rm -f "$tmp/fw_allowed"
    mkdir -p "$tmp/cellar/caddy/2.12.0/bin" "$tmp/bin-links"
    touch "$tmp/cellar/caddy/2.12.0/bin/caddy"
    ln -sf "$tmp/cellar/caddy/2.12.0/bin/caddy" "$tmp/bin-links/caddy"
    export MAC_WATCHDOG_FW_APPS="$tmp/bin-links/caddy $tmp/bin-links/missing" FAKE_FW_ON=1
    export FAKE_IPV4=203.0.113.7 FAKE_DNS=203.0.113.7 FAKE_FRONT=1 FAKE_MAC=74:8f:3c:c0:cc:af
    export FAKE_PF_MAIN=1 FAKE_PF_LOADED=1 FAKE_PF_ENABLED=1 FAKE_PF_LOAD_FAILS=0
    export FAKE_TUNNEL=1 FAKE_TUNNEL_RECOVERS=0 FAKE_CF_FRONT=1
    export FAKE_CERT_END="Feb 24 19:07:02 2027 GMT" FAKE_CERT_LEFT_S=7776000
    export FAKE_POWER="AC Power" FAKE_BATT=80 FAKE_ONLINE=1 FAKE_TS=1 FAKE_TS_RECOVERS=0 FAKE_DISK=40
    export FAKE_BOOT=$((now - 7200))
    touch "$FAKE_LOG"
}
run() { bash "$watchdog" > "$tmp/out" 2>&1; }
checkin_url() { cut -d'|' -f1 "$tmp/checkins" 2>/dev/null; }
checkin_data() { cut -d'|' -f2 "$tmp/checkins" 2>/dev/null; }
calls() { grep -c -e "$1" "$FAKE_LOG"; }
state() { cat "$tmp/state/$1" 2>/dev/null; }

# ---- healthy ------------------------------------------------------------------
fresh; run
check "a healthy run checks in to the plain URL" "$(checkin_url)" "https://hc.example/abc"
check "the status line names host, uptime, power, battery, disk and tailscale" \
    "$(checkin_data)" "host=us-east-3 uptime=2h power=AC Power battery=80% disk=40% tailscale=100.64.0.7 ipv4=203.0.113.7 ipv6=2601:db8::abc"
check "the status line is kept for mac_setup.sh" "$(state last_report)" "$(checkin_data)"
check "a healthy run does not shut down" "$(calls shutdown)" "0"
check "a healthy run does not touch launchctl" "$(calls launchctl)" "0"

fresh; FAKE_IPV4="<html>captive portal</html>"; run
check "an answer that is not an address is left out" "$(checkin_data | grep -o 'ipv4=[^ ]*')" "ipv4="

# ---- the public name's A record ----------------------------------------------
fresh; echo "home.example.com" > "$tmp/conf/domain"; run
check "a record that matches checks in to the plain URL" "$(checkin_url)" "https://hc.example/abc"
check "the record is asked of a public resolver" "$(calls 'dig +short +time=5 +tries=2 A home.example.com @1.1.1.1')" "1"

fresh; echo "home.example.com" > "$tmp/conf/domain"; FAKE_DNS=198.51.100.9; run
check "a record that points elsewhere checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "the /fail line says what to point it at" \
    "$(checkin_data | grep -c 'the A record for home.example.com is 198.51.100.9 but the house is at 203.0.113.7: point it at 203.0.113.7')" "1"

fresh; echo "home.example.com" > "$tmp/conf/domain"; FAKE_DNS=""; run
check "no answer from DNS is not an alarm" "$(checkin_url)" "https://hc.example/abc"

fresh; echo "home.example.com" > "$tmp/conf/domain"; FAKE_DNS=198.51.100.9 FAKE_IPV4=""; run
check "no house address is not an alarm" "$(checkin_url)" "https://hc.example/abc"

fresh; FAKE_DNS=198.51.100.9; run
check "with no public name DNS is not asked" "$(calls dig)" "0"

# ---- the front door -----------------------------------------------------------
fresh; echo "home.example.com" > "$tmp/conf/domain"; run
check "the front door is asked through the house's address" "$(calls 'curl -fsS -m 10 -o /dev/null --resolve home.example.com:443:203.0.113.7 https://home.example.com/')" "1"
check "a front door that answers checks in to the plain URL" "$(checkin_url)" "https://hc.example/abc"

fresh; echo "home.example.com" > "$tmp/conf/domain"; FAKE_FRONT=0; run
check "a front door that does not answer checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "the /fail line names the front door" "$(checkin_data | grep -c 'https://home.example.com does not answer through the router (203.0.113.7:443)')" "1"

fresh; FAKE_FRONT=0; run
check "with no public name the front door is not asked" "$(calls '--resolve')" "0"

# ---- tunnel mode --------------------------------------------------------------
# The public name through Cloudflare: the router's checks give way to the tunnel's.
tunnel_mode() { echo "home.example.com" > "$tmp/conf/domain"; printf 'us-east-3\nhome.example.com\n' > "$tmp/conf/tunnel"; }

fresh; tunnel_mode; FAKE_DNS=104.16.1.1 FAKE_FRONT=0 FAKE_MAC=de:cb:ad:ac:9b:b3; run
check "tunnel mode: healthy checks in to the plain URL (A record, router door and Wi-Fi address not alarms)" "$(checkin_url)" "https://hc.example/abc"
check "tunnel mode: the A record is not asked" "$(calls dig)" "0"
check "tunnel mode: the router's door is not asked" "$(calls '--resolve')" "0"
check "tunnel mode: the front door is asked by the name alone" "$(calls 'curl -fsS -m 10 -o /dev/null https://home.example.com/')" "1"
check "tunnel mode: cloudflared's readiness is asked" "$(calls '127.0.0.1:20241/ready')" "1"
check "tunnel mode: a connected cloudflared is not restarted" "$(calls 'mac-tunnel')" "0"
check "tunnel mode: the status line names the tunnel" "$(checkin_data | grep -o ' tunnel=[^ ]*')" " tunnel=us-east-3"

fresh; tunnel_mode; FAKE_TUNNEL=0; run
check "tunnel mode: a disconnected cloudflared is kickstarted" "$(calls 'launchctl kickstart -k system/com.cbase.mac-tunnel')" "1"
check "tunnel mode: still disconnected checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "tunnel mode: the /fail line names cloudflared" "$(checkin_data | grep -c 'cloudflared not connected to Cloudflare after restart (tunnel us-east-3)')" "1"

fresh; tunnel_mode; FAKE_TUNNEL=0 FAKE_TUNNEL_RECOVERS=1; run
check "tunnel mode: cloudflared that reconnects checks in to the plain URL" "$(checkin_url)" "https://hc.example/abc"

fresh; tunnel_mode; FAKE_CF_FRONT=0; run
check "tunnel mode: a name that does not answer through Cloudflare checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "tunnel mode: the /fail line names the name and the tunnel" "$(checkin_data | grep -c 'https://home.example.com does not answer through Cloudflare (tunnel us-east-3)')" "1"

fresh; tunnel_mode; printf 'us-east-3\nhome.example.com\napp.example.com\n' > "$tmp/conf/tunnel"; run
check "tunnel mode: each listed name is asked" "$(calls 'https://home.example.com/') $(calls 'https://app.example.com/')" "1 1"
check "tunnel mode: every name answering checks in to the plain URL" "$(checkin_url)" "https://hc.example/abc"

fresh; tunnel_mode; printf 'us-east-3\nhome.example.com\napp.example.com\n' > "$tmp/conf/tunnel"; export FAKE_CF_APP=0; run
check "tunnel mode: an app's name that does not answer checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "tunnel mode: the /fail line names the app's name" "$(checkin_data | grep -c 'https://app.example.com does not answer through Cloudflare')" "1"
unset FAKE_CF_APP

# Only an app's own name in the tunnel: the public name keeps every router check.
app_only() { echo "home.example.com" > "$tmp/conf/domain"; printf 'us-east-3\napp.example.com\n' > "$tmp/conf/tunnel"; }
fresh; app_only; run
check "app name only: the app's name is asked through Cloudflare" "$(calls 'curl -fsS -m 10 -o /dev/null https://app.example.com/')" "1"
check "app name only: the public name's A record is still asked" "$(calls 'dig +short +time=5 +tries=2 A home.example.com @1.1.1.1')" "1"
check "app name only: the public name's router door is still asked" "$(calls '--resolve home.example.com:443:203.0.113.7')" "1"
check "app name only: the public name is not asked through Cloudflare" "$(calls 'curl -fsS -m 10 -o /dev/null https://home.example.com/')" "0"
check "app name only: healthy checks in to the plain URL" "$(checkin_url)" "https://hc.example/abc"

fresh; app_only; FAKE_FRONT=0; run
check "app name only: a router door that does not answer checks in to /fail" "$(checkin_data | grep -c 'https://home.example.com does not answer through the router')" "1"

fresh; app_only; FAKE_MAC=de:cb:ad:ac:9b:b3; run
check "app name only: a private Wi-Fi address still checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"

fresh; app_only; FAKE_DNS=198.51.100.9; run
check "app name only: an A record that points elsewhere still checks in to /fail" "$(checkin_data | grep -c 'the A record for home.example.com is 198.51.100.9')" "1"

# ---- no-router: a router that cannot forward ------------------------------------
fresh; app_only; touch "$tmp/conf/no-router"; FAKE_FRONT=0 FAKE_MAC=de:cb:ad:ac:9b:b3; run
check "no-router: the public name's A record is not asked" "$(calls 'dig +short')" "0"
check "no-router: the router's door is not asked" "$(calls 'resolve home')" "0"
check "no-router: a router door that cannot answer and a private Wi-Fi address are not alarms" "$(checkin_url)" "https://hc.example/abc"
check "no-router: the certificate is still asked" "$(calls 'openssl s_client -connect 127.0.0.1:443 -servername home.example.com')" "1"
check "no-router: the tunnel's names are still asked" "$(calls 'curl -fsS -m 10 -o /dev/null https://app.example.com/')" "1"

fresh; app_only; touch "$tmp/conf/no-router"; export FAKE_CF_APP=0; run
check "no-router: a tunnel alarm is not hidden" "$(checkin_url) $(checkin_data | grep -c 'https://app.example.com does not answer through Cloudflare')" "https://hc.example/abc/fail 1"
unset FAKE_CF_APP

# ---- a new internet provider ----------------------------------------------------
# The house's address, the router and the Mac's Wi-Fi address all change between two runs; the state is kept.
fresh; app_only; touch "$tmp/conf/no-router"; run
FAKE_ONLINE=0; run; run
FAKE_ONLINE=1 FAKE_IPV4=198.51.100.77 FAKE_MAC=de:cb:ad:ac:9b:b3 FAKE_TUNNEL=0 FAKE_TUNNEL_RECOVERS=1; rm -f "$tmp/checkins"; run
check "new provider: a tunnel still down after the gap is restarted, and the check-in is healthy" \
    "$(calls 'launchctl kickstart -k system/com.cbase.mac-tunnel') $(checkin_url)" "1 https://hc.example/abc"
check "new provider: the status line carries the new address" "$(checkin_data | grep -o 'ipv4=[^ ]*')" "ipv4=198.51.100.77"

fresh; app_only; touch "$tmp/conf/no-router"; FAKE_IPV4=""; run
check "new provider: IPv6 only, no public IPv4 address to see, is not an alarm" "$(checkin_url)" "https://hc.example/abc"

fresh; echo "home.example.com" > "$tmp/conf/domain"; FAKE_IPV4=198.51.100.77; run
check "new provider with a router that forwards: the old A record is an alarm that names the new address" \
    "$(checkin_data | grep -c 'A record for home.example.com is 203.0.113.7 but the house is at 198.51.100.77: point it at 198.51.100.77')" "1"

# ---- the public name's certificate ---------------------------------------------
fresh; echo "home.example.com" > "$tmp/conf/domain"; run
check "the certificate is asked of Caddy on this Mac, for the public name" "$(calls 'openssl s_client -connect 127.0.0.1:443 -servername home.example.com')" "1"
check "a certificate with time left is not an alarm" "$(checkin_url)" "https://hc.example/abc"

fresh; echo "home.example.com" > "$tmp/conf/domain"; export FAKE_CERT_LEFT_S=2592000; run
check "a certificate with 30 days left is not an alarm yet" "$(checkin_url)" "https://hc.example/abc"

fresh; echo "home.example.com" > "$tmp/conf/domain"; export FAKE_CERT_LEFT_S=864000; run
check "a certificate that runs out within 21 days checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "the /fail line names the name, the date and the runbook" \
    "$(checkin_data | grep -c 'the certificate for home.example.com expires Feb 24 19:07:02 2027 GMT (within 21 days)')" "1"

fresh; echo "home.example.com" > "$tmp/conf/domain"; export FAKE_CERT_LEFT_S=864000 FAKE_CERT_END=""; run
check "no certificate to read is not an alarm here" "$(checkin_url)" "https://hc.example/abc"

fresh; tunnel_mode; export FAKE_CERT_LEFT_S=864000; run
check "the public name in the tunnel: its certificate is not asked" "$(calls 'openssl s_client')" "0"

fresh; export FAKE_CERT_LEFT_S=864000; run
check "with no public name no certificate is asked" "$(calls 'openssl')" "0"

fresh; echo "home.example.com" > "$tmp/conf/domain"; echo "us-east-3" > "$tmp/conf/tunnel"; run
check "a tunnel file with no names left keeps the public name's router checks" "$(calls '--resolve home.example.com:443:203.0.113.7') $(calls 'dig +short')" "1 1"
check "a tunnel file with no names left still watches cloudflared" "$(calls '20241/ready')" "1"

fresh; echo "home.example.com" > "$tmp/conf/domain"; FAKE_TUNNEL=0; run
check "router mode: cloudflared is not asked" "$(calls '20241')" "0"
check "router mode: the status line has no tunnel" "$(checkin_data | grep -c 'tunnel=')" "0"

# ---- the Wi-Fi address --------------------------------------------------------
fresh; FAKE_MAC=de:cb:ad:ac:9b:b3; run
check "a private Wi-Fi address checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "the /fail line names both addresses" "$(checkin_data | grep -c 'Wi-Fi uses de:cb:ad:ac:9b:b3, not its hardware address 74:8f:3c:c0:cc:af')" "1"

fresh; FAKE_MAC=de:cb:ad:ac:9b:b3; echo "de:cb:ad:ac:9b:b3" > "$tmp/conf/wifi-mac"; run
check "a private address named in wifi-mac checks in to the plain URL" "$(checkin_url)" "https://hc.example/abc"

fresh; FAKE_MAC=de:cb:ad:ac:9b:b4; echo "de:cb:ad:ac:9b:b3" > "$tmp/conf/wifi-mac"; run
check "an address other than the one in wifi-mac checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "the /fail line names the address the router knows" "$(checkin_data | grep -c 'Wi-Fi uses de:cb:ad:ac:9b:b4, not de:cb:ad:ac:9b:b3, the address the router knows')" "1"

# ---- macOS firewall -----------------------------------------------------------
real_caddy=$(cd "$tmp/cellar/caddy/2.12.0/bin" && pwd -P)/caddy
fresh; run
check "a daemon the firewall blocks is allowed by its real path" "$(calls "socketfilterfw --unblockapp $real_caddy")" "1"
check "a daemon that is not installed is skipped" "$(calls 'missing')" "0"

fresh; echo "$real_caddy" > "$tmp/fw_allowed"; run
check "a daemon already allowed is left alone" "$(calls 'socketfilterfw --unblockapp')" "0"

fresh; FAKE_FW_ON=0; run
check "with the firewall off nothing is allowed" "$(calls 'socketfilterfw --unblockapp')" "0"

# ---- capped logs --------------------------------------------------------------
fresh
{ head -c 6000000 /dev/zero | tr '\0' 'a'; printf 'THE-END'; } > "$tmp/big.log"
head -c 2000000 /dev/zero | tr '\0' 'b' > "$tmp/small.log"   # past the keep size, under the cap
printf '%s\n' "$tmp/big.log" "$tmp/small.log" "$tmp/missing.log" > "$tmp/conf/capped-logs"
run
check "a log past the cap is cut to the keep size" "$(wc -c < "$tmp/big.log" | tr -d ' ')" "1048576"
check "the cut keeps the end" "$(tail -c 7 "$tmp/big.log")" "THE-END"
check "a log under the cap is left alone" "$(wc -c < "$tmp/small.log" | tr -d ' ')" "2000000"
check "no .cap file is left behind" "$(find "$tmp" -name '*.cap' | wc -l | tr -d ' ')" "0"
check "a missing log is not an issue" "$(checkin_url)" "https://hc.example/abc"

# ---- firewall -----------------------------------------------------------------
fresh; run
check "a loaded anchor is left alone" "$(calls 'pfctl -q -a com.apple/250.cbase-mac -f')" "0"
check "a loaded main ruleset is left alone" "$(calls 'pfctl -q -f /etc/pf.conf')" "0"
check "an enabled pf is left alone" "$(calls 'pfctl -q -e')" "0"
check "the abuse table is expired" "$(calls 'pfctl -q -a com.apple/250.cbase-mac -t cbase_ssh_abuse -T expire 86400')" "1"

fresh; FAKE_PF_LOADED=0; run
check "an empty anchor is loaded" "$(calls "pfctl -q -a com.apple/250.cbase-mac -f $tmp/conf/pf.conf")" "1"
check "a loaded anchor checks in to the plain URL" "$(checkin_url)" "https://hc.example/abc"

fresh; FAKE_PF_LOADED=0 FAKE_PF_MAIN=0; run
check "a missing main ruleset is loaded from macOS's" "$(calls 'pfctl -q -f /etc/pf.conf')" "1"

fresh; FAKE_PF_ENABLED=0; run
check "a disabled pf is enabled" "$(calls 'pfctl -q -e')" "1"

fresh; FAKE_PF_LOADED=0 FAKE_PF_LOAD_FAILS=1; run
check "rules that do not load check in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "the /fail line names pf" "$(checkin_data | grep -c 'pf rules did not load')" "1"

fresh; rm "$tmp/conf/pf.conf"; run
check "with no rules file pf is not touched" "$(calls pfctl)" "0"

# ---- power --------------------------------------------------------------------
fresh; FAKE_POWER="Battery Power" FAKE_BATT=50; run
check "on battery checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "the /fail line says why" "$(checkin_data | grep -c 'issues: on battery at 50% (power outage?)')" "1"
check "on battery at 50% does not shut down" "$(calls shutdown)" "0"

fresh; FAKE_POWER="Battery Power" FAKE_BATT=8; run
check "battery at 8% shuts down" "$(grep -c '^shutdown -h now' "$FAKE_LOG")" "1"
check "a shutdown does not check in" "$(checkin_url)" ""

fresh; FAKE_BATT=5; run
check "5% on AC power does not shut down" "$(calls shutdown)" "0"

# ---- offline ------------------------------------------------------------------
fresh; FAKE_ONLINE=0; run
check "the first offline run counts 1" "$(state offline_runs)" "1"
check "the first offline run does not cycle Wi-Fi" "$(calls 'setairportpower')" "0"
check "an offline run does not check in" "$(checkin_url)" ""

fresh; FAKE_ONLINE=0; mkdir -p "$tmp/state"; echo 1 > "$tmp/state/offline_runs"; run
check "the second offline run cycles Wi-Fi" "$(grep 'setairportpower' "$FAKE_LOG" | tr '\n' ',')" \
    "networksetup -setairportpower en0 off,networksetup -setairportpower en0 on,"
check "the second offline run does not reboot" "$(calls shutdown)" "0"

fresh; FAKE_ONLINE=0; mkdir -p "$tmp/state"; echo 5 > "$tmp/state/offline_runs"; run
check "the sixth offline run reboots" "$(grep -c '^shutdown -r now' "$FAKE_LOG")" "1"
check "the reboot resets the count" "$(state offline_runs)" "0"
check "the reboot is recorded" "$([ "$(state last_watchdog_reboot)" -ge "$now" ] && echo yes)" "yes"

fresh; FAKE_ONLINE=0; FAKE_BOOT=$((now - 600)); mkdir -p "$tmp/state"; echo 5 > "$tmp/state/offline_runs"; run
check "no reboot in the first hour of uptime" "$(calls shutdown)" "0"
check "the count keeps going without a reboot" "$(state offline_runs)" "6"

fresh; FAKE_ONLINE=0; mkdir -p "$tmp/state"; echo 5 > "$tmp/state/offline_runs"
echo $((now - 3600)) > "$tmp/state/last_watchdog_reboot"; run
check "no second reboot within 6 hours" "$(calls shutdown)" "0"

fresh; FAKE_ONLINE=0; mkdir -p "$tmp/state"; echo 5 > "$tmp/state/offline_runs"
echo $((now - 30000)) > "$tmp/state/last_watchdog_reboot"; run
check "a reboot again after 6 hours" "$(grep -c '^shutdown -r now' "$FAKE_LOG")" "1"

fresh; mkdir -p "$tmp/state"; echo 4 > "$tmp/state/offline_runs"; run
check "back online resets the count" "$(state offline_runs)" "0"

# ---- Tailscale ----------------------------------------------------------------
fresh; FAKE_TS=0; run
check "tailscale down is kickstarted" "$(grep -c 'launchctl kickstart -k system/sh.brew.tailscale' "$FAKE_LOG")" "1"
check "tailscale still down checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "the /fail line names tailscale" "$(checkin_data | grep -c 'tailscale down after restart')" "1"

fresh; FAKE_TS=0 FAKE_TS_RECOVERS=1; run
check "tailscale that recovers checks in to the plain URL" "$(checkin_url)" "https://hc.example/abc"

# ---- disk ---------------------------------------------------------------------
fresh; FAKE_DISK=95; run
check "a full disk checks in to /fail" "$(checkin_url)" "https://hc.example/abc/fail"
check "the /fail line names the disk" "$(checkin_data | grep -c 'disk 95% full')" "1"
check "the kept status line carries the issues" "$(state last_report | grep -c 'issues: disk 95% full')" "1"

# ---- no URL -------------------------------------------------------------------
fresh; rm "$tmp/conf/healthcheck-url"; run
check "with no URL nothing is sent" "$(checkin_url)" ""

[ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"
