#!/bin/bash
# mac_watchdog.sh - keeps an unattended Mac server (MAC_RUNBOOK.md) reachable.
# Runs as root from launchd every 5 minutes (mac_watchdog.plist), installed by mac_setup.sh.
#
# Each run, in order:
#   * on battery at or below SHUTDOWN_BATTERY_PCT: shut down cleanly (the Mac boots again when power returns);
#   * offline (Apple's captive check and a ping both fail): count the run; from WIFI_CYCLE_AFTER runs on,
#     turn Wi-Fi off and on; from REBOOT_AFTER runs on, still offline, reboot, at most once per
#     MIN_SECONDS_BETWEEN_REBOOTS and never in the first hour of uptime, so a long ISP outage is not a loop;
#   * pf enabled and the anchor $PF_ANCHOR loaded from $CONF_DIR/pf.conf (mac_pf.conf), reloaded when
#     something else (Internet Sharing, an update) flushed it, and its SSH abuse table's day-old entries expired;
#   * each log listed in $CONF_DIR/capped-logs (the user's LaunchAgent and Caddy logs, which newsyslog cannot
#     rotate because their writers keep the file open) cut to its last LOG_KEEP_BYTES once past LOG_CAP_BYTES,
#     in place: launchd opens them for appending, so the writer carries on at the new end;
#   * with the macOS firewall on, each Homebrew daemon in FW_APPS allowed through it by its real path, again
#     after a brew upgrade moves the binary to a new Cellar directory, which the firewall sees as a new program;
#   * online: Tailscale that does not answer is restarted (launchctl kickstart); in tunnel mode, so is cloudflared
#     when it holds no connection to Cloudflare;
#   * then a check-in to the dead-man's switch: a POST of one status line to the URL in
#     $CONF_DIR/healthcheck-url, or to that URL + "/fail" with the issues (on battery, disk full,
#     Tailscale down, pf rules that do not load, the public name's A record not pointing at the house, the public
#     name not answering through the router, Wi-Fi on an address other than its hardware one; in tunnel mode instead:
#     cloudflared not connected after a restart, a name the tunnel serves not answering through Cloudflare; the router's
#     checks stay for the public name unless the tunnel serves it too; the public name's certificate on 443 expiring
#     within CERT_WARN_DAYS). The switch alerts when check-ins stop or fail. The line
#     carries the house's public IPv4 address (the router forwards 22 to the Mac) and the Mac's stable IPv6
#     address, so the switch's dashboard shows where to SSH when Tailscale is down.
#
# The test (test/mac_watchdog_test.sh) runs it against stub commands through MAC_WATCHDOG_PATH and a
# scratch MAC_WATCHDOG_STATE_DIR and MAC_WATCHDOG_CONF_DIR.

PATH="${MAC_WATCHDOG_PATH:-/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/libexec/ApplicationFirewall}"
STATE_DIR="${MAC_WATCHDOG_STATE_DIR:-/var/db/cbase-mac}"
CONF_DIR="${MAC_WATCHDOG_CONF_DIR:-/etc/cbase-mac}"
HC_URL_FILE="$CONF_DIR/healthcheck-url"
# The public name (mac_setup.sh's second argument), whose A record must follow the house's IPv4 address.
DOMAIN_FILE="$CONF_DIR/domain"
# The Wi-Fi address the router knows, when it is not the hardware one (see "the Wi-Fi address" below).
WIFI_MAC_FILE="$CONF_DIR/wifi-mac"
# Tunnel mode (mac_tunnel.sh): the file holds the tunnel's name, then one name per line that reaches the Mac through
# the Cloudflare Tunnel (an app's own, and the public name when it was put there). Each is asked through Cloudflare;
# the public name's route through the router stays checked unless the public name is one of them.
TUNNEL_FILE="$CONF_DIR/tunnel"
# A router that cannot forward ports: while this file exists, the public name's route through the router is not
# checked (its A record, the router's door, the Wi-Fi address its forwards follow), since it would only ever fail and
# keep the check-in on /fail, hiding a real alarm. The certificate check stays. It says what the router can do, not
# whose it is: no provider's address is written anywhere here, the house's is asked for on every run.
NO_ROUTER_FILE="$CONF_DIR/no-router"
TUNNEL_JOB=system/com.cbase.mac-tunnel
TUNNEL_READY_URL=http://127.0.0.1:20241/ready
# Homebrew's label for `sudo brew services start tailscale` (Homebrew 5; mac_setup.sh's Verify checks it is loaded).
TAILSCALE_JOB=system/sh.brew.tailscale
PF_ANCHOR=com.apple/250.cbase-mac
PF_RULES="$CONF_DIR/pf.conf"
PF_ABUSE_EXPIRE_S=86400
FW_APPS="${MAC_WATCHDOG_FW_APPS:-/opt/homebrew/bin/caddy /opt/homebrew/opt/tailscale/bin/tailscaled}"

WIFI_CYCLE_AFTER=2
REBOOT_AFTER=6
MIN_SECONDS_BETWEEN_REBOOTS=21600
SHUTDOWN_BATTERY_PCT=8
DISK_ALERT_PCT=90
CERT_WARN_DAYS=21
LOG_CAP_BYTES=5242880
LOG_KEEP_BYTES=1048576

mkdir -p "$STATE_DIR"

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*"
}

read_state() {
    cat "$STATE_DIR/$1" 2>/dev/null || echo 0
}

write_state() {
    echo "$2" > "$STATE_DIR/$1"
}

wifi_device() {
    networksetup -listallhardwareports | awk '/Hardware Port: Wi-Fi/ { getline; print $2 }'
}

is_online() {
    curl -s -m 10 http://captive.apple.com/hotspot-detect.html | grep -q Success && return 0
    ping -c 2 -t 5 1.1.1.1 > /dev/null 2>&1
}

# The house's public IPv4 address, as AWS sees it (the Mac itself only has the router's private one).
public_ipv4() {
    curl -4 -s -m 10 https://checkip.amazonaws.com | grep -E '^[0-9]+(\.[0-9]+){3}$'
}

# The stable global IPv6 address on the default route's interface: macOS marks it "secured" (RFC 7217);
# the rotating privacy addresses are "temporary" and never "secured".
ipv6_address() {
    local dev
    dev=$(route -n get -inet6 default 2>/dev/null | awk '/interface:/ { print $2 }')
    [ -n "$dev" ] || return 0
    ifconfig "$dev" | awk '$1 == "inet6" && /secured/ && $2 !~ /^(fe80|fd)/ { print $2; exit }'
}

uptime_seconds() {
    local boot
    # "{ sec = 1764100000, usec = 123 } ...": the first number (a greedy ".*sec =" would match usec).
    boot=$(sysctl -n kern.boottime | sed -E 's/^[^0-9]*([0-9]+).*/\1/')
    echo $(( $(date +%s) - boot ))
}

issues=""
add_issue() {
    issues="$issues$1; "
}

# ---- power --------------------------------------------------------------------

power_source=$(pmset -g ps | head -1 | sed -E "s/.*'(.*)'.*/\1/")
battery_pct=$(pmset -g batt | grep -o '[0-9]*%' | head -1 | tr -d '%')
if [ "$power_source" != "AC Power" ]; then
    add_issue "on battery at ${battery_pct}% (power outage?)"
    if [ -n "$battery_pct" ] && [ "$battery_pct" -le "$SHUTDOWN_BATTERY_PCT" ]; then
        log "battery at ${battery_pct}% on battery power, shutting down cleanly"
        shutdown -h now "mac_watchdog: battery at ${battery_pct}%"
        exit 0
    fi
fi

# ---- firewall (before the network: it holds while offline too) ----------------

if [ -s "$PF_RULES" ]; then
    # The main ruleset holds the anchor "com.apple/*" that ours hangs under; with none loaded, load macOS's.
    pfctl -s Anchors 2>/dev/null | grep -q 'com.apple' || pfctl -q -f /etc/pf.conf
    if ! pfctl -a "$PF_ANCHOR" -s rules 2>/dev/null | grep -q .; then
        log "loading pf anchor $PF_ANCHOR"
        pfctl -q -a "$PF_ANCHOR" -f "$PF_RULES" || add_issue "pf rules did not load"
    fi
    pfctl -s info 2>/dev/null | grep -q 'Status: Enabled' || pfctl -q -e
    pfctl -q -a "$PF_ANCHOR" -t cbase_ssh_abuse -T expire "$PF_ABUSE_EXPIRE_S"
fi

# ---- macOS firewall: the Homebrew daemons stay allowed ---------------------------

if socketfilterfw --getglobalstate 2>/dev/null | grep -q enabled; then
    for b in $FW_APPS; do
        [ -e "$b" ] || continue
        real=$(realpath "$b")
        if ! socketfilterfw --getappblocked "$real" 2>/dev/null | grep -q permitted; then
            log "allowing $real through the macOS firewall"
            socketfilterfw --add "$real" > /dev/null
            socketfilterfw --unblockapp "$real" > /dev/null
        fi
    done
fi

# ---- capped logs (before the network: they grow while offline too) ------------

if [ -s "$CONF_DIR/capped-logs" ]; then
    while IFS= read -r f; do
        [ -f "$f" ] || continue
        if [ "$(wc -c < "$f")" -gt "$LOG_CAP_BYTES" ]; then
            tail -c "$LOG_KEEP_BYTES" "$f" > "$f.cap" && cat "$f.cap" > "$f"
            rm -f "$f.cap"
            log "capped $f to its last $LOG_KEEP_BYTES bytes"
        fi
    done < "$CONF_DIR/capped-logs"
fi

# ---- network ------------------------------------------------------------------

if is_online; then
    write_state offline_runs 0
else
    offline_runs=$(( $(read_state offline_runs) + 1 ))
    write_state offline_runs "$offline_runs"
    log "offline (run $offline_runs)"

    if [ "$offline_runs" -ge "$WIFI_CYCLE_AFTER" ]; then
        dev=$(wifi_device)
        if [ -n "$dev" ]; then
            log "cycling Wi-Fi on $dev"
            networksetup -setairportpower "$dev" off
            sleep 5
            networksetup -setairportpower "$dev" on
            sleep 20
        fi
    fi

    if ! is_online && [ "$offline_runs" -ge "$REBOOT_AFTER" ]; then
        now=$(date +%s)
        last_reboot=$(read_state last_watchdog_reboot)
        if [ "$(uptime_seconds)" -gt 3600 ] && [ $(( now - last_reboot )) -gt "$MIN_SECONDS_BETWEEN_REBOOTS" ]; then
            log "offline for $offline_runs runs, rebooting"
            write_state last_watchdog_reboot "$now"
            write_state offline_runs 0
            shutdown -r now "mac_watchdog: network down"
            exit 0
        fi
    fi
    # The check-in has nowhere to go while offline; the switch notices the silence.
    exit 0
fi

# ---- Tailscale ----------------------------------------------------------------

if ! tailscale status > /dev/null 2>&1; then
    log "tailscale not answering, restarting tailscaled"
    launchctl kickstart -k "$TAILSCALE_JOB"
    sleep 15
    if ! tailscale status > /dev/null 2>&1; then
        add_issue "tailscale down after restart"
    fi
fi
tailscale_ip=$(tailscale ip -4 2>/dev/null | head -1)

tunnel_name=""
tunnel_names=""
domain=""
[ -s "$DOMAIN_FILE" ] && domain=$(head -1 "$DOMAIN_FILE")
if [ -s "$TUNNEL_FILE" ]; then
    tunnel_name=$(head -1 "$TUNNEL_FILE")
    # The names the tunnel serves, as mac_tunnel.sh wrote them (none left after mac_app.sh removed the last app's).
    tunnel_names=$(tail -n +2 "$TUNNEL_FILE")
fi
# The public name goes through the router (its A record, the forwards, the Wi-Fi address they follow, Caddy's own
# certificate) unless the tunnel serves it too: an app's own name in the tunnel leaves the public name as it was.
public_tunneled=0
for name in $tunnel_names; do
    [ "$name" != "$domain" ] || public_tunneled=1
done
router_checks=1
if [ "$public_tunneled" = 1 ] || [ -e "$NO_ROUTER_FILE" ]; then
    router_checks=0
fi

# ---- the tunnel (tunnel mode) -------------------------------------------------
# cloudflared's /ready answers 200 while it holds at least one connection to Cloudflare.

if [ -n "$tunnel_name" ]; then
    if ! curl -fsS -m 10 -o /dev/null "$TUNNEL_READY_URL" 2>/dev/null; then
        log "cloudflared not connected, restarting it"
        launchctl kickstart -k "$TUNNEL_JOB"
        sleep 15
        if ! curl -fsS -m 10 -o /dev/null "$TUNNEL_READY_URL" 2>/dev/null; then
            add_issue "cloudflared not connected to Cloudflare after restart (tunnel $tunnel_name)"
        fi
    fi
fi

# ---- the public name's A record ----------------------------------------------

ipv4=$(public_ipv4)
if [ "$router_checks" = 1 ] && [ -n "$domain" ] && [ -n "$ipv4" ]; then
    # Asked of a public resolver, so the answer is what visitors get. No answer is not an alarm.
    dns_ipv4=$(dig +short +time=5 +tries=2 A "$domain" @1.1.1.1 2>/dev/null | grep -E '^[0-9]+(\.[0-9]+){3}$' | head -1)
    if [ -n "$dns_ipv4" ] && [ "$dns_ipv4" != "$ipv4" ]; then
        add_issue "the A record for $domain is $dns_ipv4 but the house is at $ipv4: point it at $ipv4"
    fi
fi

# ---- the front door, through the router -----------------------------------------
# The whole path a visitor takes: the house's address, the router's port forward, the Mac's firewall, Caddy.

# In tunnel mode each name the tunnel serves is asked by the name alone: Cloudflare, the tunnel, Caddy's door.
for name in $tunnel_names; do
    if ! curl -fsS -m 10 -o /dev/null "https://$name/" 2>/dev/null; then
        add_issue "https://$name does not answer through Cloudflare (tunnel $tunnel_name)"
    fi
done
if [ "$router_checks" = 1 ] && [ -n "$domain" ] && [ -n "$ipv4" ]; then
    if ! curl -fsS -m 10 -o /dev/null --resolve "$domain:443:$ipv4" "https://$domain/" 2>/dev/null; then
        add_issue "https://$domain does not answer through the router ($ipv4:443)"
    fi
fi

# ---- the Wi-Fi address ----------------------------------------------------------
# The router reserves the Mac's LAN address and points its port forwards at it by Wi-Fi address, so that
# address must not change: by default the hardware one, since a private (randomized) address makes the Mac a
# stranger to the router (macOS 27's upgrade turned one on at the first house). Where the router was set up
# for a fixed private address instead (nobody at the Mac to turn it off), $CONF_DIR/wifi-mac names it.

# With the public name in the tunnel nothing at the router points at the Mac, so its Wi-Fi address may change freely.

wdev=$(wifi_device)
if [ "$router_checks" = 1 ] && [ -n "$wdev" ]; then
    cur_mac=$(ifconfig "$wdev" | awk '$1 == "ether" { print $2 }')
    if [ -s "$WIFI_MAC_FILE" ]; then
        want_mac=$(tr -d ' \n' < "$WIFI_MAC_FILE")
        if [ -n "$cur_mac" ] && [ "$want_mac" != "$cur_mac" ]; then
            add_issue "Wi-Fi uses $cur_mac, not $want_mac, the address the router knows ($WIFI_MAC_FILE): the router's port forwards miss it (point its reservation at $cur_mac and write that to $WIFI_MAC_FILE, or turn the private address off at the Mac)"
        fi
    else
        hw_mac=$(networksetup -getmacaddress "$wdev" | awk '{ print $3 }')
        if [ -n "$hw_mac" ] && [ -n "$cur_mac" ] && [ "$hw_mac" != "$cur_mac" ]; then
            add_issue "Wi-Fi uses $cur_mac, not its hardware address $hw_mac: the router's port forwards miss it (System Settings > Wi-Fi > Details > Private Wi-Fi address: Off, OK, then Wi-Fi off and on)"
        fi
    fi
fi

# ---- the public name's certificate ----------------------------------------------
# Caddy renews the public name's Let's Encrypt certificate only through the router's ports 80 and 443. Where those
# are closed it runs out: warn CERT_WARN_DAYS ahead, with the date, while the name goes through the
# router. Asked of Caddy on this Mac (SNI the public name); no answer is not an alarm here (the front door says it).

if [ "$public_tunneled" = 0 ] && [ -n "$domain" ]; then
    cert=$(echo | openssl s_client -connect 127.0.0.1:443 -servername "$domain" 2>/dev/null)
    cert_end=$(printf '%s\n' "$cert" | openssl x509 -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
    if [ -n "$cert_end" ] && ! printf '%s\n' "$cert" | openssl x509 -noout -checkend $((CERT_WARN_DAYS * 86400)) > /dev/null 2>&1; then
        add_issue "the certificate for $domain expires $cert_end (within $CERT_WARN_DAYS days) and renews only through the router's ports 80 and 443: MAC_RUNBOOK.md \"The old name's certificate\""
    fi
fi

# ---- disk ---------------------------------------------------------------------

disk_pct=$(df -P /System/Volumes/Data | awk 'NR == 2 { gsub("%", "", $5); print $5 }')
if [ -n "$disk_pct" ] && [ "$disk_pct" -ge "$DISK_ALERT_PCT" ]; then
    add_issue "disk ${disk_pct}% full"
fi

# ---- check-in -----------------------------------------------------------------

report="host=$(scutil --get LocalHostName) uptime=$(( $(uptime_seconds) / 3600 ))h power=$power_source battery=${battery_pct}% disk=${disk_pct}% tailscale=${tailscale_ip:-none} ipv4=$ipv4 ipv6=$(ipv6_address)"
[ -z "$tunnel_name" ] || report="$report tunnel=$tunnel_name"

if [ -n "$issues" ]; then
    report="$report issues: $issues"
    log "unhealthy: $issues"
fi
write_state last_report "$report"
if [ -s "$HC_URL_FILE" ]; then
    hc_url=$(cat "$HC_URL_FILE")
    [ -z "$issues" ] || hc_url="$hc_url/fail"
    curl -fsS -m 10 --retry 3 -o /dev/null --data-raw "$report" "$hc_url" || log "check-in failed"
fi
