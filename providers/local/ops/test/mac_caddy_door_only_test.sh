#!/bin/bash
# mac_caddy_door_only_test.sh - the real mac_Caddyfile (the tunnel-only form that mac_setup.sh installs by default),
# run by the real caddy in a scratch directory with its door and admin ports moved to spare loopback ports. Nothing live
# is touched: not /etc/cbase-mac, not the running Caddy. The static checks need no caddy; the rest are skipped without it.
#
# Covered: the file holds no site on 80 or 443, no public name, no redirect and no certificate request (auto_https off);
# a running Caddy listens on 127.0.0.1 only, its admin API and its door among them, and on no port 80 or 443; the door
# serves an app at its own name from /etc/cbase-mac/hosts and names the visitor Cloudflare names; any other name gets 404.
#
# Mutation checks (each made in turn, the test red on the assertion named, then restored): the line "auto_https off"
# deleted -> "the Caddyfile turns automatic HTTPS off" (and, with a public site added, the listener check); a
# "{$CBASE_MAC_DOMAIN} {" site block added -> "the Caddyfile has no public-name placeholder" and "every Caddy listener
# is on 127.0.0.1"; the "bind 127.0.0.1" of the catch-all deleted -> "every Caddy listener is on 127.0.0.1"; the "admin
# 127.0.0.1:2019" line deleted -> "the admin API is named on 127.0.0.1"; "client_ip_headers Cf-Connecting-IP" deleted ->
# "the door names the visitor Cloudflare names"; the catch-all's "respond 404" deleted -> "the door turns other names away".
# shellcheck disable=SC2016
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
CADDYFILE="$here/mac_Caddyfile"
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi; }

# Static: the lines that are not comments.
live="$(grep -v '^[[:space:]]*#' "$CADDYFILE")"
check "the Caddyfile turns automatic HTTPS off" "$(printf '%s\n' "$live" | grep -cx '[[:space:]]*auto_https off')" "1"
check "the admin API is named on 127.0.0.1" "$(printf '%s\n' "$live" | grep -cx '[[:space:]]*admin 127.0.0.1:2019')" "1"
check "the Caddyfile has no public-name placeholder" "$(printf '%s\n' "$live" | grep -c 'CBASE_MAC_DOMAIN')" "0"
check "the Caddyfile has no site on port 80 or 443" "$(printf '%s\n' "$live" | grep -c -e ':80 ' -e ':80$' -e ':443' -e 'https://' -e 'redir ')" "0"
check "every site address is the door's, on 127.0.0.1" \
    "$(printf '%s\n' "$live" | grep -E '^[^ #}(].*\{$' | grep -v -e '^{$' -e '^(' -e '^http://:8780 {$' -e '^servers 127.0.0.1:8780 {$' -e '^log {$' | wc -l | tr -d ' ')" "0"

CADDY="${MAC_TEST_CADDY:-$(command -v caddy || echo /opt/homebrew/bin/caddy)}"
if [ ! -x "$CADDY" ] || ! command -v lsof > /dev/null 2>&1; then
    echo "skip: the running checks of mac_caddy_door_only_test.sh need caddy and lsof"
    [ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
    echo "all passed"
    exit 0
fi

tmp="$(mktemp -d)"
pid=""
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; rm -rf "$tmp"' EXIT
base=$((22000 + ($$ % 2000) * 5))
DOOR=$base ADMIN=$((base + 1)) APP=$((base + 2))
APPNAME=app.test
mkdir -p "$tmp/hosts" "$tmp/home"
sed -e "s|__APP_HOST__|$APPNAME|g" -e "s|__PORT__|$APP|g" -e "s|8780|$DOOR|g" "$here/mac_app_host.caddy" > "$tmp/hosts/t.caddy"
sed -e "s|import /etc/cbase-mac/hosts/\*\.caddy|import $tmp/hosts/*.caddy|" -e "s|127.0.0.1:2019|127.0.0.1:$ADMIN|" -e "s|8780|$DOOR|g" \
    "$CADDYFILE" > "$tmp/Caddyfile"
cat >> "$tmp/Caddyfile" <<EOT

http://:$APP {
    bind 127.0.0.1
    respond "xff={header.X-Forwarded-For} fwd={header.Forwarded} path={path}" 200
}
EOT
grep -q "127.0.0.1:$ADMIN" "$tmp/Caddyfile" || { echo "FAIL the scratch Caddyfile has no admin address"; exit 1; }

HOME="$tmp/home" "$CADDY" run --config "$tmp/Caddyfile" --adapter caddyfile > "$tmp/caddy.log" 2>&1 &
pid=$!
n=0
until curl -s -o /dev/null -m 1 "http://127.0.0.1:$APP/" || [ $n -gt 40 ]; do
    sleep 0.25
    n=$((n + 1))
done
kill -0 "$pid" 2>/dev/null || { echo "FAIL caddy did not start:"; tail -3 "$tmp/caddy.log"; exit 1; }

# Every listening TCP socket of the process: the address part of each "n" line of lsof's field output.
listeners="$(lsof -nP -a -p "$pid" -iTCP -sTCP:LISTEN -Fn 2>/dev/null | sed -n 's/^n//p' | sort -u)"
check "caddy listens (the door, the app stand-in and the admin API)" "$(printf '%s\n' "$listeners" | grep -c .)" "3"
check "every Caddy listener is on 127.0.0.1" "$(printf '%s\n' "$listeners" | grep -vc '^127\.0\.0\.1:')" "0"
check "the door and the admin API are among them" \
    "$(printf '%s\n' "$listeners" | grep -c -x -e "127.0.0.1:$DOOR" -e "127.0.0.1:$ADMIN")" "2"
check "no Caddy listener is on port 80 or 443" "$(printf '%s\n' "$listeners" | grep -c -e ':80$' -e ':443$')" "0"

door() { curl -s -m 5 "http://127.0.0.1:$DOOR$1" "${@:2}"; }
check "the door names the visitor Cloudflare names, and drops the client's own forwarding headers" \
    "$(door /v1/x -H "Host: $APPNAME" -H 'Cf-Connecting-IP: 203.0.113.9' -H 'X-Forwarded-For: 6.6.6.6' -H 'Forwarded: for=6.6.6.6')" \
    "xff=203.0.113.9 fwd= path=/v1/x"
check "the door turns other names away" "$(door / -H 'Host: other.example' -o /dev/null -w '%{http_code}')" "404"
check "the door turns a request with no known name away" "$(door / -H 'Host: us-east-3.example.test' -o /dev/null -w '%{http_code}')" "404"

[ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"
