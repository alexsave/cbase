#!/bin/bash
# mac_caddy_tunnel_test.sh - the real mac_Caddyfile_public and mac_app.caddy, run by the real caddy in a scratch directory
# on spare loopback ports (its HTTP and HTTPS ports moved there, an internal CA instead of Let's Encrypt, no admin
# endpoint), with an echo site standing in for the app. Nothing live is touched: not /etc/cbase-mac, not the
# running Caddy, not its certificates. Skipped without caddy.
#
# Covered: on the tunnel's door the app is told the visitor's address that Cloudflare names in Cf-Connecting-IP,
# and a client's own X-Forwarded-For and Forwarded are dropped; without that header the door names its peer; on the
# HTTPS listener Cf-Connecting-IP is not believed; the OAuth well-known paths reach the app through the door; the
# door answers / for the public name and 404 for other paths and for any other name; an app at the root of its own
# name (mac_app_host.caddy) gets every path as it came, the OAuth metadata at the root included, with the visitor's
# address, and only on the door: HTTPS has no site, so no certificate is ever asked for that name; a WebSocket upgrade
# through the door reaches the app as an upgrade, with the visitor's address, and its 101 comes back.
#
# Mutation checks (each made in turn, the test red on the assertion named, then restored): client_ip_headers
# deleted from mac_Caddyfile_public -> "the door names the visitor Cloudflare names"; mac_app.caddy's {client_ip} put back
# to {remote_host} -> the same; the servers block's listener address dropped (trust on every listener) ->
# "HTTPS does not believe Cf-Connecting-IP"; the door's catch-all for other names deleted -> "the door turns other
# names away"; the door's site block deleted -> "the scratch Caddyfile has no door" (its precheck); mac_app_host.caddy's
# {client_ip} put back to {remote_host} -> "an app's own name gets the whole path, the visitor's address, ..."; the
# Caddyfile's hosts import deleted -> the same; mac_app_host.caddy's site address made https://__APP_HOST__ (a 443
# site) -> "an app's own name is not served on HTTPS".
# shellcheck disable=SC2016
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
CADDY="${MAC_TEST_CADDY:-$(command -v caddy || echo /opt/homebrew/bin/caddy)}"
if [ ! -x "$CADDY" ]; then
    echo "skip: mac_caddy_tunnel_test.sh needs caddy"
    exit 0
fi
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi; }

tmp="$(mktemp -d)"
pid=""
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; rm -rf "$tmp"' EXIT

# Four free ports: the door, HTTP, HTTPS and the echo app, from a base that moves with the process id.
base=$((20000 + ($$ % 2000) * 5))
DOOR=$base P80=$((base + 1)) P443=$((base + 2)) APP=$((base + 3)) WSP=$((base + 4))
NAME=tunnel.test

APPNAME=app.test
mkdir -p "$tmp/sites" "$tmp/hosts" "$tmp/home"
sed -e 's|__NAME__|t|g' -e 's|__PREFIX__|/t|g' -e "s|__PORT__|$APP|g" "$here/mac_app.caddy" > "$tmp/sites/t.caddy"
sed -e "s|__APP_HOST__|$APPNAME|g" -e "s|__PORT__|$APP|g" -e "s|8780|$DOOR|g" "$here/mac_app_host.caddy" > "$tmp/hosts/t.caddy"
# A second app at its own name whose port is a one-shot WebSocket stand-in (nc): it answers the upgrade with 101.
sed -e "s|__APP_HOST__|ws.test|g" -e "s|__PORT__|$WSP|g" -e "s|8780|$DOOR|g" "$here/mac_app_host.caddy" > "$tmp/hosts/ws.caddy"
# The global block's first line is "{" alone: the scratch options go right after it.
awk -v d="$tmp" -v h="$P80" -v s="$P443" '
    !done && $0 == "{" { print; print "    admin off"; print "    http_port " h; print "    https_port " s;
        print "    local_certs"; print "    skip_install_trust"; print "    storage file_system " d "/storage"; done = 1; next }
    { print }' "$here/mac_Caddyfile_public" \
    | sed -e "s|import /etc/cbase-mac/sites/\*\.caddy|import $tmp/sites/*.caddy|" \
        -e "s|import /etc/cbase-mac/hosts/\*\.caddy|import $tmp/hosts/*.caddy|" -e "s|8780|$DOOR|g" > "$tmp/Caddyfile"
cat >> "$tmp/Caddyfile" <<EOF

http://:$APP {
    bind 127.0.0.1
    respond "xff={header.X-Forwarded-For} fwd={header.Forwarded} path={path}" 200
}
EOF
grep -q "http://{\$CBASE_MAC_DOMAIN}:$DOOR" "$tmp/Caddyfile" || { echo "FAIL the scratch Caddyfile has no door"; exit 1; }

HOME="$tmp/home" CBASE_MAC_DOMAIN=$NAME "$CADDY" run --config "$tmp/Caddyfile" --adapter caddyfile > "$tmp/caddy.log" 2>&1 &
pid=$!
n=0
until curl -s -o /dev/null -m 1 "http://127.0.0.1:$APP/" || [ $n -gt 40 ]; do
    sleep 0.25
    n=$((n + 1))
done
kill -0 "$pid" 2>/dev/null || { echo "FAIL caddy did not start:"; tail -3 "$tmp/caddy.log"; exit 1; }
# HTTPS takes a moment longer: its certificate comes from the internal CA.
n=0
until curl -sk -o /dev/null -m 1 --resolve "$NAME:$P443:127.0.0.1" "https://$NAME:$P443/" || [ $n -gt 40 ]; do
    sleep 0.25
    n=$((n + 1))
done

door() { curl -s -m 5 "http://127.0.0.1:$DOOR$1" -H "Host: $NAME" "${@:2}"; }

check "the door names the visitor Cloudflare names, and drops the client's own forwarding headers" \
    "$(door /t/x -H 'Cf-Connecting-IP: 203.0.113.9' -H 'X-Forwarded-For: 6.6.6.6' -H 'Forwarded: for=6.6.6.6')" \
    "xff=203.0.113.9 fwd= path=/x"
check "without Cf-Connecting-IP the door names its peer" "$(door /t/x -H 'X-Forwarded-For: 6.6.6.6')" "xff=127.0.0.1 fwd= path=/x"
check "HTTPS does not believe Cf-Connecting-IP" \
    "$(curl -sk -m 5 --resolve "$NAME:$P443:127.0.0.1" "https://$NAME:$P443/t/x" -H 'Cf-Connecting-IP: 203.0.113.9')" \
    "xff=127.0.0.1 fwd= path=/x"
check "the OAuth well-known path reaches the app through the door" \
    "$(door /.well-known/oauth-authorization-server/t -H 'Cf-Connecting-IP: 203.0.113.9')" \
    "xff=203.0.113.9 fwd= path=/.well-known/oauth-authorization-server/t"
check "the door answers / for the public name" "$(door /)" "$NAME is up"
check "the door answers 404 for a path no app serves" "$(door /nothing -o /dev/null -w '%{http_code}')" "404"
check "the door turns other names away" \
    "$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$DOOR/" -H 'Host: other.example')" "404"

# An app at the root of its own name (mac_app_host.caddy), on the door alone.
app() { curl -s -m 5 "http://127.0.0.1:$DOOR$1" -H "Host: $APPNAME" "${@:2}"; }
check "an app's own name gets the whole path, the visitor's address, and none of the client's forwarding headers" \
    "$(app /v1/x -H 'Cf-Connecting-IP: 203.0.113.9' -H 'X-Forwarded-For: 6.6.6.6' -H 'Forwarded: for=6.6.6.6')" \
    "xff=203.0.113.9 fwd= path=/v1/x"
check "an app's own name gets the OAuth metadata at the root (an issuer with no path)" \
    "$(app /.well-known/oauth-protected-resource/mcp -H 'Cf-Connecting-IP: 203.0.113.9')" \
    "xff=203.0.113.9 fwd= path=/.well-known/oauth-protected-resource/mcp"
check "an app's own name gets / as the app's" "$(app / -H 'Cf-Connecting-IP: 203.0.113.9')" "xff=203.0.113.9 fwd= path=/"
check "an app's own name is not served on HTTPS (no certificate asked for it)" \
    "$(curl -sk -m 5 -o /dev/null -w '%{http_code}' --resolve "$APPNAME:$P443:127.0.0.1" "https://$APPNAME:$P443/")" "000"

# A WebSocket through the door: the upgrade reaches the app as an upgrade, with the visitor's address, and its 101 comes
# back (cbase's sockets, /ws and /ws/public, through Cloudflare and the tunnel take this path).
(printf 'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n' \
    | nc -l 127.0.0.1 "$WSP" > "$tmp/ws.req" 2>/dev/null) &
wspid=$!
# nc listens at once; a half second is ample (a probe would use up its one connection).
sleep 0.5
ws="$(curl -si -m 3 "http://127.0.0.1:$DOOR/ws/public" -H 'Host: ws.test' -H 'Cf-Connecting-IP: 203.0.113.9' \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    -H 'Origin: https://ws.test' 2>/dev/null | head -1 | tr -d '\r')"
kill "$wspid" 2>/dev/null
check "a WebSocket upgrade through the door comes back 101" "$ws" "HTTP/1.1 101 Switching Protocols"
check "the app gets the upgrade on its path" "$(grep -c '^GET /ws/public HTTP/1.1' "$tmp/ws.req") $(grep -ci '^Upgrade: websocket' "$tmp/ws.req")" "1 1"
check "the app gets the visitor's address with the upgrade" "$(grep -i '^X-Forwarded-For:' "$tmp/ws.req" | tr -d '\r')" "X-Forwarded-For: 203.0.113.9"

[ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"
