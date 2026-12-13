#!/bin/bash
# mac_setup_lib_test.sh - mac_setup_lib.sh, the parts of mac_setup.sh that decide what goes into a file: the list of
# capped logs, and the Caddyfile installed only once caddy validates it, the old one kept and restorable. A stub caddy
# answers validate as told; with Caddy installed, the real one also checks a broken and a good file, in a scratch
# directory. No root, nothing live.
#
# Covered: capped_logs keeps the server's own three logs, the apps' logs and the tunnel's log, drops anything else, and
# lists each once; install_caddyfile leaves the installed file alone (and no .prev) when validate refuses, and
# otherwise installs the new one (mode 0644) with the old kept as .prev; restore_caddyfile puts it back, and fails
# with nothing kept.
#
# Mutation checks (each made in turn, the test red on the assertion named, then restored): the tunnel log's pattern
# dropped from capped_logs -> "the tunnel's log is kept"; awk's dedupe dropped -> "each log is listed once"; the
# validate's "!" dropped -> "a file validate refuses is not installed"; the cp to .prev dropped -> "the old file is
# kept as .prev"; restore_caddyfile's mv made a no-op -> "restore puts the old file back"; public_route
# reading the tunnel file's first line too -> "the tunnel's own name line is not a name it serves"; its grep without -x
# -> "a name that only contains the public name is not it"; its no-router branch dropped -> "no-router: neither the
# router nor Cloudflare is expected".
# shellcheck disable=SC2016
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=providers/local/ops/mac_setup_lib.sh
. "$here/mac_setup_lib.sh"
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# ---- capped_logs ---------------------------------------------------------------------------
printf '%s\n' /Users/v/Library/Logs/cbase-mac-claude.log /var/log/cbase-mac/openloops.log /Users/v/Library/Logs/cbase-mac-tunnel.log \
    /var/log/cbase-mac/openloops.log /tmp/stray.log > "$tmp/capped"
out="$(capped_logs /Users/v "$tmp/capped")"
check "the server's own logs come first" "$(printf '%s\n' "$out" | head -3 | tr '\n' ' ')" \
    "/Users/v/Library/Logs/cbase-mac-claude.log /Users/v/Library/Logs/cbase-mac-caddy.log /var/log/cbase-mac-ssh.log "
check "an app's log is kept" "$(printf '%s\n' "$out" | grep -cx /var/log/cbase-mac/openloops.log)" "1"
check "the tunnel's log is kept" "$(printf '%s\n' "$out" | grep -cx /Users/v/Library/Logs/cbase-mac-tunnel.log)" "1"
check "anything else is dropped" "$(printf '%s\n' "$out" | grep -c stray)" "0"
check "each log is listed once" "$(printf '%s\n' "$out" | sort | uniq -d | wc -l | tr -d ' ')" "0"
check "no file gives the server's own logs alone" "$(capped_logs /Users/v "$tmp/none" | wc -l | tr -d ' ')" "3"

# ---- install_caddyfile and restore_caddyfile ---------------------------------------------------
printf '#!/bin/bash\n[ "$1" = validate ] && exit "${FAKE_VALIDATE_RC:-0}"\nexit 1\n' > "$tmp/caddy"
chmod +x "$tmp/caddy"
echo old > "$tmp/Caddyfile"; echo new > "$tmp/new"
FAKE_VALIDATE_RC=1 install_caddyfile "$tmp/new" "$tmp/Caddyfile" "$tmp/caddy" us-east-3.example.com "$tmp/stage" 2>/dev/null; rc=$?
check "a file validate refuses is not installed" "$rc $(cat "$tmp/Caddyfile") $([ -e "$tmp/Caddyfile.prev" ] && echo prev)" "1 old "
FAKE_VALIDATE_RC=0 install_caddyfile "$tmp/new" "$tmp/Caddyfile" "$tmp/caddy" us-east-3.example.com "$tmp/stage"; rc=$?
check "a file validate accepts is installed" "$rc $(cat "$tmp/Caddyfile") $(stat -f %Lp "$tmp/Caddyfile")" "0 new 644"
check "the old file is kept as .prev" "$(cat "$tmp/Caddyfile.prev" 2>/dev/null)" "old"
restore_caddyfile "$tmp/Caddyfile"; rc=$?
check "restore puts the old file back" "$rc $(cat "$tmp/Caddyfile")" "0 old"
restore_caddyfile "$tmp/Caddyfile"; rc=$?
check "restore with nothing kept fails" "$rc" "1"

real=$(command -v caddy || echo /opt/homebrew/bin/caddy)
if [ -x "$real" ]; then
    mkdir -p "$tmp/sites" "$tmp/hosts"
    sed -e "s|import /etc/cbase-mac/sites/\*\.caddy|import $tmp/sites/*.caddy|" -e "s|import /etc/cbase-mac/hosts/\*\.caddy|import $tmp/hosts/*.caddy|" \
        "$here/mac_Caddyfile_public" > "$tmp/good"
    echo old > "$tmp/Caddyfile"
    install_caddyfile "$tmp/good" "$tmp/Caddyfile" "$real" us-east-3.example.com "$tmp/stage2"; rc=$?
    check "the real caddy accepts mac_Caddyfile_public" "$rc $(cmp -s "$tmp/good" "$tmp/Caddyfile" && echo installed)" "0 installed"
    # The default form names no public name: mac_setup.sh passes it an empty one.
    sed -e "s|import /etc/cbase-mac/hosts/\*\.caddy|import $tmp/hosts/*.caddy|" "$here/mac_Caddyfile" > "$tmp/door"
    echo old > "$tmp/Caddyfile.d"
    install_caddyfile "$tmp/door" "$tmp/Caddyfile.d" "$real" "" "$tmp/stage4"; rc=$?
    check "the real caddy accepts mac_Caddyfile (tunnel only) with no public name" "$rc $(cmp -s "$tmp/door" "$tmp/Caddyfile.d" && echo installed)" "0 installed"
    echo "this is { not a site" > "$tmp/sites/broken.caddy"
    install_caddyfile "$tmp/good" "$tmp/Caddyfile.b" "$real" us-east-3.example.com "$tmp/stage3" 2>/dev/null; rc=$?
    check "the real caddy refuses it with a broken site file, and it is not installed" "$rc $([ -e "$tmp/Caddyfile.b" ] && echo installed)" "1 "
else
    echo "skip: caddy is not installed, so the real validate checks did not run"
fi

# ---- public_route --------------------------------------------------------------------------
mkdir "$tmp/conf"
route() { public_route us-east-3.example.com "$tmp/conf"; }
check "no tunnel file: the public name goes through the router" "$(route)" "router"
printf 'us-east-3\nopenloops.example.com\n' > "$tmp/conf/tunnel"
check "a tunnel that serves an app's name alone leaves the public name to the router" "$(route)" "router"
touch "$tmp/conf/no-router"
check "no-router: neither the router nor Cloudflare is expected" "$(route)" "none"
printf 'us-east-3\nus-east-3.example.com\nopenloops.example.com\n' > "$tmp/conf/tunnel"
check "a public name among the tunnel's names goes through Cloudflare, no-router or not" "$(route)" "tunnel"
rm "$tmp/conf/no-router"; printf 'us-east-3.example.com\nopenloops.example.com\n' > "$tmp/conf/tunnel"
check "the tunnel's own name line is not a name it serves" "$(route)" "router"
printf 'us-east-3\nx.us-east-3.example.com\n' > "$tmp/conf/tunnel"
check "a name that only contains the public name is not it" "$(route)" "router"

[ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"
