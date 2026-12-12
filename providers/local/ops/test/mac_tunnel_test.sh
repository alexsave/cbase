#!/bin/bash
# mac_tunnel_test.sh - mac_tunnel.sh (the public name through a Cloudflare Tunnel) run with --root in a scratch
# directory, against stub cloudflared, launchctl, curl and dig that record their arguments. It runs as the user, and
# the stubs stand in for everything that would reach the live server or Cloudflare; it needs macOS for plutil.
#
# Covered: install refuses a Caddyfile without the tunnel's door and a door that does not answer, before anything is
# written; it logs in only when there is no cert.pem; it creates the tunnel once, its credentials file renamed to the
# tunnel's id, the user's and 0600, in a 0700 directory; config.yml is mac_tunnel.yml with the id and the name filled
# in, checked by cloudflared ingress validate and ingress rule; the name's record is pointed at the tunnel with
# --overwrite-dns; the plist passes plutil -lint, names the user, and is bootstrapped; tunnel mode is turned on and
# the tunnel's log is capped, once; a second install creates nothing and leaves the job running; a tunnel that exists
# without its credentials file is refused; a bad name is refused; remove unloads the job, deletes the plist and the
# tunnel-mode file, and keeps the credentials.
#
# Mutation checks (each made to mac_tunnel.sh in turn, the test red on the assertion named, then restored): the door
# grep's "|| die" dropped -> "a Caddyfile without the tunnel's door is refused"; the cert.pem test made always false
# -> "a second install does not log in again"; the tunnel_id awk's "$2 == n" dropped (any row's id) -> "an existing
# tunnel of another name is not taken"; the credentials own() made 644 -> "the credentials are the user's, 0600";
# --overwrite-dns dropped -> "the record is pointed at the tunnel, replacing an A record"; the ingress rule check's
# "|| die" dropped -> "a config that does not send the name to the door is refused"; the cmp short-circuit in the
# job step made always false -> "a second install leaves the job running"; the capped-logs grep dropped (always
# append) -> "the tunnel's log is capped once"; remove's rm of the marker dropped -> "remove turns tunnel mode off".
# The stub bodies are written to files and expand when the stub runs, so they are single-quoted.
# shellcheck disable=SC2016
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
tun="$here/mac_tunnel.sh"
if [ "$(uname -s)" != Darwin ] || ! command -v plutil > /dev/null 2>&1; then
    echo "skip: mac_tunnel_test.sh needs macOS (plutil, and the launchd plist it lints)"
    exit 0
fi
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
export FAKE_LOG="$tmp/calls.log" FAKE_DIR="$tmp"
TID=6ff42ae2-765d-4adf-8112-31c55c1551ef
export FAKE_TID=$TID

stub() {
    printf '#!/bin/bash\n%s\n' "$2" > "$tmp/bin/$1"
    chmod +x "$tmp/bin/$1"
}
# cloudflared: the account's tunnels are the lines of $FAKE_DIR/tunnels ("<id> <name>").
stub cloudflared '
echo "cloudflared $*" >> "$FAKE_LOG"
case "$*" in
    "tunnel login") mkdir -p "$FAKE_ROOT/home/.cloudflared"; echo cert > "$FAKE_ROOT/home/.cloudflared/cert.pem" ;;
    "tunnel list --name "*) echo "ID NAME CREATED CONNECTIONS"; cat "$FAKE_DIR/tunnels" 2>/dev/null ;;
    "tunnel create --credentials-file "*) echo "{creds}" > "$4"; echo "$FAKE_TID $5" >> "$FAKE_DIR/tunnels"
        echo "Tunnel credentials written to $4."; echo "Created tunnel $5 with id $FAKE_TID" ;;
    *"ingress validate") exit "${FAKE_VALIDATE_RC:-0}" ;;
    *"ingress rule "*) grep -q "service: http://127.0.0.1:8780" "$3" && printf "Matched rule #0\n\thostname: x\n\tservice: http://127.0.0.1:8780\n" ;;
    "tunnel route dns "*) exit 0 ;;
esac
exit 0'
stub launchctl '
echo "launchctl $*" >> "$FAKE_LOG"
mkdir -p "$FAKE_DIR/loaded"
case "$1" in
    bootstrap) touch "$FAKE_DIR/loaded/$(basename "$3" .plist)" ;;
    bootout) rm -f "$FAKE_DIR/loaded/${2#system/}" ;;
    print) [ -e "$FAKE_DIR/loaded/${2#system/}" ] || exit 113; printf "%s = {\n\tstate = running\n}\n" "$2" ;;
esac
exit 0'
# curl: the door answers each name's page "page of <name>" (its code for -w, 404 for a name in FAKE_DOOR_404);
# through Cloudflare a name's page is FAKE_CF_BODY when set (a Cloudflare feature rewrote it), else the door's.
stub curl '
echo "curl $*" >> "$FAKE_LOG"
h=""; for a in "$@"; do case "$a" in "Host: "*) h=${a#Host: } ;; esac; done
case "$*" in
    *127.0.0.1:8780*)
        case " ${FAKE_DOOR_404:-} " in *" $h "*) code=404 ;; *) code=200 ;; esac
        case "$*" in *"-w "*) printf "%s" "$code" ;; *) printf "page of %s\n" "$h" ;; esac ;;
    *20241/ready*) exit 0 ;;
    *checkip.amazonaws.com*) echo 203.0.113.7 ;;
    *"-D -"*) printf "HTTP/2 200\r\ncf-ray: 8f00-EWR\r\n\r\n" ;;
    *"--compressed https://"*) all="$*"; n=${all##*https://}; n=${n%%/*}; printf "%s\n" "${FAKE_CF_BODY:-page of $n}" ;;
esac'
stub dig 'echo 104.16.1.1'
stub sleep ':'

root="$tmp/root"
export MAC_TUNNEL_PATH="$tmp/bin:/usr/bin:/bin:/usr/sbin:/sbin" MAC_TUNNEL_CLOUDFLARED="$tmp/bin/cloudflared" FAKE_ROOT="$root"
me=$(id -un)
mygroup=$(id -gn)

fresh() {
    rm -rf "$root" "$tmp/loaded" "$tmp/tunnels" "$FAKE_LOG"
    mkdir -p "$root/etc/cbase-mac" "$root/home"
    echo us-east-3.example.com > "$root/etc/cbase-mac/domain"
    sed 's|import /etc/cbase-mac/sites/\*\.caddy|import '"$tmp"'/sites/*.caddy|' "$here/mac_Caddyfile" > "$root/etc/cbase-mac/Caddyfile"
    touch "$FAKE_LOG"
    export FAKE_DOOR_404="" FAKE_VALIDATE_RC=0
    unset FAKE_CF_BODY
}
run() { bash "$tun" "$@" --root "$root" > "$tmp/out" 2>&1; }
calls() { grep -c -e "$1" "$FAKE_LOG"; }
owner_of() { awk -v p="$1" '$3 == p { o = $1 " " $2 } END { print o }' "$root/.mac_tunnel_owners"; }

# ---- refusals before anything is written ----------------------------------------
fresh; grep -v ':8780' "$root/etc/cbase-mac/Caddyfile" > "$tmp/cf"; cp "$tmp/cf" "$root/etc/cbase-mac/Caddyfile"
run install openloops.example.com; rc=$?
check "a Caddyfile without the tunnel's door is refused" "$rc $(grep -c 'has no tunnel door' "$tmp/out")" "1 1"
check "a refused install writes nothing" "$([ -e "$root/etc/cbase-mac/cloudflared" ] && echo written)" ""

fresh; FAKE_DOOR_404=openloops.example.com; run install openloops.example.com; rc=$?
check "a name the door does not serve is refused" "$rc $(grep -c 'Caddy answers 404 for openloops.example.com' "$tmp/out")" "1 1"

fresh; run install us-east-3.example.com; rc=$?
check "the server's own public name is refused without --public-name" "$rc $(grep -c "the server's own public name" "$tmp/out")" "1 1"
check "a refused public name writes nothing" "$([ -e "$root/etc/cbase-mac/cloudflared" ] && echo written)" ""

fresh; run install 'Us-East-3.example.com'; rc=$?
check "a name that is not a lowercase hostname is refused" "$rc $(grep -c 'is not a lowercase hostname' "$tmp/out")" "1 1"

# ---- a first install ------------------------------------------------------------------
fresh; run install openloops.example.com; rc=$?
check "a first install succeeds" "$rc" "0"
check "it logs in once, with no cert.pem" "$(calls 'cloudflared tunnel login')" "1"
check "it creates the tunnel, named for the server (the public name's first label)" "$(calls 'cloudflared tunnel create --credentials-file .* us-east-3$')" "1"
check "the credentials are named for the tunnel's id" "$(cat "$root/etc/cbase-mac/cloudflared/$TID.json" 2>/dev/null)" "{creds}"
check "no stray new.json is left" "$([ -e "$root/etc/cbase-mac/cloudflared/new.json" ] && echo left)" ""
check "the credentials are the user's, 0600" "$(owner_of "/etc/cbase-mac/cloudflared/$TID.json")" "$me:$mygroup 600"
check "their directory is the user's, 0700" "$(owner_of /etc/cbase-mac/cloudflared)" "$me:$mygroup 700"
check "the config names the tunnel and its credentials" \
    "$(grep -cE "^(tunnel: $TID|credentials-file: /etc/cbase-mac/cloudflared/$TID.json)$" "$root/etc/cbase-mac/cloudflared/config.yml")" "2"
check "the config sends the name to the door" \
    "$(grep -A1 -- '- hostname: openloops.example.com' "$root/etc/cbase-mac/cloudflared/config.yml" | grep -c 'service: http://127.0.0.1:8780')" "1"
check "the config has no rule for the public name" "$(grep -c 'hostname: us-east-3.example.com' "$root/etc/cbase-mac/cloudflared/config.yml")" "0"
check "no placeholder is left in the config" "$(grep -c '__' "$root/etc/cbase-mac/cloudflared/config.yml")" "0"
check "cloudflared validates the ingress" "$(calls 'ingress validate')" "1"
check "the record is pointed at the tunnel, replacing an A record" "$(calls "cloudflared tunnel route dns --overwrite-dns $TID openloops.example.com")" "1"
check "the public name's record is left alone" "$(calls 'route dns .* us-east-3.example.com')" "0"
plist="$root/Library/LaunchDaemons/com.cbase.mac-tunnel.plist"
check "the plist is valid" "$(plutil -lint "$plist" > /dev/null 2>&1 && echo ok)" "ok"
check "the plist names the user" "$(plutil -extract UserName raw "$plist")" "$me"
check "no placeholder is left in the plist" "$(grep -c '__' "$plist")" "0"
check "the job is bootstrapped" "$(calls 'launchctl bootstrap system')" "1"
check "tunnel mode is on, with the tunnel's name and the name" "$(tr '\n' ' ' < "$root/etc/cbase-mac/tunnel")" "us-east-3 openloops.example.com "
check "the tunnel's log is capped" "$(grep -c 'cbase-mac-tunnel.log$' "$root/etc/cbase-mac/capped-logs")" "1"
check "Verify passes" "$(grep -c 'FAIL' "$tmp/out")" "0"
check "Verify compares the page through Cloudflare with the door's" "$(calls 'curl -fsS -m 20 --compressed https://openloops.example.com/')" "1"
check "once Verify passes the account login is deleted" "$([ -e "$root/home/.cloudflared/cert.pem" ] && echo kept)" ""

# ---- a second install -------------------------------------------------------------------
: > "$FAKE_LOG"; run install openloops.example.com; rc=$?
check "a second install succeeds" "$rc" "0"
check "a second install logs in again (the first deleted the login)" "$(calls 'tunnel login')" "1"
check "a second install creates no tunnel" "$(calls 'tunnel create')" "0"
check "a second install leaves the job running" "$(calls 'launchctl boot')" "0"
check "the tunnel's log is capped once" "$(grep -c 'cbase-mac-tunnel.log$' "$root/etc/cbase-mac/capped-logs")" "1"

# ---- a tunnel of the same name without its credentials, and one of another name ----------
fresh; mkdir -p "$root/home/.cloudflared"; echo cert > "$root/home/.cloudflared/cert.pem"
echo "$TID us-east-3" > "$tmp/tunnels"; run install openloops.example.com; rc=$?
check "a tunnel without its credentials file is refused" "$rc $(grep -c 'exists but .* is missing' "$tmp/out")" "1 1"

fresh; echo "11111111-2222-3333-4444-555555555555 staging" > "$tmp/tunnels"; run install openloops.example.com; rc=$?
check "an existing tunnel of another name is not taken" "$rc $(calls 'tunnel create')" "0 1"

fresh; FAKE_VALIDATE_RC=1; run install openloops.example.com; rc=$?
check "a config cloudflared refuses stops the install" "$rc $(calls 'launchctl bootstrap')" "1 0"

fresh; sed -i '' 's|service: http://127.0.0.1:8780|service: http://127.0.0.1:9999|' "$tmp/bin/cloudflared"; run install openloops.example.com; rc=$?
check "a config that does not send the name to the door is refused" "$rc $(grep -c 'does not send' "$tmp/out")" "1 1"
sed -i '' 's|service: http://127.0.0.1:9999|service: http://127.0.0.1:8780|' "$tmp/bin/cloudflared"

# ---- two names: the server's public name and an app's own -------------------------------
fresh; run install us-east-3.example.com openloops.example.com --public-name; rc=$?
cfg="$root/etc/cbase-mac/cloudflared/config.yml"
check "two names install, the public name with --public-name" "$rc" "0"
check "the tunnel is named for the server" "$(calls 'tunnel create --credentials-file .* us-east-3$')" "1"
check "the config has a rule for each name, to the door" \
    "$(grep -A1 -E -- '- hostname: (us-east-3|openloops)\.example\.com$' "$cfg" | grep -c 'service: http://127.0.0.1:8780')" "2"
check "the catch-all stays last" "$(grep -E -- '^    - ' "$cfg" | tail -1)" "    - service: http_status:404"
check "each name's record is pointed at the tunnel" \
    "$(calls "route dns --overwrite-dns $TID us-east-3.example.com") $(calls "route dns --overwrite-dns $TID openloops.example.com")" "1 1"
check "each name is checked by ingress rule" "$(calls 'ingress rule https://openloops.example.com/')" "1"
check "tunnel mode lists the tunnel, then the names" "$(tr '\n' ' ' < "$root/etc/cbase-mac/tunnel")" "us-east-3 us-east-3.example.com openloops.example.com "

fresh; FAKE_DOOR_404=openloops.example.com; run install us-east-3.example.com openloops.example.com --public-name; rc=$?
check "an app name the door does not serve is refused before anything is written" \
    "$rc $([ -e "$root/etc/cbase-mac/cloudflared" ] && echo written)" "1 "

fresh; run install openloops.example.com openloops.example.com; rc=$?
check "a name given twice is refused" "$rc $(grep -c 'given twice' "$tmp/out")" "1 1"

# ---- the page through Cloudflare, and the account login ------------------------------------
fresh; export FAKE_CF_BODY="page of openloops.example.com, rewritten"; run install openloops.example.com; rc=$?
check "a page Cloudflare rewrote fails Verify" "$rc $(grep -c 'FAIL.*byte for byte' "$tmp/out")" "1 1"
check "a failed Verify keeps the login for the re-run" "$([ -e "$root/home/.cloudflared/cert.pem" ] && echo kept)" "kept"
unset FAKE_CF_BODY

fresh; run install openloops.example.com --keep-login; rc=$?
check "--keep-login keeps the account login" "$rc $([ -e "$root/home/.cloudflared/cert.pem" ] && echo kept)" "0 kept"

# ---- remove ------------------------------------------------------------------------------------
fresh; run install openloops.example.com; run remove; rc=$?
check "remove succeeds" "$rc" "0"
check "remove unloads the job" "$([ -e "$tmp/loaded/com.cbase.mac-tunnel" ] && echo loaded)" ""
check "remove deletes the plist" "$([ -e "$plist" ] && echo left)" ""
check "remove turns tunnel mode off" "$([ -e "$root/etc/cbase-mac/tunnel" ] && echo on)" ""
check "remove keeps the credentials" "$(cat "$root/etc/cbase-mac/cloudflared/$TID.json" 2>/dev/null)" "{creds}"

[ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"
