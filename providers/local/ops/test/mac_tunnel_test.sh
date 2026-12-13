#!/bin/bash
# mac_tunnel_test.sh - mac_tunnel.sh (names through a Cloudflare Tunnel) run with --root in a scratch directory,
# against stub cloudflared, launchctl, curl and dig that record their arguments and keep a fake public DNS. It runs
# as the user, and the stubs stand in for everything that would reach the live server or Cloudflare; it needs macOS
# for plutil.
#
# Covered: refusals before anything is written (no tunnel door, a name the door does not serve, the server's own
# public name without --public-name, a bad name, a site that still names the visitor by {remote_host}, a --name other
# than the installed tunnel's); a first install: the login once, the tunnel named for the server, its credentials
# copied from the user's file into root's directory (the user's, 0400, in root's 0750) and the user's copy removed, the config
# from mac_tunnel.yml checked before it is renamed in (no temp left), the plist (valid, the user, ExitTimeOut 40),
# the job loaded before /ready is asked and DNS moved only after it, the tunnel file written only after DNS, the
# records before kept, Verify, the login deleted; a second install reloads the job and logs in again; a new name is
# added to the installed ones, and only --replace drops one; partial failures and their re-runs (cloudflared not
# ready: DNS and the tunnel file untouched; the second name's DNS failing: the state said, the tunnel file untouched;
# a config cloudflared refuses: the installed one unchanged, the job not reloaded); links (the user's credentials
# file a link: refused, nothing copied; a link at config.yml: replaced, its target untouched); Verify failing on a
# Cloudflare error page and on a rewritten page, the login kept for the re-run; --keep-login; remove (the job, the
# plist and the tunnel file gone, the credentials kept, each name's DNS now and before printed).
#
# Mutation checks: docs/mutation_checks/2026-12-12-mac-tunnel.md.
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
# cloudflared: the account's tunnels are the lines of $FAKE_DIR/tunnels ("<id> <name>"); route dns writes the name's
# public answer (a Cloudflare address) into $FAKE_DIR/dns/<name>, and logs whether the tunnel file existed then.
stub cloudflared '
echo "cloudflared $*" >> "$FAKE_LOG"
case "$*" in
    "tunnel login") mkdir -p "$FAKE_ROOT/home/.cloudflared"; echo cert > "$FAKE_ROOT/home/.cloudflared/cert.pem" ;;
    "tunnel list --name "*) echo "ID NAME CREATED CONNECTIONS"; cat "$FAKE_DIR/tunnels" 2>/dev/null ;;
    "tunnel create --credentials-file "*) mkdir -p "$(dirname "$4")"; echo "{\"TunnelID\":\"$FAKE_TID\"}" > "$4"; echo "$FAKE_TID $5" >> "$FAKE_DIR/tunnels"
        echo "Tunnel credentials written to $4."; echo "Created tunnel $5 with id $FAKE_TID" ;;
    *"ingress validate") exit "${FAKE_VALIDATE_RC:-0}" ;;
    *"ingress rule "*) grep -q "service: http://127.0.0.1:8780" "$3" && printf "Matched rule #0\n\thostname: x\n\tservice: http://127.0.0.1:8780\n" ;;
    "tunnel route dns "*)
        echo "route sees the tunnel file: $([ -e "$FAKE_ROOT/etc/cbase-mac/tunnel" ] && echo yes || echo no)" >> "$FAKE_LOG"
        case " ${FAKE_ROUTE_FAIL:-} " in *" $6 "*) exit 1 ;; esac
        mkdir -p "$FAKE_DIR/dns"; echo 104.16.1.1 > "$FAKE_DIR/dns/$6" ;;
esac
exit 0'
# launchctl: after a bootout the old job stays for FAKE_STOPPING more prints (it drains), and a bootstrap while it is
# there fails; the first FAKE_BOOT_FAIL bootstraps fail anyway.
stub launchctl '
echo "launchctl $*" >> "$FAKE_LOG"
mkdir -p "$FAKE_DIR/loaded"
left=$(cat "$FAKE_DIR/stopping" 2>/dev/null || echo 0)
case "$1" in
    bootstrap)
        [ "$left" -gt 0 ] && exit 5
        k=$(($(cat "$FAKE_DIR/boot_fails" 2>/dev/null || echo 0) + 1)); echo "$k" > "$FAKE_DIR/boot_fails"
        [ "$k" -le "${FAKE_BOOT_FAIL:-0}" ] && exit 5
        touch "$FAKE_DIR/loaded/$(basename "$3" .plist)" ;;
    bootout) [ "${FAKE_BOOTOUT_FAIL:-0}" = 1 ] && exit 5
        [ -e "$FAKE_DIR/loaded/${2#system/}" ] && echo "${FAKE_STOPPING:-0}" > "$FAKE_DIR/stopping"
        rm -f "$FAKE_DIR/loaded/${2#system/}" ;;
    print)
        if [ "$left" -gt 0 ]; then echo $((left - 1)) > "$FAKE_DIR/stopping"; exit 0; fi
        [ -e "$FAKE_DIR/loaded/${2#system/}" ] || exit 113; printf "%s = {\n\tstate = running\n}\n" "$2" ;;
esac
exit 0'
# curl: the door answers each name's page "page of <name>" (its code for -w, 404 for a name in FAKE_DOOR_404);
# through Cloudflare a name answers FAKE_CF_CODE (200) with FAKE_CF_BODY when set, else the door's page; -f fails on
# a code of 400 or more, as the real one does; /ready answers while FAKE_READY is 1.
# curl: the door answers each name's page "page of <name>" with FAKE_DOOR_CODE (200; 404 for a name in FAKE_DOOR_404);
# through Cloudflare a name answers FAKE_CF_CODE (200) with FAKE_CF_BODY when set, else the door's page; FAKE_EMPTY=1
# makes both bodies empty, FAKE_NO_RAY=1 an answer without Cloudflare's cf-ray header (straight from the house).
# FAKE_HOUSE is the house's public address now. The body goes to -o's file when given, the code to stdout for -w; -f fails on 400 or more.
stub curl '
echo "curl $*" >> "$FAKE_LOG"
all="$*"; h=""; f=0; out=""; w=0; prev=""; head=""
for a in "$@"; do
    case "$a" in "Host: "*) h=${a#Host: } ;; -f*) f=1 ;; esac
    [ "$prev" = -o ] && out=$a
    [ "$prev" = -D ] && head=$a
    [ "$prev" = -w ] && w=1
    prev=$a
done
emit() {
    [ "${FAKE_EMPTY:-0}" = 1 ] && body=""
    if [ -n "$out" ] && [ "$out" != /dev/null ]; then printf "%s" "$body" > "$out"; elif [ -z "$out" ] && [ "$w" = 0 ]; then printf "%s" "$body"; fi
    [ "$w" = 0 ] || printf "%s" "$code"
    [ "$f" = 1 ] && [ "$code" -ge 400 ] && exit 22
    exit 0
}
case "$all" in
    *127.0.0.1:8780*)
        # FAKE_DOOR_CODE is the code Verify gets (its requests are --compressed); the install door check gets 200.
        code=200; case "$all" in *--compressed*) code=${FAKE_DOOR_CODE:-200} ;; esac
        case " ${FAKE_DOOR_404:-} " in *" $h "*) code=404 ;; esac
        body="page of $h"; emit ;;
    *20241/ready*) [ "${FAKE_READY:-1}" = 1 ]; exit $? ;;
    *checkip.amazonaws.com*) echo "${FAKE_HOUSE:-203.0.113.7}" ;;
    *"https://"*) n=${all##*https://}; n=${n%%/*}; code=${FAKE_CF_CODE:-200}
        [ -z "$head" ] || { echo "HTTP/2 $code"; [ "${FAKE_NO_RAY:-0}" = 1 ] || echo "cf-ray: 8f1-EWR"; } > "$head"
        body="${FAKE_CF_BODY:-page of $n}"; emit ;;
esac'
# dig: the fake DNS: example.com's name server is ns1.example.com (NS asked of 1.1.1.1); asked of it, $FAKE_DIR/dns/<name>
# holds a name's A answer (no CNAME, no AAAA), except that the first FAKE_DNS_LAG answers for a name the tunnel moved
# are still the house's address (a slow zone).
stub dig '
n=""; t=A; at=""
for a in "$@"; do case "$a" in +*) ;; @*) at=${a#@} ;; CNAME|A|AAAA|NS) t=$a ;; *) n=$a ;; esac; done
echo "dig $t $n @$at" >> "$FAKE_LOG"
if [ "$t" = NS ]; then [ "$n" = example.com ] && echo ns1.example.com.; exit 0; fi
[ "$at" = ns1.example.com. ] || exit 0
if [ "$t" = A ] && [ -f "$FAKE_DIR/dns/$n" ]; then
    if [ "$(cat "$FAKE_DIR/dns/$n")" = 104.16.1.1 ] && [ "${FAKE_DNS_LAG:-0}" -gt 0 ]; then
        k=$(($(cat "$FAKE_DIR/lag.$n" 2>/dev/null || echo 0) + 1)); echo "$k" > "$FAKE_DIR/lag.$n"
        [ "$k" -le "$FAKE_DNS_LAG" ] && { echo 203.0.113.7; exit 0; }
    fi
    cat "$FAKE_DIR/dns/$n"
fi
exit 0'
stub sleep ':'
# sudo -u <user> [-H] <command>: runs it, but the user cannot read $FAKE_DIR/rootonly by any name (the same inode).
stub sudo '
echo "sudo $*" >> "$FAKE_DIR/sudo.log"
[ "$1" = -u ] || exit 1
shift 2; [ "$1" = -H ] && shift
if [ "$1" = cat ] && [ "$2" -ef "$FAKE_DIR/rootonly" ]; then echo "cat: $2: Permission denied" >&2; exit 1; fi
exec "$@"'

root="$tmp/root"
export MAC_TUNNEL_PATH="$tmp/bin:/usr/bin:/bin:/usr/sbin:/sbin" MAC_TUNNEL_CLOUDFLARED="$tmp/bin/cloudflared" FAKE_ROOT="$root"
me=$(id -un)
mygroup=$(id -gn)
CF=/etc/cbase-mac/cloudflared

fresh() {
    rm -rf "$root" "$tmp/loaded" "$tmp/tunnels" "$tmp/dns" "$FAKE_LOG" "$tmp/sudo.log" "$tmp/stopping" "$tmp/boot_fails" "$tmp"/lag.*
    mkdir -p "$root/etc/cbase-mac/sites" "$root/home" "$tmp/dns"
    echo us-east-3.example.com > "$root/etc/cbase-mac/domain"
    echo 203.0.113.7 > "$tmp/dns/us-east-3.example.com"
    sed 's|import /etc/cbase-mac/sites/\*\.caddy|import '"$tmp"'/sites/*.caddy|' "$here/mac_Caddyfile_public" > "$root/etc/cbase-mac/Caddyfile"
    sed -e 's|__NAME__|openloops|g' -e 's|__PREFIX__|/openloops|g' -e 's|__PORT__|8642|g' "$here/mac_app.caddy" \
        > "$root/etc/cbase-mac/sites/openloops.caddy"
    touch "$FAKE_LOG"
    export FAKE_DOOR_404="" FAKE_VALIDATE_RC=0 FAKE_READY=1 FAKE_ROUTE_FAIL="" FAKE_CF_CODE=200 FAKE_DOOR_CODE=200
    export FAKE_STOPPING=0 FAKE_BOOT_FAIL=0 FAKE_BOOTOUT_FAIL=0 FAKE_DNS_LAG=0 FAKE_EMPTY=0 FAKE_NO_RAY=0 FAKE_HOUSE=203.0.113.7
    unset FAKE_CF_BODY
}
run() { bash "$tun" "$@" --root "$root" > "$tmp/out" 2>&1; }
calls() { grep -c -e "$1" "$FAKE_LOG"; }
sudos() { grep -c -e "$1" "$tmp/sudo.log"; }
line_of() { grep -n -e "$1" "$FAKE_LOG" | head -1 | cut -d: -f1; }
owner_of() { awk -v p="$1" '$3 == p { o = $1 " " $2 } END { print o }' "$root/.mac_tunnel_owners"; }
marker() { tr '\n' ' ' < "$root/etc/cbase-mac/tunnel" 2>/dev/null; }
written() { [ -e "$root$CF" ] && echo written; }

# ---- refusals before anything is written --------------------------------------------------
fresh; grep -v ':8780' "$root/etc/cbase-mac/Caddyfile" > "$tmp/cf"; cp "$tmp/cf" "$root/etc/cbase-mac/Caddyfile"
run install openloops.example.com; rc=$?
check "a Caddyfile without the tunnel's door is refused" "$rc $(grep -c 'has no tunnel door' "$tmp/out")" "1 1"
check "a refused install writes nothing" "$(written)" ""
# The tunnel-only Caddyfile (mac_setup.sh's default, no public name) has the door site the install looks for.
fresh; rm -f "$root/etc/cbase-mac/domain"; cp "$here/mac_Caddyfile" "$root/etc/cbase-mac/Caddyfile"
run install openloops.example.com
check "the tunnel-only Caddyfile has the tunnel's door" "$(grep -c 'has no tunnel door' "$tmp/out")" "0"

fresh; FAKE_DOOR_404=openloops.example.com; run install openloops.example.com; rc=$?
check "a name the door does not serve is refused" "$rc $(grep -c 'Caddy answers 404 for openloops.example.com' "$tmp/out") $(written)" "1 1 "

fresh; run install us-east-3.example.com; rc=$?
check "the server's own public name is refused without --public-name" "$rc $(grep -c "the server's own public name" "$tmp/out") $(written)" "1 1 "

fresh; run install 'Us-East-3.example.com'; rc=$?
check "a name that is not a lowercase hostname is refused" "$rc $(grep -c 'is not a lowercase hostname' "$tmp/out")" "1 1"

fresh; sed 's/{client_ip}/{remote_host}/' "$root/etc/cbase-mac/sites/openloops.caddy" > "$tmp/s"; cp "$tmp/s" "$root/etc/cbase-mac/sites/openloops.caddy"
run install openloops.example.com; rc=$?
check "a site that names the visitor by {remote_host} is refused" \
    "$rc $(grep -c 'remote_host.*/etc/cbase-mac/sites/openloops.caddy' "$tmp/out") $(written)" "1 1 "

# ---- a first install --------------------------------------------------------------------------
fresh; run install openloops.example.com; rc=$?
cfg="$root$CF/config.yml"
check "a first install succeeds" "$rc" "0"
check "it logs in once, with no cert.pem" "$(calls 'cloudflared tunnel login')" "1"
check "it creates the tunnel, named for the server, its credentials in the user's directory" \
    "$(calls "cloudflared tunnel create --credentials-file $root/home/.cloudflared/us-east-3.credentials us-east-3$")" "1"
check "the credentials are copied into root's directory, named for the tunnel" "$(cat "$root$CF/$TID.json" 2>/dev/null)" "{\"TunnelID\":\"$TID\"}"
check "the credentials are the serving user's alone to read" "$(owner_of "$CF/$TID.json") $(stat -f %Lp "$root$CF/$TID.json")" "$me:$mygroup 400 400"
check "the directory is root's, so the user cannot replace the credentials or link in their place" "$(owner_of "$CF")" "root:$mygroup 750"
check "the config and the records before are root's, the group may read" "$(owner_of "$CF/dns-before") $(stat -f %Lp "$cfg")" "root:$mygroup 640 640"
check "the user's copy of the credentials is removed" "$([ -e "$root/home/.cloudflared/us-east-3.credentials" ] && echo left)" ""
check "the config names the tunnel and its credentials" \
    "$(grep -cE "^(tunnel: $TID|credentials-file: /etc/cbase-mac/cloudflared/$TID.json)$" "$cfg")" "2"
check "the config sends the name to the door" "$(grep -A1 -- '- hostname: openloops.example.com' "$cfg" | grep -c 'service: http://127.0.0.1:8780')" "1"
check "the config has no rule for the public name" "$(grep -c 'hostname: us-east-3.example.com' "$cfg")" "0"
check "no placeholder and no temp config is left" "$(grep -c '__' "$cfg") $(find "$root$CF" -name '.config.yml.*' | wc -l | tr -d ' ')" "0 0"
check "cloudflared checks the new config before it is used" "$(calls "ingress validate") $(calls "tunnel --config $root$CF/.config.yml")" "1 2"
plist="$root/Library/LaunchDaemons/com.cbase.mac-tunnel.plist"
check "the plist is valid and names the user" "$(plutil -lint "$plist" > /dev/null 2>&1 && echo ok) $(plutil -extract UserName raw "$plist")" "ok $me"
check "the plist gives cloudflared its 30 s grace period (ExitTimeOut 40)" "$(plutil -extract ExitTimeOut raw "$plist")" "40"
check "the job is loaded before /ready is asked, and DNS moves only after it" \
    "$([ "$(line_of 'launchctl bootstrap')" -lt "$(line_of '20241/ready')" ] && [ "$(line_of '20241/ready')" -lt "$(line_of 'route dns')" ] && echo ordered)" "ordered"
check "the tunnel file is written only after DNS" "$(calls 'route sees the tunnel file: no') $(calls 'route sees the tunnel file: yes')" "1 0"
check "the record is pointed at the tunnel, replacing its records" "$(calls "route dns --overwrite-dns $TID openloops.example.com")" "1"
check "the public name's record is left alone" "$(calls 'route dns .* us-east-3.example.com') $(cat "$tmp/dns/us-east-3.example.com")" "0 203.0.113.7"
check "the records before are kept" "$(grep -c '^openloops.example.com' "$root$CF/dns-before")" "1"
check "tunnel mode lists the tunnel, then the name" "$(marker)" "us-east-3 openloops.example.com "
check "the tunnel's log is capped" "$(grep -c 'cbase-mac-tunnel.log$' "$root/etc/cbase-mac/capped-logs")" "1"
check "Verify passes" "$(grep -c 'FAIL' "$tmp/out")" "0"
check "Verify compares the page through Cloudflare with the door's, each saved with its code" \
    "$(calls "curl -sS -m 20 --compressed -D .* -o .* -w %{http_code} https://openloops.example.com/")" "1"
check "the new name is never asked of the public resolver, only its zone is" \
    "$(calls 'dig [A-Z]* openloops.example.com @1.1.1.1') $([ "$(calls 'dig NS example.com @1.1.1.1')" -ge 2 ] && echo zone)" "0 zone"
check "the records before and Verify ask the zone's own name server" "$(calls 'dig A openloops.example.com @ns1.example.com.') $(calls 'dig A openloops.example.com @1.1.1.1')" "2 0"
check "the staged credentials are read, and they and the login deleted, with the user's rights" \
    "$(sudos "^sudo -u $me cat $root/home/.cloudflared/us-east-3.credentials$") $(sudos "^sudo -u $me rm -f $root/home/.cloudflared/us-east-3.credentials$") $(sudos "^sudo -u $me rm -f $root/home/.cloudflared/cert.pem$")" "1 1 1"
check "every cloudflared the script runs, it runs as the user" "$(sudos "^sudo -u $me -H $tmp/bin/cloudflared ")" "$(calls '^cloudflared ')"
check "once Verify passes the account login is deleted" "$([ -e "$root/home/.cloudflared/cert.pem" ] && echo kept)" ""

# ---- a second install, a new name, --replace ---------------------------------------------------
: > "$FAKE_LOG"; run install openloops.example.com; rc=$?
check "a second install succeeds" "$rc" "0"
check "a second install logs in again (the first deleted the login)" "$(calls 'tunnel login')" "1"
check "a second install creates no tunnel" "$(calls 'tunnel create')" "0"
check "a second install reloads the job, so it runs the config just written" "$(calls 'launchctl bootstrap')" "1"
check "the tunnel's log is capped once" "$(grep -c 'cbase-mac-tunnel.log$' "$root/etc/cbase-mac/capped-logs")" "1"
check "the records before are kept once" "$(grep -c '^openloops.example.com' "$root$CF/dns-before")" "1"
chmod 644 "$root$CF/$TID.json"; run install openloops.example.com
check "a re-run puts the installed credentials back to the user's alone" "$(stat -f %Lp "$root$CF/$TID.json") $(owner_of "$CF/$TID.json")" "400 $me:$mygroup 400"

run install app2.example.com; rc=$?
check "a new name is added to the installed ones" "$rc $(marker)" "0 us-east-3 openloops.example.com app2.example.com "
check "the config keeps a rule for the installed name" "$(grep -c 'hostname: openloops.example.com' "$cfg") $(grep -c 'hostname: app2.example.com' "$cfg")" "1 1"

run install app2.example.com --replace; rc=$?
check "--replace drops the names not given" "$rc $(marker) $(grep -c 'hostname: openloops.example.com' "$cfg")" "0 us-east-3 app2.example.com  0"
check "--replace says what it dropped and what is left at Cloudflare" "$(grep -c 'dropped (--replace): openloops.example.com' "$tmp/out")" "1"

run install app2.example.com --name other; rc=$?
check "a --name other than the installed tunnel's is refused" "$rc $(grep -c 'would make a second one' "$tmp/out")" "1 1"

# ---- partial failures, and the re-run ----------------------------------------------------------
fresh; FAKE_READY=0; run install openloops.example.com; rc=$?
check "cloudflared not ready stops the install" "$rc $(grep -c 'is not connected to Cloudflare' "$tmp/out")" "1 1"
check "not ready: DNS untouched" "$(calls 'route dns')" "0"
check "not ready: the watchdog untouched" "$([ -e "$root/etc/cbase-mac/tunnel" ] && echo on)" ""
FAKE_READY=1; run install openloops.example.com; rc=$?
check "the re-run once ready moves DNS and turns tunnel mode on" "$rc $(calls 'route dns --overwrite-dns') $(marker)" "0 1 us-east-3 openloops.example.com "

fresh; FAKE_ROUTE_FAIL=app2.example.com; run install openloops.example.com app2.example.com app3.example.com; rc=$?
check "the second name's DNS failing stops the install" "$rc" "1"
check "it says which names moved, which failed and which were not tried" \
    "$(grep -c 'moved to the tunnel: openloops.example.com$' "$tmp/out") $(grep -c 'failed: app2.example.com; not tried: app3.example.com' "$tmp/out")" "1 1"
check "a DNS failure leaves the watchdog untouched" "$([ -e "$root/etc/cbase-mac/tunnel" ] && echo on)" ""
FAKE_ROUTE_FAIL=""; : > "$FAKE_LOG"; run install openloops.example.com app2.example.com app3.example.com; rc=$?
check "the re-run carries on: every name moved, the job reloaded" "$rc $(calls 'route dns --overwrite-dns') $(calls 'launchctl bootstrap')" "0 3 1"

fresh; run install openloops.example.com; cp "$cfg" "$tmp/cfg.before"; : > "$FAKE_LOG"
FAKE_VALIDATE_RC=1; run install openloops.example.com app2.example.com; rc=$?
check "a config cloudflared refuses stops the install" "$rc $(grep -c 'config.yml is unchanged' "$tmp/out")" "1 1"
check "the installed config is unchanged, and no temp left" "$(cmp -s "$cfg" "$tmp/cfg.before" && echo same) $(find "$root$CF" -name '.config.yml.*' | wc -l | tr -d ' ')" "same 0"
check "the job is not reloaded with a refused config" "$(calls 'launchctl b')" "0"

fresh; sed -i '' 's|service: http://127.0.0.1:8780|service: http://127.0.0.1:9999|' "$tmp/bin/cloudflared"; run install openloops.example.com; rc=$?
check "a config that does not send a name to the door is refused" "$rc $(grep -c 'does not send' "$tmp/out")" "1 1"
sed -i '' 's|service: http://127.0.0.1:9999|service: http://127.0.0.1:8780|' "$tmp/bin/cloudflared"

# ---- links --------------------------------------------------------------------------------------
fresh; mkdir -p "$root/home/.cloudflared"; echo cert > "$root/home/.cloudflared/cert.pem"; echo "root's secret" > "$tmp/secret"
echo "$TID us-east-3" > "$tmp/tunnels"; ln -s "$tmp/secret" "$root/home/.cloudflared/us-east-3.credentials"
run install openloops.example.com; rc=$?
check "staged credentials that are not this tunnel's (a link elsewhere) are refused, nothing copied" "$rc $([ -e "$root$CF/$TID.json" ] && echo copied)" "1 "
fresh; mkdir -p "$root/home/.cloudflared"; echo cert > "$root/home/.cloudflared/cert.pem"
echo "root's secret, $TID" > "$tmp/rootonly"; echo "$TID us-east-3" > "$tmp/tunnels"
ln "$tmp/rootonly" "$root/home/.cloudflared/us-east-3.credentials"; run install openloops.example.com; rc=$?
check "a hard link to a file the user cannot read gets nothing, even one naming the tunnel" \
    "$rc $([ -e "$root$CF/$TID.json" ] && echo copied)" "1 "
rm -f "$tmp/rootonly"
check "the staged file is read, not trusted by its name: the refusal says so" "$(grep -c "is not this tunnel's credentials" "$tmp/out")" "1"

fresh; run install openloops.example.com; echo outside > "$tmp/outside"; rm -f "$cfg"; ln -s "$tmp/outside" "$cfg"
run install openloops.example.com; rc=$?
check "a link at config.yml is replaced, its target untouched" "$rc $(cat "$tmp/outside") $([ -L "$cfg" ] && echo link || echo file)" "0 outside file"

fresh; mkdir -p "$root/home/.cloudflared"; echo cert > "$root/home/.cloudflared/cert.pem"; echo "$TID us-east-3" > "$tmp/tunnels"
run install openloops.example.com; rc=$?
check "a tunnel with no credentials anywhere is refused" "$rc $(grep -c 'has no credentials here' "$tmp/out")" "1 1"

fresh; echo "11111111-2222-3333-4444-555555555555 staging" > "$tmp/tunnels"; run install openloops.example.com; rc=$?
check "an existing tunnel of another name is not taken" "$rc $(calls 'tunnel create')" "0 1"

# ---- Verify -------------------------------------------------------------------------------------
fresh; FAKE_CF_CODE=502; run install openloops.example.com; rc=$?
check "a Cloudflare error page fails Verify" "$rc $(grep -c 'FAIL.*byte for byte' "$tmp/out")" "1 1"
check "a failed Verify keeps the login for the re-run" "$([ -e "$root/home/.cloudflared/cert.pem" ] && echo kept)" "kept"

fresh; export FAKE_CF_BODY="page of openloops.example.com, rewritten"; run install openloops.example.com; rc=$?
check "a page Cloudflare rewrote fails Verify" "$rc $(grep -c 'FAIL.*byte for byte' "$tmp/out")" "1 1"
unset FAKE_CF_BODY

fresh; FAKE_CF_CODE=502 FAKE_DOOR_CODE=502; run install openloops.example.com; rc=$?
check "two error pages that match do not pass Verify" "$rc $(grep -c 'FAIL.*byte for byte' "$tmp/out") $([ -e "$root/home/.cloudflared/cert.pem" ] && echo kept)" "1 1 kept"

fresh; FAKE_EMPTY=1; run install openloops.example.com; rc=$?
check "two empty pages do not pass Verify" "$rc $(grep -c 'FAIL.*byte for byte' "$tmp/out")" "1 1"

fresh; FAKE_NO_RAY=1; run install openloops.example.com; rc=$?
check "a page that did not come through Cloudflare (no cf-ray) does not pass Verify" "$rc $(grep -c 'FAIL.*byte for byte' "$tmp/out")" "1 1"

fresh; FAKE_DNS_LAG=3; run install openloops.example.com; rc=$?
check "Verify waits for a slow zone instead of failing (once for the records before, then 3 slow answers and the right one)" \
    "$rc $(calls 'dig A openloops.example.com @ns1.example.com.')" "0 5"

fresh; mkdir -p "$root/home/.cloudflared"; echo cert > "$root/home/.cloudflared/cert.pem"; run install openloops.example.com; rc=$?
check "a login that existed before the run is kept, with the step to delete it" \
    "$rc $([ -e "$root/home/.cloudflared/cert.pem" ] && echo kept) $(grep -c 'Last step, by hand: delete the account login' "$tmp/out")" "0 kept 1"

fresh; FAKE_CF_CODE=502; run install openloops.example.com; FAKE_CF_CODE=200; run install openloops.example.com; rc=$?
check "a login made by a run whose Verify failed is deleted by the later run that passes, with its record" \
    "$rc $(calls 'tunnel login') $([ -e "$root/home/.cloudflared/cert.pem" ] && echo kept) $([ -e "$root$CF/login" ] && echo record)" "0 1  "

fresh; FAKE_CF_CODE=502; run install openloops.example.com; echo "another login" > "$root/home/.cloudflared/cert.pem"
FAKE_CF_CODE=200; run install openloops.example.com; rc=$?
check "a login that has replaced the script's since is not the script's, and stays" "$rc $(cat "$root/home/.cloudflared/cert.pem")" "0 another login"

fresh; mkdir -p "$root/home/.cloudflared"; echo cert > "$root/home/.cloudflared/cert.pem"
FAKE_CF_CODE=502; run install openloops.example.com; FAKE_CF_CODE=200; run install openloops.example.com; rc=$?
check "a login from before any run stays through a failed run and the one that passes" \
    "$rc $([ -e "$root/home/.cloudflared/cert.pem" ] && echo kept) $([ -e "$root$CF/login" ] && echo record)" "0 kept "

fresh; run install openloops.example.com --keep-login; rc=$?
check "--keep-login keeps the account login, and says to delete it" \
    "$rc $([ -e "$root/home/.cloudflared/cert.pem" ] && echo kept) $(grep -c 'Last step, by hand: delete the account login' "$tmp/out")" "0 kept 1"

# ---- two names, the public name with --public-name ------------------------------------------------
fresh; run install us-east-3.example.com openloops.example.com --public-name; rc=$?
check "the public name with --public-name" "$rc $(marker)" "0 us-east-3 us-east-3.example.com openloops.example.com "
check "each name's record is pointed at the tunnel" "$(calls "route dns --overwrite-dns $TID us-east-3.example.com") $(calls "route dns --overwrite-dns $TID openloops.example.com")" "1 1"
check "the public name's address before is kept" "$(grep -c '^us-east-3.example.com A 203.0.113.7$' "$root$CF/dns-before")" "1"
check "launchd keeps cloudflared running: at boot, and again whenever it exits (no network at its start)" \
    "$(plutil -extract RunAtLoad raw "$plist") $(plutil -extract KeepAlive raw "$plist") $(plutil -extract ThrottleInterval raw "$plist")" "true true 10"
check "the config takes IPv4 or IPv6 as the network offers them, and names no address but loopback" \
    "$(grep -c '^edge-ip-version: auto$' "$cfg") $(grep -oE '[0-9]+(\.[0-9]+){3}' "$cfg" | sort -u | tr '\n' ' ')" "1 127.0.0.1 "
check "the catch-all stays last" "$(grep -E -- '^    - ' "$cfg" | tail -1)" "    - service: http_status:404"

fresh; run install example.com; rc=$?
check "a name that is the zone itself asks its own zone's name server" "$rc $([ "$(calls 'dig A example.com @ns1.example.com.')" -ge 1 ] && echo zone)" "0 zone"

fresh; run install openloops.example.com openloops.example.com; rc=$?
check "a name given twice is refused" "$rc $(grep -c 'given twice' "$tmp/out")" "1 1"

# ---- the job's reload ---------------------------------------------------------------------------
fresh; run install openloops.example.com; FAKE_STOPPING=45; : > "$FAKE_LOG"; run install openloops.example.com; rc=$?
check "the reload waits for an old job that drains for 45 s (ExitTimeOut 40)" "$rc $(calls 'launchctl bootstrap')" "0 1"

fresh; FAKE_BOOT_FAIL=2; run install openloops.example.com; rc=$?
check "a bootstrap that fails twice is tried again" "$rc $(calls 'launchctl bootstrap')" "0 3"

fresh; FAKE_BOOT_FAIL=3; run install openloops.example.com; rc=$?
check "a bootstrap that keeps failing says the tunnel is DOWN and how to start it" \
    "$rc $(grep -c 'The tunnel is DOWN' "$tmp/out") $(grep -c 'sudo launchctl bootstrap system /Library/LaunchDaemons/com.cbase.mac-tunnel.plist' "$tmp/out") $(calls 'route dns')" "1 1 1 0"

# ---- a first install stopped part way: its names come back from config.yml -----------------------------
fresh; FAKE_ROUTE_FAIL=app2.example.com; run install openloops.example.com app2.example.com
FAKE_ROUTE_FAIL=""; run install openloops.example.com; rc=$?
check "a re-run with one name keeps the other one of the stopped install" "$rc $(marker)" "0 us-east-3 openloops.example.com app2.example.com "

# ---- remove ------------------------------------------------------------------------------------
fresh; run install openloops.example.com; run remove; rc=$?
check "remove succeeds" "$rc" "0"
check "remove unloads the job and deletes the plist" "$([ -e "$tmp/loaded/com.cbase.mac-tunnel" ] && echo loaded) $([ -e "$plist" ] && echo left)" " "
check "remove turns tunnel mode off" "$([ -e "$root/etc/cbase-mac/tunnel" ] && echo on)" ""
check "remove deletes config.yml" "$([ -e "$cfg" ] && echo left)" ""
check "remove keeps the credentials" "$(cat "$root$CF/$TID.json" 2>/dev/null)" "{\"TunnelID\":\"$TID\"}"
check "remove prints each name's DNS now and before" \
    "$(grep -c 'now:    openloops.example.com A 104.16.1.1' "$tmp/out") $(grep -c 'before: openloops.example.com$' "$tmp/out")" "1 1"

check "remove says the job is unloaded, once it is" "$(grep -c '^unloaded$' "$tmp/out")" "1"
run remove; rc=$?
check "a second remove lists the DNS names again, and says the job was not loaded" \
    "$rc $(grep -c 'now:    openloops.example.com A 104.16.1.1' "$tmp/out") $(grep -c '^was not loaded$' "$tmp/out")" "0 1 1"
run install app2.example.com; rc=$?
check "an install after a remove does not bring the removed names back" "$rc $(marker)" "0 us-east-3 app2.example.com "

# The provider changed between the install and the remove: the record from before is the old house's address.
fresh; run install us-east-3.example.com --public-name; FAKE_HOUSE=198.51.100.77; run remove
check "remove says the house's address now, beside the record from before" \
    "$(grep -c 'before: us-east-3.example.com A 203.0.113.7$' "$tmp/out") $(grep -c "The house's address now: 198.51.100.77" "$tmp/out")" "1 1"

fresh; run install openloops.example.com; FAKE_BOOTOUT_FAIL=1; run remove; rc=$?
check "a job that will not unload: remove says so, not unloaded, and changes nothing" \
    "$rc $(grep -c 'STILL RUNNING' "$tmp/out") $(grep -c '^unloaded$' "$tmp/out") $([ -e "$plist" ] && echo plist) $(marker)" "1 1 0 plist us-east-3 openloops.example.com "

fresh; run install openloops.example.com; FAKE_STOPPING=45; run remove; rc=$?
check "remove waits for a job that drains for 45 s" "$rc $(grep -c '^unloaded$' "$tmp/out")" "0 1"

fresh; FAKE_READY=0; run install openloops.example.com; run remove
check "remove after a first install that stopped early names what it found in config.yml" "$(grep -c '^openloops.example.com$' "$tmp/out")" "1"

[ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"
