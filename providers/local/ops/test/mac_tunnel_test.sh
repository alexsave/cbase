#!/bin/bash
# mac_tunnel_test.sh - mac_tunnel.sh (names through a Cloudflare Tunnel) run with --root in a scratch directory,
# against stub cloudflared, launchctl, curl and dig that record their arguments and keep a fake public DNS. It runs
# as the user, and the stubs stand in for everything that would reach the live server or Cloudflare; it needs macOS
# for plutil.
#
# Covered: refusals before anything is written (no tunnel door, a name the door does not serve, the server's own
# public name without --public-name, a bad name, a site that still names the visitor by {remote_host}, a --name other
# than the installed tunnel's); a first install: the login once, the tunnel named for the server, its credentials
# copied from the user's file into root's directory (the user's, 0400, in root's 0755) and the user's copy removed, the config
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
# Mutation checks: docs/mutation_checks.md, "The Mac tunnel".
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
    "tunnel create --credentials-file "*) mkdir -p "$(dirname "$4")"; echo "{creds}" > "$4"; echo "$FAKE_TID $5" >> "$FAKE_DIR/tunnels"
        echo "Tunnel credentials written to $4."; echo "Created tunnel $5 with id $FAKE_TID" ;;
    *"ingress validate") exit "${FAKE_VALIDATE_RC:-0}" ;;
    *"ingress rule "*) grep -q "service: http://127.0.0.1:8780" "$3" && printf "Matched rule #0\n\thostname: x\n\tservice: http://127.0.0.1:8780\n" ;;
    "tunnel route dns "*)
        echo "route sees the tunnel file: $([ -e "$FAKE_ROOT/etc/cbase-mac/tunnel" ] && echo yes || echo no)" >> "$FAKE_LOG"
        case " ${FAKE_ROUTE_FAIL:-} " in *" $6 "*) exit 1 ;; esac
        mkdir -p "$FAKE_DIR/dns"; echo 104.16.1.1 > "$FAKE_DIR/dns/$6" ;;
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
# through Cloudflare a name answers FAKE_CF_CODE (200) with FAKE_CF_BODY when set, else the door's page; -f fails on
# a code of 400 or more, as the real one does; /ready answers while FAKE_READY is 1.
stub curl '
echo "curl $*" >> "$FAKE_LOG"
all="$*"; h=""; f=0
for a in "$@"; do case "$a" in "Host: "*) h=${a#Host: } ;; -f*) f=1 ;; esac; done
case "$all" in
    *127.0.0.1:8780*)
        case " ${FAKE_DOOR_404:-} " in *" $h "*) code=404 ;; *) code=200 ;; esac
        case "$all" in *"-w "*) printf "%s" "$code" ;; *) printf "page of %s\n" "$h" ;; esac ;;
    *20241/ready*) [ "${FAKE_READY:-1}" = 1 ] ;;
    *checkip.amazonaws.com*) echo 203.0.113.7 ;;
    *"--compressed https://"*) n=${all##*https://}; n=${n%%/*}; code=${FAKE_CF_CODE:-200}
        [ "$f" = 1 ] && [ "$code" -ge 400 ] && exit 22
        printf "%s\n" "${FAKE_CF_BODY:-page of $n}" ;;
esac'
# dig: the fake public DNS: $FAKE_DIR/dns/<name> holds a name's A answer; no CNAME, no AAAA.
stub dig '
n=""; t=A
for a in "$@"; do case "$a" in +*|@*) ;; CNAME|A|AAAA) t=$a ;; *) n=$a ;; esac; done
[ "$t" = A ] && cat "$FAKE_DIR/dns/$n" 2>/dev/null
exit 0'
stub sleep ':'

root="$tmp/root"
export MAC_TUNNEL_PATH="$tmp/bin:/usr/bin:/bin:/usr/sbin:/sbin" MAC_TUNNEL_CLOUDFLARED="$tmp/bin/cloudflared" FAKE_ROOT="$root"
me=$(id -un)
mygroup=$(id -gn)
CF=/etc/cbase-mac/cloudflared

fresh() {
    rm -rf "$root" "$tmp/loaded" "$tmp/tunnels" "$tmp/dns" "$FAKE_LOG"
    mkdir -p "$root/etc/cbase-mac/sites" "$root/home" "$tmp/dns"
    echo us-east-3.example.com > "$root/etc/cbase-mac/domain"
    echo 203.0.113.7 > "$tmp/dns/us-east-3.example.com"
    sed 's|import /etc/cbase-mac/sites/\*\.caddy|import '"$tmp"'/sites/*.caddy|' "$here/mac_Caddyfile" > "$root/etc/cbase-mac/Caddyfile"
    sed -e 's|__NAME__|openloops|g' -e 's|__PREFIX__|/openloops|g' -e 's|__PORT__|8642|g' "$here/mac_app.caddy" \
        > "$root/etc/cbase-mac/sites/openloops.caddy"
    touch "$FAKE_LOG"
    export FAKE_DOOR_404="" FAKE_VALIDATE_RC=0 FAKE_READY=1 FAKE_ROUTE_FAIL="" FAKE_CF_CODE=200
    unset FAKE_CF_BODY
}
run() { bash "$tun" "$@" --root "$root" > "$tmp/out" 2>&1; }
calls() { grep -c -e "$1" "$FAKE_LOG"; }
line_of() { grep -n -e "$1" "$FAKE_LOG" | head -1 | cut -d: -f1; }
owner_of() { awk -v p="$1" '$3 == p { o = $1 " " $2 } END { print o }' "$root/.mac_tunnel_owners"; }
marker() { tr '\n' ' ' < "$root/etc/cbase-mac/tunnel" 2>/dev/null; }
written() { [ -e "$root$CF" ] && echo written; }

# ---- refusals before anything is written --------------------------------------------------
fresh; grep -v ':8780' "$root/etc/cbase-mac/Caddyfile" > "$tmp/cf"; cp "$tmp/cf" "$root/etc/cbase-mac/Caddyfile"
run install openloops.example.com; rc=$?
check "a Caddyfile without the tunnel's door is refused" "$rc $(grep -c 'has no tunnel door' "$tmp/out")" "1 1"
check "a refused install writes nothing" "$(written)" ""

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
check "the credentials are copied into root's directory, named for the tunnel" "$(cat "$root$CF/$TID.json" 2>/dev/null)" "{creds}"
check "the credentials are the serving user's alone to read" "$(owner_of "$CF/$TID.json") $(stat -f %Lp "$root$CF/$TID.json")" "$me:$mygroup 400 400"
check "the directory is root's, so the user cannot replace the credentials or link in their place" "$(owner_of "$CF")" "root:wheel 755"
check "the config and the records before hold no secret: root's, readable" "$(owner_of "$CF/dns-before") $(stat -f %Lp "$cfg")" "root:wheel 644 644"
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
check "Verify compares the page through Cloudflare with the door's" "$(calls 'curl -fsS -m 20 --compressed https://openloops.example.com/')" "1"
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
check "credentials that are a link are refused, nothing copied" "$rc $([ -e "$root$CF/$TID.json" ] && echo copied)" "1 "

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

fresh; run install openloops.example.com --keep-login; rc=$?
check "--keep-login keeps the account login, and says to delete it" \
    "$rc $([ -e "$root/home/.cloudflared/cert.pem" ] && echo kept) $(grep -c 'Last step, by hand: delete the account login' "$tmp/out")" "0 kept 1"

# ---- two names, the public name with --public-name ------------------------------------------------
fresh; run install us-east-3.example.com openloops.example.com --public-name; rc=$?
check "the public name with --public-name" "$rc $(marker)" "0 us-east-3 us-east-3.example.com openloops.example.com "
check "each name's record is pointed at the tunnel" "$(calls "route dns --overwrite-dns $TID us-east-3.example.com") $(calls "route dns --overwrite-dns $TID openloops.example.com")" "1 1"
check "the public name's address before is kept" "$(grep -c '^us-east-3.example.com A 203.0.113.7$' "$root$CF/dns-before")" "1"
check "the catch-all stays last" "$(grep -E -- '^    - ' "$cfg" | tail -1)" "    - service: http_status:404"

fresh; run install openloops.example.com openloops.example.com; rc=$?
check "a name given twice is refused" "$rc $(grep -c 'given twice' "$tmp/out")" "1 1"

# ---- remove ------------------------------------------------------------------------------------
fresh; run install openloops.example.com; run remove; rc=$?
check "remove succeeds" "$rc" "0"
check "remove unloads the job and deletes the plist" "$([ -e "$tmp/loaded/com.cbase.mac-tunnel" ] && echo loaded) $([ -e "$plist" ] && echo left)" " "
check "remove turns tunnel mode off" "$([ -e "$root/etc/cbase-mac/tunnel" ] && echo on)" ""
check "remove keeps the credentials" "$(cat "$root$CF/$TID.json" 2>/dev/null)" "{creds}"
check "remove prints each name's DNS now and before" \
    "$(grep -c 'now:    openloops.example.com A 104.16.1.1' "$tmp/out") $(grep -c 'before: openloops.example.com$' "$tmp/out")" "1 1"

[ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"
