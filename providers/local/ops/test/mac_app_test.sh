#!/bin/bash
# mac_app_test.sh - mac_app.sh (a cbase app on the Mac server as a LaunchDaemon behind Caddy) run with --root in a
# scratch directory, against stub launchctl, caddy and curl that record their arguments. It runs as the user, and
# the stubs stand in for everything that would reach the live server, so it needs macOS for plutil alone.
#
# Covered: install writes every file with its mode, its owner (recorded under --root) and its contents, from the
# templates mac_app.plist, mac_app.caddy and mac_app.env; the plist passes plutil -lint; the snippet is validated
# with the main Caddyfile before it goes in; the job is bootstrapped and the health check asks the public URL; a
# second install changes nothing and calls no launchctl verb that acts; an env file that exists is never rewritten;
# upgrade swaps the binary by rename (a new inode, no temp file left) and calls kickstart -k, and fails when the
# health check does; remove takes out the plist, the snippet, the binary and the capped-logs line and keeps the
# data and the env file; a bad prefix, a bad name and a port another app's env file holds are refused before
# anything is written; a Caddyfile that does not import the sites (read as tunnel-only), and a snippet that fails validation, are
# refused; status prints the job's state, the log's last lines and the health check. With Caddy installed, the
# real caddy validates the main Caddyfile with the installed snippet (copies in the scratch directory, never the
# live config), and refuses a broken site file.
#
# Mutation checks: docs/mutation_checks.md, "The Mac app template".
# The stub bodies are written to files and expand when the stub runs, so they are single-quoted.
# shellcheck disable=SC2016
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
app="$here/mac_app.sh"

if [ "$(uname -s)" != Darwin ] || ! command -v plutil > /dev/null 2>&1; then
    echo "skip: mac_app_test.sh needs macOS (plutil, and the launchd plist it lints)"
    exit 0
fi

fails=0
asserts=0
check() {
    asserts=$((asserts + 1))
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
export FAKE_LOG="$tmp/calls.log" FAKE_DIR="$tmp"

stub() {
    printf '#!/bin/bash\n%s\n' "$2" > "$tmp/bin/$1"
    chmod +x "$tmp/bin/$1"
}
# launchctl: a job is loaded while $FAKE_DIR/loaded/<label> exists.
stub launchctl '
echo "launchctl $*" >> "$FAKE_LOG"
mkdir -p "$FAKE_DIR/loaded"
case "$1" in
    bootstrap) touch "$FAKE_DIR/loaded/$(basename "$3" .plist)" ;;
    bootout) rm -f "$FAKE_DIR/loaded/${2#system/}" ;;
    print) [ -e "$FAKE_DIR/loaded/${2#system/}" ] || exit 113
        printf "%s = {\n\tstate = running\n\tpid = 4242\n\tlast exit code = 0\n\truns = 1\n}\n" "$2" ;;
esac
exit 0'
# caddy: validate answers FAKE_CADDY_RC; anything else (a reload) fails, as nothing under --root may reach Caddy.
stub caddy 'echo "caddy $*" >> "$FAKE_LOG"; [ "$1" = validate ] && exit "${FAKE_CADDY_RC:-0}"; exit 1'
stub sleep ':'
# curl: the app on 127.0.0.1 answers FAKE_CURL_DIRECT_BODY with FAKE_CURL_DIRECT_CODE, the public name
# answers FAKE_CURL_BODY with FAKE_CURL_CODE (by default both the app's own /health: openloops serves
# "openloops ok", not cbase's "ok cbase ..."); into -o's file when given, the code for -w; exits FAKE_CURL_RC.
stub curl 'echo "curl $*" >> "$FAKE_LOG"
out="" w="" prev="" url=""
for a in "$@"; do
    [ "$prev" = -o ] && out=$a
    [ "$prev" = -w ] && w=1
    prev=$a
    url=$a
done
# Caddy answers the app only on a path a site serves: <a site'"'"'s prefix>/health under the public name (at 443 or
# at the tunnel'"'"'s door), or /health at the door for a name a host site serves; anything else is its 404.
h=""; for a in "$@"; do case "$a" in "Host: "*) h=${a#Host: } ;; esac; done
served() {
    case "$1" in */health) ;; *) return 1 ;; esac
    local pre=${1%/health}
    if [ -n "$2" ] && [ "$2" != "$FAKE_HOST" ]; then
        [ -z "$pre" ] && grep -qsF "http://$2:8780 {" "$FAKE_ROOT"/etc/cbase-mac/hosts/*.caddy
    else
        [ -n "$pre" ] && grep -qsF "handle_path $pre/* {" "$FAKE_ROOT"/etc/cbase-mac/sites/*.caddy
    fi
}
case "$url" in
    http://127.0.0.1:8780/*) body="${FAKE_CURL_DOOR_BODY-${FAKE_CURL_DIRECT_BODY-openloops ok}}" code="${FAKE_CURL_DOOR_CODE:-200}"
        served "${url#http://127.0.0.1:8780}" "$h" || { body="404 page not found" code=404; } ;;
    http://127.0.0.1:*) body="${FAKE_CURL_DIRECT_BODY-openloops ok}" code="${FAKE_CURL_DIRECT_CODE:-200}" ;;
    *) body="${FAKE_CURL_BODY-openloops ok}" code="${FAKE_CURL_CODE:-200}"
        # FAKE_CURL_502_FIRST=N: the first N public answers are 502 (Caddy before the snippet is loaded).
        if [ -n "${FAKE_CURL_502_FIRST:-}" ]; then
            k=$(($(cat "$FAKE_DIR/public_calls" 2>/dev/null || echo 0) + 1))
            echo "$k" > "$FAKE_DIR/public_calls"
            if [ "$k" -le "$FAKE_CURL_502_FIRST" ]; then body="bad gateway" code=502; fi
        fi
        p=${url#https://*/}; served "/$p" "" || { body="404 page not found" code=404; } ;;
esac
if [ -n "$out" ]; then printf "%s\n" "$body" > "$out"; else printf "%s\n" "$body"; fi
[ -z "$w" ] || printf "%s" "$code"
exit "${FAKE_CURL_RC:-0}"'

export MAC_APP_PATH="$tmp/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export MAC_APP_CADDY="$tmp/bin/caddy"
# Every launchctl the script runs must be the stub: a test that reached the real one would act on the live server.
if [ "$(PATH="$MAC_APP_PATH" command -v launchctl)" != "$tmp/bin/launchctl" ]; then
    echo "FAIL the stub launchctl is not first on MAC_APP_PATH; stopping before mac_app.sh runs"
    exit 1
fi

root="$tmp/root"
export FAKE_ROOT="$root" FAKE_HOST=us-east-3.example.test
me="$(id -un)"
grp="$(id -gn)"
host=us-east-3.example.test
real_caddy="${MAC_APP_TEST_CADDY:-/opt/homebrew/bin/caddy}"

# A server that mac_setup.sh --public-name has set up: the public-name Caddyfile and Caddy's plist, which names the
# host and HOME. fresh_door is the default setup, the tunnel-only Caddyfile and a plist with no public name.
fresh() {
    rm -rf "$root" "$tmp/loaded" "$FAKE_LOG"
    mkdir -p "$root/etc/cbase-mac" "$root/Library/LaunchDaemons" "$tmp/home"
    cp "$here/mac_Caddyfile_public" "$root/etc/cbase-mac/Caddyfile"
    sed -e "s|__USER__|$me|g" -e "s|__HOME__|$tmp/home|g" "$here/mac_caddy.plist" \
        > "$root/Library/LaunchDaemons/com.cbase.mac-caddy.plist"
    plutil -insert EnvironmentVariables.CBASE_MAC_DOMAIN -string "$host" "$root/Library/LaunchDaemons/com.cbase.mac-caddy.plist"
    touch "$FAKE_LOG"
    unset FAKE_CURL_RC FAKE_CADDY_RC FAKE_CURL_BODY FAKE_CURL_CODE FAKE_CURL_DIRECT_BODY FAKE_CURL_DIRECT_CODE
    unset FAKE_CURL_DOOR_BODY FAKE_CURL_DOOR_CODE
}
fresh_door() {
    fresh
    cp "$here/mac_Caddyfile" "$root/etc/cbase-mac/Caddyfile"
    plutil -remove EnvironmentVariables.CBASE_MAC_DOMAIN "$root/Library/LaunchDaemons/com.cbase.mac-caddy.plist"
}
run() { bash "$app" "$@" --root "$root" > "$tmp/out" 2>&1; echo $?; }
calls() { grep -c -e "$1" "$FAKE_LOG"; }
mode() { stat -f %Lp "$root$1" 2>/dev/null; }
owner() { awk -v p="$1" '$1 == p { print $2 }' "$root/.mac_app_owners" 2>/dev/null; }
exists() { [ -e "$root$1" ] && echo yes || echo no; }
out_has() { grep -qF -e "$1" "$tmp/out" && echo yes || echo no; }
env_val() { sed -n "s/^$1=//p" "$root/etc/cbase-mac/apps/openloops.env"; }
plist_val() { plutil -extract "$1" raw -o - "$root/Library/LaunchDaemons/com.cbase.app.openloops.plist" 2>/dev/null; }
# Every file under the root with its inode, mode and mtime: equal before and after means nothing was written.
snapshot() { find "$root" -exec stat -f '%i %Lp %Fm %N' {} + | sort; }
temps() { find "$root" -name '.*.mac_app.*' | wc -l | tr -d ' '; }

printf '#!/bin/sh\necho v1\n' > "$tmp/cbase-v1"
printf '#!/bin/sh\necho v2\n' > "$tmp/cbase-v2"
chmod 755 "$tmp/cbase-v1" "$tmp/cbase-v2"
install_openloops() { run install openloops --binary "$tmp/cbase-v1" --port 8642 --prefix /openloops --user "$me"; }

BIN=/usr/local/cbase/openloops/bin/cbase
DATA=/usr/local/cbase/openloops/data
ENVF=/etc/cbase-mac/apps/openloops.env
PLIST=/Library/LaunchDaemons/com.cbase.app.openloops.plist
SNIP=/etc/cbase-mac/sites/openloops.caddy
LOG=/var/log/cbase-mac/openloops.log

# ---- install ------------------------------------------------------------------
fresh
check "install succeeds" "$(install_openloops)" "0"
check "the binary is the one given" "$(cat "$root$BIN" 2>/dev/null)" "$(cat "$tmp/cbase-v1")"
check "the binary is 0755" "$(mode $BIN)" "755"
check "the binary is root's" "$(owner $BIN)" "root:wheel"
check "the binary's directory is 0755 and root's" "$(mode /usr/local/cbase/openloops/bin) $(owner /usr/local/cbase/openloops/bin)" "755 root:wheel"
check "the data directory is 0700" "$(mode $DATA)" "700"
check "the data directory is the serving user's" "$(owner $DATA)" "$me:$grp"
check "the env file is 0600" "$(mode $ENVF)" "600"
check "the env file is the serving user's" "$(owner $ENVF)" "$me:$grp"
check "the env file's public URL is the host and the prefix" "$(env_val CBASE_PUBLIC_URL)" "https://$host/openloops"
check "the env file listens on loopback at the port" "$(env_val CBASE_LISTEN)" "127.0.0.1:8642"
check "the env file's database is in the data directory" "$(env_val CBASE_DB)" "$DATA/openloops.sqlite"
check "the env file trusts the proxy on loopback" "$(env_val CBASE_TRUSTED_PROXIES)" "127.0.0.1"
check "the env file's secret is 64 hex digits" "$(env_val CBASE_JWT_SECRET | grep -cE '^[0-9a-f]{64}$')" "1"
check "the output names every key of the env file" \
    "$(for k in CBASE_PUBLIC_URL CBASE_LISTEN CBASE_DB CBASE_TRUSTED_PROXIES CBASE_JWT_SECRET; do out_has "  $k="; done | sort -u)" "yes"
check "the output never shows the secret" "$(out_has "$(env_val CBASE_JWT_SECRET)")" "no"
check "the plist is 0644 and root's" "$(mode $PLIST) $(owner $PLIST)" "644 root:wheel"
check "the plist passes plutil -lint" "$(plutil -lint "$root$PLIST" > /dev/null 2>&1 && echo yes)" "yes"
check "the plist's label" "$(plist_val Label)" "com.cbase.app.openloops"
check "the plist runs as the serving user" "$(plist_val UserName) $(plist_val GroupName)" "$me $grp"
check "the plist runs the binary's serve" "$(plist_val ProgramArguments.0) $(plist_val ProgramArguments.1)" "$BIN serve"
check "the plist names the env file" "$(plist_val EnvironmentVariables.CBASE_ENV_FILE)" "$ENVF"
check "the plist works in the data directory" "$(plist_val WorkingDirectory)" "$DATA"
check "the plist's umask is 077" "$(plist_val Umask)" "63"
check "the plist starts at boot and restarts" "$(plist_val RunAtLoad) $(plist_val KeepAlive) $(plist_val ThrottleInterval)" "true true 10"
# The fd ceiling is cbase.service's LimitNOFILE, room for serve's default CBASE_MAX_CONNS+64, and the soft limit is
# serve's own to raise (ingress_process.c): a plist soft limit would only be a second number to keep in step.
nofile="$(sed -n 's/^LimitNOFILE=//p' "$here/cbase.service")"
conns="$(sed -n 's/.*num("CBASE_MAX_CONNS", \([0-9]*\),.*/\1/p' "$here/../../../core/src/config.c")"
check "the plist's fd ceiling is cbase.service's LimitNOFILE" "$(plist_val HardResourceLimits.NumberOfFiles)" "$nofile"
check "the fd ceiling leaves room for the default CBASE_MAX_CONNS+64" "$([ -n "$conns" ] && [ "$nofile" -ge $((conns + 64)) ] && echo yes)" "yes"
check "the plist leaves the soft fd limit to serve" "$(plist_val SoftResourceLimits.NumberOfFiles || echo none)" "none"
check "the plist logs to the app's log" "$(plist_val StandardOutPath) $(plist_val StandardErrorPath)" "$LOG $LOG"
check "the log exists, 0600, the serving user's" "$(mode $LOG) $(owner $LOG)" "600 $me:$grp"
check "the watchdog caps the log" "$(grep -cxF $LOG "$root/etc/cbase-mac/capped-logs")" "1"
check "the snippet is 0644 and root's" "$(mode $SNIP) $(owner $SNIP)" "644 root:wheel"
check "the snippet strips the prefix" "$(grep -c '^handle_path /openloops/\* {$' "$root$SNIP")" "1"
check "the snippet hands the two well-known paths over unchanged" \
    "$(grep -c '^@cbase_app_openloops_well_known path /.well-known/oauth-protected-resource/openloops/\* /.well-known/oauth-authorization-server/openloops$' "$root$SNIP")" "1"
check "the snippet proxies to the port, both times" "$(grep -c 'reverse_proxy 127.0.0.1:8642 {' "$root$SNIP")" "2"
check "no placeholder is left in any file" "$(grep -rl '__[A-Z_]*__' "$root" | wc -l | tr -d ' ')" "0"
check "caddy validates before the snippet goes in" "$(calls '^caddy validate --config .* --adapter caddyfile$')" "1"
check "Caddy is not reloaded under --root" "$(calls '^caddy reload') $(out_has 'skipped under --root: caddy reload')" "0 yes"
check "the job is bootstrapped" "$(calls "^launchctl bootstrap system $root$PLIST\$")" "1"
check "the health check asks the public URL" "$(calls "^curl .*https://$host/openloops/health\$")" "1"
check "no temp file is left" "$(temps)" "0"

# ---- the second install --------------------------------------------------------
before="$(snapshot)"
: > "$FAKE_LOG"
check "a second install succeeds" "$(install_openloops)" "0"
check "a second install writes nothing" "$(snapshot)" "$before"
check "a second install neither loads, unloads nor restarts the job" "$(calls '^launchctl \(bootstrap\|bootout\|kickstart\|enable\)')" "0"

# ---- the env file is never rewritten -------------------------------------------
printf 'CBASE_LISTEN=127.0.0.1:8642\nCBASE_PUBLIC_URL=https://%s/openloops\nMINE=kept\n' "$host" > "$root$ENVF"
chmod 644 "$root$ENVF"
want="$(cat "$root$ENVF")"
check "install over an edited env file succeeds" "$(install_openloops)" "0"
check "the edited env file is kept as it was" "$(cat "$root$ENVF")" "$want"
check "the env file's mode is put back to 0600" "$(mode $ENVF)" "600"
check "a port that differs from the env file's is refused" \
    "$(run install openloops --binary "$tmp/cbase-v1" --port 9000 --prefix /openloops --user "$me")" "1"

# ---- upgrade -------------------------------------------------------------------
inode_before="$(stat -f %i "$root$BIN")"
plist_before="$(stat -f '%i %Fm' "$root$PLIST")"
: > "$FAKE_LOG"
check "upgrade succeeds" "$(run upgrade openloops --binary "$tmp/cbase-v2")" "0"
check "upgrade puts the new binary in" "$(cat "$root$BIN")" "$(cat "$tmp/cbase-v2")"
check "upgrade renames a new file in (a new inode)" "$([ "$(stat -f %i "$root$BIN")" != "$inode_before" ] && echo yes)" "yes"
check "upgrade keeps the binary 0755" "$(mode $BIN)" "755"
check "upgrade leaves no temp file" "$(temps)" "0"
check "upgrade restarts the job with kickstart -k" "$(calls '^launchctl kickstart -k system/com.cbase.app.openloops$')" "1"
check "upgrade checks the health" "$(calls "^curl .*https://$host/openloops/health\$")" "1"
check "upgrade leaves the plist alone" "$(stat -f '%i %Fm' "$root$PLIST")" "$plist_before"
export FAKE_CURL_RC=22
check "upgrade fails when the health check does" "$(run upgrade openloops --binary "$tmp/cbase-v1")" "1"
unset FAKE_CURL_RC
# The public name's placeholder (a Caddyfile from before the 404) answers 200 to a path no app serves:
# a 200 that is not what the app itself answers on 127.0.0.1 is no health.
export FAKE_CURL_BODY="$host is up"
check "upgrade fails when the public 200 is not the app's own answer" \
    "$(run upgrade openloops --binary "$tmp/cbase-v1") $(out_has 'is not the app') $(out_has "public 200 \"$host is up")" "1 yes yes"
check "status reports a public 200 that is not the app's own answer" "$(run status openloops) $(out_has 'is not the app')" "1 yes"
unset FAKE_CURL_BODY
# Caddy not routing yet (the snippet's reload, the app's start): a 502 through the public name is no health.
export FAKE_CURL_CODE=502
check "upgrade fails on a public 502, naming it" "$(run upgrade openloops --binary "$tmp/cbase-v1") $(out_has 'public 502')" "1 yes"
unset FAKE_CURL_CODE
# A public 502 for the first two seconds (the reload, the app's start), then the app: health, once asked again.
rm -f "$tmp/public_calls"
export FAKE_CURL_502_FIRST=2
check "upgrade waits out a public 502 at the start" "$(run upgrade openloops --binary "$tmp/cbase-v1") $(cat "$tmp/public_calls")" "0 3"
unset FAKE_CURL_502_FIRST
# An app that serves its own /health (openloops: "openloops ok", no "ok cbase"): the same answer both ways is health.
check "an app with its own /health body is healthy" "$(run upgrade openloops --binary "$tmp/cbase-v1")" "0"
check "upgrade of an app that is not installed is refused, saying so" \
    "$(run upgrade nosuch --binary "$tmp/cbase-v1") $(out_has 'nosuch is not installed')" "1 yes"

# ---- status --------------------------------------------------------------------
echo "serve: listening on 127.0.0.1:8642" >> "$root$LOG"
check "status succeeds" "$(run status openloops)" "0"
check "status prints the job's state" "$(out_has 'state = running')" "yes"
check "status prints the log's last lines" "$(out_has 'serve: listening on 127.0.0.1:8642')" "yes"
check "status prints the health check" "$(out_has "https://$host/openloops/health: ok")" "yes"

# ---- refusals ------------------------------------------------------------------
n=0
for p in /a/ a /a//b /a/./b /a/.. "/a b" /a%2Fb / /a:b; do
    n=$((n + 1))
    check "the prefix [$p] is refused" "$(run install "bad$n" --binary "$tmp/cbase-v1" --port $((8710 + n)) --prefix "$p" --user "$me")" "1"
done
check "a refused prefix writes no env file" "$(find "$root/etc/cbase-mac/apps" -name 'bad*' | wc -l | tr -d ' ')" "0"
check "the prefix /a/b-c_d.e~f is taken" "$(run install other --binary "$tmp/cbase-v1" --port 8700 --prefix /a/b-c_d.e~f --user "$me")" "0"
run remove other > /dev/null
check "a bad name is refused, saying what a name is" \
    "$(run install 'Bad/name' --binary "$tmp/cbase-v1" --port 8701 --user "$me") $(out_has "is not a lowercase letter")" "1 yes"
check "a port another app's env file holds is refused" "$(run install second --binary "$tmp/cbase-v1" --port 8642 --user "$me")" "1"
check "the refusal names the app that holds the port" "$(out_has "openloops.env")" "yes"
check "a refused port writes no env file" "$(exists /etc/cbase-mac/apps/second.env)" "no"
check "a prefix another app serves under is refused" "$(run install second --binary "$tmp/cbase-v1" --port 8706 --prefix /openloops --user "$me")" "1"
export FAKE_CADDY_RC=1
check "a snippet that fails validation is refused" "$(run install third --binary "$tmp/cbase-v1" --port 8702 --user "$me")" "1"
check "a refused snippet is not installed" "$(exists /etc/cbase-mac/sites/third.caddy)" "no"
unset FAKE_CADDY_RC
run remove third > /dev/null
cp "$root/etc/cbase-mac/Caddyfile" "$tmp/Caddyfile.kept"
grep -v 'import /etc/cbase-mac/sites/' "$tmp/Caddyfile.kept" > "$root/etc/cbase-mac/Caddyfile"
# A Caddyfile with no sites import is read as the tunnel-only form: an install with no --host is refused.
check "a Caddyfile that does not import the sites is refused, saying to pass --host" \
    "$(run install fourth --binary "$tmp/cbase-v1" --port 8703 --user "$me") $(out_has 'pass --host NAME')" "1 yes"
cp "$tmp/Caddyfile.kept" "$root/etc/cbase-mac/Caddyfile"
run remove fourth > /dev/null

# ---- the real caddy ------------------------------------------------------------
if [ -x "$real_caddy" ]; then
    # mac_app.sh gets the real caddy through a wrapper that passes on validate alone, so even a broken script cannot
    # reload, stop or start the live Caddy from here.
    printf '#!/bin/bash\n[ "$1" = validate ] || { echo "caddy $1: refused by the test"; exit 1; }\nexec %q "$@"\n' "$real_caddy" \
        > "$tmp/caddy-validate"
    chmod +x "$tmp/caddy-validate"
    # The main Caddyfile with its import pointed at the scratch sites directory (a copy: the live one is never read).
    sed "s|import /etc/cbase-mac/sites/|import $root/etc/cbase-mac/sites/|" "$root/etc/cbase-mac/Caddyfile" > "$tmp/Caddyfile.check"
    check "caddy validates the main Caddyfile with the snippet" \
        "$(HOME="$tmp/home" CBASE_MAC_DOMAIN=$host "$real_caddy" validate --config "$tmp/Caddyfile.check" --adapter caddyfile 2>&1 | tail -1)" "Valid configuration"
    check "install validates with the real caddy" \
        "$(MAC_APP_CADDY="$tmp/caddy-validate" run install fifth --binary "$tmp/cbase-v1" --port 8704 --user "$me")" "0"
    run remove fifth > /dev/null
    echo "not_a_directive /broken" > "$root/etc/cbase-mac/sites/broken.caddy"
    check "the real caddy refuses a broken site file, and install with it" \
        "$(MAC_APP_CADDY="$tmp/caddy-validate" run install sixth --binary "$tmp/cbase-v1" --port 8705 --user "$me")" "1"
    rm -f "$root/etc/cbase-mac/sites/broken.caddy"
    run remove sixth > /dev/null
else
    echo "skip: $real_caddy is not installed, so the real caddy validate checks did not run"
fi

# ---- remove --------------------------------------------------------------------
: > "$FAKE_LOG"
check "remove succeeds" "$(run remove openloops)" "0"
check "remove unloads the job" "$(calls '^launchctl bootout system/com.cbase.app.openloops$')" "1"
check "remove deletes the plist" "$(exists $PLIST)" "no"
check "remove deletes the snippet" "$(exists $SNIP)" "no"
check "remove deletes the binary" "$(exists $BIN)" "no"
check "remove drops the capped-logs line" "$(grep -cxF $LOG "$root/etc/cbase-mac/capped-logs")" "0"
check "remove keeps the data directory" "$(exists $DATA)" "yes"
check "remove keeps the env file" "$(exists $ENVF)" "yes"
check "remove says where the data and the env file are" "$(out_has "Kept: the data in $DATA, the env file $ENVF")" "yes"
: > "$FAKE_LOG"
check "a second remove succeeds" "$(run remove openloops)" "0"
check "a second remove calls no launchctl verb that acts" "$(calls '^launchctl \(bootstrap\|bootout\|kickstart\)')" "0"

# ---- an app at its own name (--host) ----------------------------------------------------
apphost=openloops.example.test
HSNIP=/etc/cbase-mac/hosts/openloops.caddy
host_install() { run install openloops --binary "$tmp/cbase-v1" --port 8642 --prefix /openloops --host "$apphost" --user "$me"; }
fresh
check "install --host succeeds" "$(host_install)" "0"
check "the host site is on the tunnel's door at the app's name" "$(grep -cxF "http://$apphost:8780 {" "$root$HSNIP")" "1"
check "the host site proxies to the app's port" "$(grep -c 'reverse_proxy 127.0.0.1:8642 {' "$root$HSNIP")" "1"
check "the host site is 0644 and root's" "$(mode $HSNIP) $(owner $HSNIP)" "644 root:wheel"
check "no placeholder is left in the host site" "$(grep -c '__[A-Z_]*__' "$root$HSNIP")" "0"
check "a new env file's issuer is the app's name" "$(env_val CBASE_PUBLIC_URL)" "https://$apphost"
check "a new env file allows both origins, the app's name's and the public name's" "$(env_val CBASE_ALLOWED_ORIGINS)" "https://$apphost,https://$host"
check "a new env file at the app's name needs no phase" "$(out_has 'WARN: phase')" "no"
check "the prefix site under the public name is still written" "$(exists $SNIP)" "yes"
check "the host site is validated with the Caddyfile" "$(calls '^caddy validate')" "1"
check "the door's health is asked with the app's name" "$(calls "^curl .*-H Host: $apphost http://127.0.0.1:8780/health\$")" "1"
check "install --host reports the door's health" "$(out_has "$apphost (the tunnel's door, http://127.0.0.1:8780/health): ok, openloops ok")" "yes"
check "an install without --host keeps the host site" "$(install_openloops) $(exists $HSNIP)" "0 yes"
check "with the issuer at the app's name, the prefix site keeps its prefix" "$(grep -c 'handle_path /openloops/\*' "$root$SNIP")" "1"

export FAKE_CURL_DOOR_BODY="example.test is up"
check "a door that does not answer with the app fails install" "$(host_install) $(out_has 'is the host site loaded?')" "1 yes"
unset FAKE_CURL_DOOR_BODY

# ---- after the issuer moves to the app's own name ------------------------------------------
fresh; host_install > /dev/null
sed -i '' "s|^CBASE_PUBLIC_URL=.*|CBASE_PUBLIC_URL=https://$apphost|" "$root$ENVF"
: > "$FAKE_LOG"
check "upgrade after the issuer moved succeeds" "$(run upgrade openloops --binary "$tmp/cbase-v2")" "0"
check "upgrade of an app with a host site asks its own name at the door" "$(calls "^curl .*-H Host: $apphost http://127.0.0.1:8780/health\$")" "1"
check "upgrade of an app with a host site does not ask the public name or its prefix" "$(calls "openloops/health\$") $(calls 'resolve ')" "0 0"
check "status after the issuer moved succeeds, asking the app's own name" "$(run status openloops) $(out_has "$apphost (the tunnel's door, http://127.0.0.1:8780/health): ok")" "0 yes"
check "install after the issuer moved keeps the site's prefix" "$(host_install) $(grep -c 'handle_path /openloops/\*' "$root$SNIP")" "0 1"
run install olx --binary "$tmp/cbase-v1" --port 8720 --prefix /custom --host olx.example.test --user "$me" > /dev/null
sed -i '' "s|^CBASE_PUBLIC_URL=.*|CBASE_PUBLIC_URL=https://olx.example.test|" "$root/etc/cbase-mac/apps/olx.env"
check "an install without --prefix after the issuer moved keeps the site's own prefix, not the default" \
    "$(run install olx --binary "$tmp/cbase-v1" --host olx.example.test --user "$me") $(grep -c 'handle_path /custom/\*' "$root/etc/cbase-mac/sites/olx.caddy")" "0 1"
run remove olx > /dev/null
check "another app at the moved app's prefix is refused, by its site" \
    "$(run install second --binary "$tmp/cbase-v1" --port 8706 --prefix /openloops --user "$me") $(out_has "sites/openloops.caddy serves under it")" "1 yes"

# ---- tunnel mode: Caddy asked through the door, not 443 -------------------------------------
run install plain --binary "$tmp/cbase-v1" --port 8730 --user "$me" > /dev/null
printf 'us-east-3\n%s\n' "$apphost" > "$root/etc/cbase-mac/tunnel"
: > "$FAKE_LOG"
check "status in tunnel mode succeeds" "$(run status plain)" "0"
check "in tunnel mode an app with no host site is asked at the door with the public name" "$(calls "^curl .*-H Host: $host http://127.0.0.1:8780/plain/health\$")" "1"
check "in tunnel mode 443 is not asked" "$(calls 'resolve ')" "0"
check "in tunnel mode the health line names the door" "$(out_has "(the tunnel's door, Host $host): ok")" "yes"
run remove plain > /dev/null

# ---- Caddy is always reloaded ---------------------------------------------------------------
check "an install that changes nothing still reloads Caddy" "$(host_install) $(out_has 'skipped under --root: caddy reload')" "0 yes"

# ---- remove takes the app's name out of the tunnel names ----------------------------------------
check "remove of an app at its own name succeeds" "$(run remove openloops)" "0"
check "remove takes its name out of the tunnel file, keeping the tunnel's name" "$(tr '\n' ' ' < "$root/etc/cbase-mac/tunnel")" "us-east-3 "
check "remove of the tunnel's last name says to remove the tunnel, not an install with no names" \
    "$(out_has "$apphost left the watchdog's tunnel names") $(out_has "mac_tunnel.sh remove") $(out_has "--replace")" "yes yes no"
host_install > /dev/null; printf 'us-east-3\nother.example.test\n%s\n' "$apphost" > "$root/etc/cbase-mac/tunnel"
check "remove with other names left says the install that keeps them" \
    "$(run remove openloops) $(out_has "mac_tunnel.sh install other.example.test --replace")" "0 yes"

fresh; install_openloops > /dev/null
check "install --host over an env file that exists does not rewrite it" "$(host_install) $(env_val CBASE_PUBLIC_URL)" "0 https://$host/openloops"
check "and says phase 1, both origins allowed now" "$(out_has "WARN: phase 1") $(out_has "CBASE_ALLOWED_ORIGINS=https://$apphost,https://$host")" "yes yes"
check "and phase 2, the issuer once the name answers from outside" "$(out_has "WARN: phase 2, once https://$apphost answers from outside") $(out_has "CBASE_PUBLIC_URL=https://$apphost")" "yes yes"
printf 'CBASE_ALLOWED_ORIGINS=https://%s,https://%s\n' "$apphost" "$host" >> "$root$ENVF"
check "with phase 1 done, only phase 2 is said" "$(host_install) $(out_has 'WARN: phase 1') $(out_has 'WARN: phase 2')" "0 no yes"
check "and still writes the host site" "$(exists $HSNIP)" "yes"

fresh
check "a --host that is not a lowercase hostname is refused" "$(run install openloops --binary "$tmp/cbase-v1" --port 8642 --host 'Bad_Name' --user "$me") $(exists $HSNIP)" "1 no"
check "a --host that is the public name is refused" "$(run install openloops --binary "$tmp/cbase-v1" --port 8642 --host "$host" --user "$me") $(out_has 'is the public name itself')" "1 yes"
grep -v 'import /etc/cbase-mac/hosts/' "$here/mac_Caddyfile_public" > "$root/etc/cbase-mac/Caddyfile"
check "a Caddyfile that does not import the hosts refuses --host" "$(host_install) $(out_has 'does not import /etc/cbase-mac/hosts/*.caddy')" "1 yes"

fresh; host_install > /dev/null
check "another app at the same name is refused" \
    "$(run install other --binary "$tmp/cbase-v1" --port 8700 --host "$apphost" --user "$me") $(out_has "the name $apphost is taken")" "1 yes"
check "remove deletes the host site" "$(run remove openloops) $(exists $HSNIP)" "0 no"

# ---- the tunnel-only Caddyfile (mac_setup.sh's default): the app is asked by its own name, and no other ----------------
fresh_door
check "an install with no --host is refused: this Caddyfile serves apps at their own names only" \
    "$(install_openloops) $(out_has 'serves apps at their own names only') $(exists $SNIP) $(exists $HSNIP)" "1 yes no no"
check "install --host succeeds with no public name" "$(host_install)" "0"
check "no prefix site is written" "$(exists $SNIP) $(exists /etc/cbase-mac/sites)" "no no"
check "the host site is written" "$(exists $HSNIP)" "yes"
check "the host site is validated" "$(calls '^caddy validate')" "1"
check "a new env file's issuer is the app's name" "$(env_val CBASE_PUBLIC_URL)" "https://$apphost"
check "a new env file allows the app's origin alone" "$(env_val CBASE_ALLOWED_ORIGINS)" "https://$apphost"
check "the health is the app's own name at the door" "$(out_has "$apphost (the tunnel's door, http://127.0.0.1:8780/health): ok, openloops ok")" "yes"
check "no health is asked of a public name or on 443" "$(calls 'resolve ') $(calls 'https://')" "0 0"
: > "$FAKE_LOG"
check "upgrade asks its own name at the door" "$(run upgrade openloops --binary "$tmp/cbase-v2") $(calls "^curl .*-H Host: $apphost http://127.0.0.1:8780/health\$")" "0 1"
check "upgrade asks no public name and no prefix" "$(calls 'resolve ') $(calls 'https://') $(calls 'openloops/health')" "0 0 0"
check "status asks its own name at the door" "$(run status openloops) $(out_has "$apphost (the tunnel's door, http://127.0.0.1:8780/health): ok")" "0 yes"
check "an upgrade fails when the app's own name does not answer as the app" "$(FAKE_CURL_DOOR_BODY='x is up' run upgrade openloops --binary "$tmp/cbase-v2") $(out_has 'is the host site loaded?')" "1 yes"
check "remove succeeds" "$(run remove openloops) $(exists $HSNIP)" "0 no"

echo "$asserts assertions, $fails failed"
[ "$fails" -eq 0 ]
