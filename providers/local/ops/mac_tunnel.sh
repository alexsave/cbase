#!/bin/bash
# mac_tunnel.sh - names served by the Mac server through a Cloudflare Tunnel (MAC_RUNBOOK.md "The Cloudflare Tunnel"):
# cloudflared, a LaunchDaemon, keeps outbound connections open to Cloudflare, and visitors' requests come down them
# to Caddy's tunnel door on 127.0.0.1:8780, so the router forwards nothing.
#
#   sudo providers/local/ops/mac_tunnel.sh install <name> [<name>...] [--name <tunnel name>] [--user $SUDO_USER]
#        [--public-name] [--replace] [--keep-login]
#   sudo providers/local/ops/mac_tunnel.sh status
#   sudo providers/local/ops/mac_tunnel.sh remove
#
# install, safe to re-run after any failure, in this order, so DNS moves only to a tunnel that is up:
#   1. the names: those already installed (/etc/cbase-mac/tunnel) and the ones given; --replace drops the installed
#      names not given, and only it does. The server's own public name (/etc/cbase-mac/domain) is refused unless
#      --public-name: it keeps its A record, DNS only, and its own way in, as a rollback that does not depend on the
#      tunnel. Every Caddy site must name the visitor by {client_ip} (a {remote_host} would give every visitor through
#      the tunnel the one address 127.0.0.1, and one rate-limit key), and every name must answer at Caddy's door.
#   2. the account login once (~/.cloudflared/cert.pem: cloudflared prints a URL to open in any browser) and the
#      tunnel once, named for the server (the public name's first label) unless --name; an installed tunnel keeps its
#      name. cloudflared writes the credentials into the user's ~/.cloudflared; root copies them, a regular file and
#      never a link, into /etc/cbase-mac/cloudflared (root's, 0755), as <id>.json: the user's, 0400, so only the user
#      cloudflared runs as (and root) can read the tunnel's secret; config.yml and dns-before hold none (root's, 0644).
#      The user owns the file but not the directory, so it can neither replace the file nor put a link in its place.
#   3. config.yml from mac_tunnel.yml, one rule per name, written beside it and checked by cloudflared (ingress
#      validate, and ingress rule for each name) before it is renamed into place.
#   4. com.cbase.mac-tunnel (re)loaded on every install, so the running cloudflared has this config, and /ready
#      waited for: when it does not come, install stops with DNS and the watchdog untouched.
#   5. DNS: each name's records as public DNS has them now are kept in /etc/cbase-mac/cloudflared/dns-before (the
#      first time a name is seen), then each name becomes a proxied CNAME to the tunnel; a failure says which names
#      moved, which failed and which were not tried, and a re-run carries on.
#   6. tunnel mode for the watchdog (/etc/cbase-mac/tunnel: the tunnel's name, then the names) and the capped log.
#   7. Verify: each name's page through Cloudflare must be its page at Caddy's door, both 200 and byte for byte
#      (decoded), so a Cloudflare error page or a feature that rewrites pages fails it. When every line is OK, the
#      account login, which can make tunnels and DNS records anywhere in the zone, is deleted (--keep-login keeps
#      it); a later install logs in again.
# remove unloads the job and turns tunnel mode off, keeps the tunnel and its credentials, and prints each name's DNS
# as it is now and as it was before, with the steps left.
#
# Needs: the zone on Cloudflare (its nameservers switched to Cloudflare's), brew install cloudflared, and
# mac_setup.sh run with the current mac_Caddyfile (the tunnel's door on 127.0.0.1:8780).
#
# --root DIR prefixes every path the script reads or writes, for the test (test/mac_tunnel_test.sh): ownership is then
# recorded in DIR/.mac_tunnel_owners instead of set, and cloudflared runs as the caller. MAC_TUNNEL_PATH and
# MAC_TUNNEL_CLOUDFLARED point it at stub commands.
set -u
umask 077

PATH="${MAC_TUNNEL_PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"
CLOUDFLARED="${MAC_TUNNEL_CLOUDFLARED:-/opt/homebrew/bin/cloudflared}"
HERE="$(cd "$(dirname "$0")" && pwd)"
DOOR=127.0.0.1:8780
METRICS=127.0.0.1:20241
READY_TRIES=30

die() { echo "mac_tunnel.sh: $*" >&2; exit 1; }
step() { printf '==> %s\n' "$*"; }
usage() { sed -n '6,9p' "$0" | sed 's/^# *//' >&2; exit 1; }

[ $# -ge 1 ] || usage
VERB=$1
shift
GIVEN=()
case "$VERB" in
    install)
        while [ $# -gt 0 ] && [ "${1:0:2}" != -- ]; do
            GIVEN+=("$1")
            shift
        done
        [ ${#GIVEN[@]} -ge 1 ] || usage
        ;;
    status|remove) ;;
    *) usage ;;
esac
TNAME="" TUSER="" ROOT="" PUBLIC_OK=0 KEEP_LOGIN=0 REPLACE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --public-name) PUBLIC_OK=1; shift; continue ;;
        --keep-login) KEEP_LOGIN=1; shift; continue ;;
        --replace) REPLACE=1; shift; continue ;;
    esac
    [ $# -ge 2 ] || die "$1 needs a value"
    case "$1" in
        --name) TNAME=$2 ;;
        --user) TUSER=$2 ;;
        --root) ROOT=$2 ;;
        *) die "unknown option $1" ;;
    esac
    shift 2
done
if [ -n "$ROOT" ]; then
    if [ "${ROOT:0:1}" != / ] || [ ! -d "$ROOT" ]; then
        die "--root must be an existing absolute directory"
    fi
elif [ "$(id -u)" -ne 0 ]; then
    die "run it with sudo: it writes /Library/LaunchDaemons and /etc/cbase-mac"
fi

LABEL=com.cbase.mac-tunnel
CONF=/etc/cbase-mac
CFDIR=$CONF/cloudflared
CONFIG=$CFDIR/config.yml
DNS_BEFORE=$CFDIR/dns-before
MARKER=$CONF/tunnel
DOMAIN_FILE=$CONF/domain
CADDYFILE=$CONF/Caddyfile
CAPPED=$CONF/capped-logs
PLIST=/Library/LaunchDaemons/$LABEL.plist
DOOR_SITE="http://{\$CBASE_MAC_DOMAIN}:${DOOR#*:}"

# ---- helpers -------------------------------------------------------------------------

# own <user:group> <mode> <path>: under --root the wish is recorded, since the test runs as the user.
own() {
    if [ -n "$ROOT" ]; then
        echo "$1 $2 ${3#"$ROOT"}" >> "$ROOT/.mac_tunnel_owners"
        chmod "$2" "$3"
    else
        chown "$1" "$3" && chmod "$2" "$3"
    fi
}

# put <source> <user:group> <mode> <dest>: through a temp file made beside dest (mktemp: a new name, never a link
# someone left there), its owner and mode set before it is renamed over dest (rename replaces a link, never follows it).
put() {
    local t
    t="$(mktemp "$(dirname "$4")/.$(basename "$4").XXXXXX")" || die "could not write beside $4"
    cat "$1" > "$t" || { rm -f "$t"; die "could not write $4"; }
    own "$2" "$3" "$t"
    mv -f "$t" "$4" || { rm -f "$t"; die "could not rename into $4"; }
    [ -z "$ROOT" ] || echo "$2 $3 ${4#"$ROOT"}" >> "$ROOT/.mac_tunnel_owners"
}

# cloudflared as the serving user, whose ~/.cloudflared holds the account login and the new credentials.
as_user() {
    if [ -n "$ROOT" ]; then
        "$CLOUDFLARED" "$@"
    else
        sudo -u "$TUSER" -H "$CLOUDFLARED" "$@"
    fi
}

# (Re)load the job, waiting until the old one is gone (mac_setup.sh's reload_job says why).
reload_job() {
    local n=0
    launchctl bootout "system/$LABEL" 2>/dev/null
    while launchctl print "system/$LABEL" > /dev/null 2>&1 && [ $n -lt 30 ]; do
        sleep 1
        n=$((n + 1))
    done
    launchctl bootstrap system "$ROOT$PLIST" || die "launchctl could not load $LABEL; DNS and the watchdog are unchanged"
}

# The tunnel's id by its name, from cloudflared's table (ID NAME CREATED CONNECTIONS); empty when there is none.
tunnel_id() {
    as_user tunnel list --name "$TNAME" 2>/dev/null | awk -v n="$TNAME" '$2 == n && $1 ~ /^[0-9a-f-]{36}$/ { print $1; exit }'
}

ready() {
    curl -fsS -m 5 -o /dev/null "http://$METRICS/ready" 2>/dev/null
}

# A name's records as public DNS has them, on one line: "<name> CNAME <target> A <addr>...".
dns_now() {
    local t r line="$1"
    for t in CNAME A AAAA; do
        r="$(dig +short +time=5 +tries=2 "$t" "$1" @1.1.1.1 2>/dev/null | tr '\n' ' ')"
        [ -z "$r" ] || line="$line $t ${r% }"
    done
    echo "$line"
}

# The page at / through Cloudflare and at Caddy's door, each 200 (curl -f) and decoded (--compressed), compared by
# SHA-256: a Cloudflare error page fails -f, and a feature that rewrites HTML (email obfuscation, HTTPS rewrites,
# Rocket Loader) makes them differ.
same_page() {
    local a b
    a="$(curl -fsS -m 20 --compressed "https://$1/" | shasum -a 256)" || return 1
    b="$(curl -fsS -m 10 --compressed -H "Host: $1" "http://$DOOR/" | shasum -a 256)" || return 1
    [ "$a" = "$b" ]
}

check() {
    if eval "$2" > /dev/null 2>&1; then
        printf '  \033[32mOK\033[0m   %s\n' "$1"
    else
        printf '  \033[31mFAIL\033[0m %s\n' "$1"
        verify_fails=$((verify_fails + 1))
    fi
}

# ---- the verbs -----------------------------------------------------------------------

do_install() {
    local d code n i sites
    # Each name goes into a DNS record, a YAML file and an awk program: a plain hostname only, and each once.
    for d in "${GIVEN[@]}"; do
        [[ $d =~ ^[a-z0-9]([a-z0-9-]{0,62}\.)+[a-z]{2,63}$ ]] || die "'$d' is not a lowercase hostname"
    done
    [ "$(printf '%s\n' "${GIVEN[@]}" | sort | uniq -d)" = "" ] || die "a name is given twice"
    PUBLIC="$(head -1 "$ROOT$DOMAIN_FILE" 2>/dev/null)"
    for d in "${GIVEN[@]}"; do
        if [ "$d" = "$PUBLIC" ] && [ "$PUBLIC_OK" != 1 ]; then
            die "$d is the server's own public name: it keeps its A record and its own way in, as a rollback that does not depend on the tunnel; pass --public-name to move it into the tunnel too"
        fi
    done

    # The installed tunnel and names: the tunnel keeps its name, and a name leaves only with --replace.
    INSTALLED_TNAME=""
    INSTALLED=()
    if [ -s "$ROOT$MARKER" ]; then
        INSTALLED_TNAME="$(head -1 "$ROOT$MARKER")"
        while IFS= read -r d; do
            [ -z "$d" ] || INSTALLED+=("$d")
        done < <(tail -n +2 "$ROOT$MARKER")
    fi
    if [ -n "$INSTALLED_TNAME" ]; then
        [ -z "$TNAME" ] || [ "$TNAME" = "$INSTALLED_TNAME" ] \
            || die "the installed tunnel is $INSTALLED_TNAME ($MARKER): --name $TNAME would make a second one"
        TNAME=$INSTALLED_TNAME
    fi
    NAMES=()
    if [ "$REPLACE" = 1 ]; then
        NAMES=("${GIVEN[@]}")
        for d in ${INSTALLED[@]+"${INSTALLED[@]}"}; do
            printf '%s\n' "${GIVEN[@]}" | grep -qxF "$d" || echo "dropped (--replace): $d; its DNS record still points at the tunnel: delete it at Cloudflare"
        done
    else
        for d in ${INSTALLED[@]+"${INSTALLED[@]}"} "${GIVEN[@]}"; do
            printf '%s\n' ${NAMES[@]+"${NAMES[@]}"} | grep -qxF "$d" || NAMES+=("$d")
        done
    fi
    echo "names: ${NAMES[*]}"

    TUSER=${TUSER:-${SUDO_USER:-$(id -un)}}
    if ! [[ $TUSER =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]] || ! id -u "$TUSER" > /dev/null 2>&1; then
        die "no user '$TUSER'"
    fi
    [ "$TUSER" != root ] || die "cloudflared runs as a user, not root: pass --user"
    TGROUP="$(id -gn "$TUSER")"
    if [ -n "$ROOT" ]; then
        UHOME="$ROOT/home"
    else
        UHOME=$(dscl . -read "/Users/$TUSER" NFSHomeDirectory | awk '{ print $2 }')
    fi
    if [ -z "$TNAME" ]; then
        TNAME=${PUBLIC%%.*}
        TNAME=${TNAME:-${NAMES[0]%%.*}}
    fi
    [[ $TNAME =~ ^[a-z][a-z0-9-]{0,31}$ ]] || die "the tunnel name '$TNAME' is not a lowercase letter then up to 31 of a-z 0-9 -"
    [ -x "$CLOUDFLARED" ] || die "$CLOUDFLARED is missing: brew install cloudflared"

    step "Caddy: every site names the visitor by {client_ip}, and the door ($DOOR) answers each name"
    grep -qF "$DOOR_SITE" "$ROOT$CADDYFILE" 2>/dev/null \
        || die "$CADDYFILE has no tunnel door ($DOOR_SITE): re-run mac_setup.sh to install the current mac_Caddyfile"
    sites="$(grep -lF '{remote_host}' "$ROOT$CONF"/sites/*.caddy "$ROOT$CONF"/hosts/*.caddy 2>/dev/null | sed "s|^$ROOT||" | tr '\n' ' ')"
    [ -z "$sites" ] \
        || die "these sites name the visitor by {remote_host}, which through the tunnel is 127.0.0.1 for everyone (one rate-limit key): $sites; re-run mac_app.sh install for each app"
    # The door's catch-all answers 404 to a name no site serves: each name must get something else.
    for d in "${NAMES[@]}"; do
        code="$(curl -sS -m 10 -o /dev/null -w '%{http_code}' -H "Host: $d" "http://$DOOR/" 2>/dev/null)" || code=000
        case "$code" in
            000|404|5*) die "Caddy answers $code for $d on http://$DOOR/: is its site loaded (mac_setup.sh for the public name, mac_app.sh install --host for an app's)?" ;;
        esac
        echo "$d: $code"
    done

    step "Cloudflare login ($UHOME/.cloudflared/cert.pem)"
    if [ -s "$UHOME/.cloudflared/cert.pem" ]; then
        echo "logged in"
    else
        echo "Open the URL below in a browser, on any machine, and choose the zone of ${NAMES[0]}:"
        as_user tunnel login || die "cloudflared tunnel login failed"
        [ -s "$UHOME/.cloudflared/cert.pem" ] || die "no $UHOME/.cloudflared/cert.pem after the login"
    fi

    step "The tunnel '$TNAME' and its credentials ($CFDIR, root's; the credentials $TUSER's alone to read)"
    install -d -m 755 "$ROOT$CFDIR"
    own root:wheel 755 "$ROOT$CFDIR"
    TID=$(tunnel_id)
    STAGED="$UHOME/.cloudflared/$TNAME.credentials"
    if [ -z "$TID" ]; then
        TID=$(as_user tunnel create --credentials-file "$STAGED" "$TNAME" \
            | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
        [ -n "$TID" ] || die "cloudflared tunnel create $TNAME failed"
        echo "created: $TID"
    else
        echo "exists: $TID"
    fi
    if [ ! -s "$ROOT$CFDIR/$TID.json" ]; then
        # The user's file is copied, never followed: a link there could point root at any file on the Mac.
        if [ -L "$STAGED" ] || [ ! -f "$STAGED" ] || [ ! -s "$STAGED" ]; then
            die "the tunnel $TNAME ($TID) has no credentials here: $CFDIR/$TID.json is missing and $STAGED is not a regular file (delete the tunnel, cloudflared tunnel delete $TNAME, and re-run, or pass another --name)"
        fi
        put "$STAGED" "$TUSER:$TGROUP" 400 "$ROOT$CFDIR/$TID.json"
        rm -f "$STAGED"
    else
        own "$TUSER:$TGROUP" 400 "$ROOT$CFDIR/$TID.json"
    fi

    step "config.yml (from mac_tunnel.yml), checked by cloudflared before it is used"
    for d in "${NAMES[@]}"; do
        printf '    - hostname: %s\n      service: http://%s\n      originRequest:\n          connectTimeout: 10s\n' "$d" "$DOOR"
    done > "$STAGE/ingress"
    sed -e "s|__TUNNEL_ID__|$TID|g" "$HERE/mac_tunnel.yml" \
        | awk -v f="$STAGE/ingress" '$0 == "__INGRESS__" { while ((getline l < f) > 0) print l; next } { print }' > "$STAGE/config.yml"
    NEW="$(mktemp "$ROOT$CFDIR/.config.yml.XXXXXX")" || die "could not write beside $CONFIG"
    cat "$STAGE/config.yml" > "$NEW"
    own root:wheel 644 "$NEW"
    if ! as_user tunnel --config "$NEW" ingress validate > /dev/null; then
        rm -f "$NEW"
        die "cloudflared refuses the new config; $CONFIG is unchanged"
    fi
    for d in "${NAMES[@]}"; do
        if ! as_user tunnel --config "$NEW" ingress rule "https://$d/" | grep -qF "http://$DOOR"; then
            rm -f "$NEW"
            die "the new config does not send https://$d/ to http://$DOOR; $CONFIG is unchanged"
        fi
    done
    mv -f "$NEW" "$ROOT$CONFIG" || { rm -f "$NEW"; die "could not rename into $CONFIG"; }
    echo "$CONFIG: ${#NAMES[@]} name(s)"

    step "The job ($LABEL), (re)loaded so it runs this config, then ready"
    sed -e "s|__USER__|$TUSER|g" -e "s|__HOME__|${UHOME#"$ROOT"}|g" "$HERE/mac_tunnel.plist" > "$STAGE/plist"
    install -d -m 755 "$ROOT/Library/LaunchDaemons"
    put "$STAGE/plist" root:wheel 644 "$ROOT$PLIST"
    reload_job
    n=0
    until ready || [ $n -ge "$READY_TRIES" ]; do
        sleep 1
        n=$((n + 1))
    done
    ready || die "cloudflared is not connected to Cloudflare (http://$METRICS/ready, its log ${UHOME#"$ROOT"}/Library/Logs/cbase-mac-tunnel.log); DNS and the watchdog are unchanged"
    echo "connected"

    step "DNS: each name to the tunnel (a proxied CNAME, replacing its records), the records before kept in $DNS_BEFORE"
    touch "$ROOT$DNS_BEFORE"
    own root:wheel 644 "$ROOT$DNS_BEFORE"
    for d in "${NAMES[@]}"; do
        if ! awk -v n="$d" '$1 == n { f = 1 } END { exit !f }' "$ROOT$DNS_BEFORE"; then
            dns_now "$d" >> "$ROOT$DNS_BEFORE"
        fi
        echo "before: $(awk -v n="$d" '$1 == n { print; exit }' "$ROOT$DNS_BEFORE")"
    done
    for i in "${!NAMES[@]}"; do
        d=${NAMES[$i]}
        if ! as_user tunnel route dns --overwrite-dns "$TID" "$d"; then
            echo "DNS state: moved to the tunnel: ${NAMES[*]:0:$i}" >&2
            echo "           failed: $d; not tried: ${NAMES[*]:$((i + 1))}" >&2
            echo "           the records before are in $DNS_BEFORE; the tunnel is up; re-run to carry on" >&2
            die "cloudflared could not point $d at the tunnel"
        fi
    done

    step "The watchdog's tunnel mode ($MARKER) and the capped log"
    printf '%s\n' "$TNAME" "${NAMES[@]}" > "$STAGE/marker"
    put "$STAGE/marker" root:wheel 644 "$ROOT$MARKER"
    TLOG="${UHOME#"$ROOT"}/Library/Logs/cbase-mac-tunnel.log"
    { cat "$ROOT$CAPPED" 2>/dev/null; grep -qxF "$TLOG" "$ROOT$CAPPED" 2>/dev/null || echo "$TLOG"; } > "$STAGE/capped"
    put "$STAGE/capped" root:wheel 644 "$ROOT$CAPPED"
    [ -n "$ROOT" ] || launchctl kickstart system/com.cbase.mac-watchdog 2>/dev/null

    step "Verify"
    verify_fails=0
    check "$LABEL running" "launchctl print system/$LABEL | grep -q 'state = running'"
    check "cloudflared is connected to Cloudflare (http://$METRICS/ready)" "ready"
    for d in "${NAMES[@]}"; do
        check "public DNS sends $d to Cloudflare (no longer the house's address; a few minutes after the change)" \
            "[ -n \"\$(dig +short $d @1.1.1.1)\" ] && ! dig +short $d @1.1.1.1 | grep -qxF \"\$(curl -4 -s -m 10 https://checkip.amazonaws.com)\""
        check "https://$d/ through Cloudflare is its page at Caddy's door: both 200, byte for byte (no error page, nothing rewritten)" "same_page $d"
    done
    check "the watchdog is in tunnel mode" "[ -s $ROOT$MARKER ]"
    if [ "$verify_fails" -ne 0 ]; then
        echo "Kept the account login ($UHOME/.cloudflared/cert.pem) for the re-run that fixes the FAIL lines."
        exit 1
    fi
    if [ "$KEEP_LOGIN" = 1 ]; then
        echo "Last step, by hand: delete the account login once the setup is done: rm $UHOME/.cloudflared/cert.pem"
    else
        rm -f "$UHOME/.cloudflared/cert.pem"
        check "the account login is deleted ($UHOME/.cloudflared/cert.pem; a later install logs in again)" "[ ! -e $UHOME/.cloudflared/cert.pem ]"
        [ "$verify_fails" -eq 0 ] || exit 1
    fi
}

do_status() {
    launchctl print "system/$LABEL" 2>/dev/null | grep -E '^\s*(state|pid|last exit code|runs) =' || echo "$LABEL is not loaded"
    if ready; then echo "connected to Cloudflare"; else echo "not connected to Cloudflare (http://$METRICS/ready)"; fi
    if [ -s "$ROOT$MARKER" ]; then
        echo "watchdog: tunnel mode (tunnel $(head -1 "$ROOT$MARKER"); names: $(tail -n +2 "$ROOT$MARKER" | tr '\n' ' '))"
    else
        echo "watchdog: router mode"
    fi
}

do_remove() {
    local d names=""
    [ -s "$ROOT$MARKER" ] && names="$(tail -n +2 "$ROOT$MARKER")"
    step "The job ($LABEL)"
    launchctl bootout "system/$LABEL" 2>/dev/null
    rm -f "$ROOT$PLIST"
    echo "unloaded and its plist removed"
    step "The watchdog back to router mode"
    rm -f "$ROOT$MARKER"
    echo "Kept: $CFDIR (the tunnel's credentials, its config and $DNS_BEFORE) and the tunnel at Cloudflare."
    step "DNS: still pointing at the stopped tunnel, so these names answer Cloudflare's error until changed"
    for d in $names; do
        echo "$d"
        echo "    now:    $(dns_now "$d")"
        echo "    before: $(awk -v n="$d" '$1 == n { print; exit }' "$ROOT$DNS_BEFORE" 2>/dev/null)"
    done
    echo "Left to do, at Cloudflare's DNS: the public name back to an A record to the house's address, DNS only (grey"
    echo "cloud), with TCP 80 and 443 forwarded to this Mac at the router; an app's own name (mac_app.sh --host) has no"
    echo "way in but the tunnel: delete its record, or install the tunnel again."
}

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
case "$VERB" in
    install) do_install ;;
    status) do_status ;;
    remove) do_remove ;;
esac
