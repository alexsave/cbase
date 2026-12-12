#!/bin/bash
# mac_tunnel.sh - the Mac server's public name through a Cloudflare Tunnel (MAC_RUNBOOK.md "The Cloudflare Tunnel"):
# cloudflared, a LaunchDaemon, keeps outbound connections open to Cloudflare, and visitors' requests come down them
# to Caddy's tunnel door on 127.0.0.1:8780, so the router forwards nothing.
#
#   sudo providers/local/ops/mac_tunnel.sh install <public name> [--name <tunnel name>] [--user $SUDO_USER]
#   sudo providers/local/ops/mac_tunnel.sh status
#   sudo providers/local/ops/mac_tunnel.sh remove
#
# install, safe to re-run: logs cloudflared in to the Cloudflare account once (it prints a URL to open in any
# browser, on any machine), makes the named tunnel once (its credentials in /etc/cbase-mac/cloudflared, the user's,
# 0600), writes config.yml from mac_tunnel.yml, points the public name's DNS record at the tunnel (a proxied
# CNAME, replacing an A record of the same name), loads com.cbase.mac-tunnel, and turns the watchdog's tunnel mode
# on (/etc/cbase-mac/tunnel). remove unloads the job and turns tunnel mode off; the tunnel, its credentials and the
# DNS record stay, and it says how to point the name back at the house.
#
# Needs: the public name's zone on Cloudflare (its nameservers switched to Cloudflare's), brew install cloudflared,
# and mac_setup.sh run with the current mac_Caddyfile (the tunnel's door on 127.0.0.1:8780).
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
usage() { sed -n '6,8p' "$0" | sed 's/^# *//' >&2; exit 1; }

[ $# -ge 1 ] || usage
VERB=$1
shift
DOMAIN=""
case "$VERB" in
    install)
        [ $# -ge 1 ] || usage
        DOMAIN=$1
        shift
        ;;
    status|remove) ;;
    *) usage ;;
esac
TNAME="" TUSER="" ROOT=""
while [ $# -gt 0 ]; do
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
MARKER=$CONF/tunnel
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
        chown "$1" "$3"
        chmod "$2" "$3"
    fi
}

# cloudflared as the serving user, whose ~/.cloudflared holds the account login (cert.pem).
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
    launchctl bootstrap system "$ROOT$PLIST" || die "launchctl could not load $LABEL"
}

# The tunnel's id by its name, from cloudflared's table (ID NAME CREATED CONNECTIONS); empty when there is none.
tunnel_id() {
    as_user tunnel list --name "$TNAME" 2>/dev/null | awk -v n="$TNAME" '$2 == n && $1 ~ /^[0-9a-f-]{36}$/ { print $1; exit }'
}

ready() {
    curl -fsS -m 5 -o /dev/null "http://$METRICS/ready" 2>/dev/null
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
    # The name goes into a DNS record, a YAML file and sed replacements: a plain hostname only.
    [[ $DOMAIN =~ ^[a-z0-9]([a-z0-9-]{0,62}\.)+[a-z]{2,63}$ ]] || die "'$DOMAIN' is not a lowercase hostname"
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
    TNAME=${TNAME:-${DOMAIN%%.*}}
    [[ $TNAME =~ ^[a-z][a-z0-9-]{0,31}$ ]] || die "the tunnel name '$TNAME' is not a lowercase letter then up to 31 of a-z 0-9 -"
    [ -x "$CLOUDFLARED" ] || die "$CLOUDFLARED is missing: brew install cloudflared"

    step "Caddy's tunnel door ($DOOR)"
    grep -qF "$DOOR_SITE" "$ROOT$CADDYFILE" 2>/dev/null \
        || die "$CADDYFILE has no tunnel door ($DOOR_SITE): re-run mac_setup.sh to install the current mac_Caddyfile"
    curl -fsS -m 10 -o /dev/null -H "Host: $DOMAIN" "http://$DOOR/" \
        || die "Caddy does not answer for $DOMAIN on http://$DOOR/: is com.cbase.mac-caddy running the current Caddyfile?"
    echo "answers"

    step "Cloudflare login ($UHOME/.cloudflared/cert.pem)"
    if [ -s "$UHOME/.cloudflared/cert.pem" ]; then
        echo "already logged in"
    else
        echo "Open the URL below in a browser, on any machine, and choose the zone of $DOMAIN:"
        as_user tunnel login || die "cloudflared tunnel login failed"
        [ -s "$UHOME/.cloudflared/cert.pem" ] || die "no $UHOME/.cloudflared/cert.pem after the login"
    fi

    step "The tunnel '$TNAME'"
    install -d -m 700 "$ROOT$CFDIR"
    own "$TUSER:$TGROUP" 700 "$ROOT$CFDIR"
    TID=$(tunnel_id)
    if [ -z "$TID" ]; then
        TID_NEW=$(as_user tunnel create --credentials-file "$ROOT$CFDIR/new.json" "$TNAME" \
            | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
        [ -n "$TID_NEW" ] && [ -s "$ROOT$CFDIR/new.json" ] || die "cloudflared tunnel create $TNAME failed"
        mv "$ROOT$CFDIR/new.json" "$ROOT$CFDIR/$TID_NEW.json"
        TID=$TID_NEW
        echo "created: $TID"
    else
        echo "exists: $TID"
    fi
    [ -s "$ROOT$CFDIR/$TID.json" ] \
        || die "the tunnel $TNAME ($TID) exists but $CFDIR/$TID.json is missing: delete it (cloudflared tunnel delete $TNAME) and re-run, or pass another --name"
    own "$TUSER:$TGROUP" 600 "$ROOT$CFDIR/$TID.json"

    step "config.yml (from mac_tunnel.yml)"
    sed -e "s|__TUNNEL_ID__|$TID|g" -e "s|__DOMAIN__|$DOMAIN|g" "$HERE/mac_tunnel.yml" > "$ROOT$CONFIG.new"
    if cmp -s "$ROOT$CONFIG.new" "$ROOT$CONFIG"; then
        rm -f "$ROOT$CONFIG.new"
        CONFIG_CHANGED=0
        echo "unchanged"
    else
        mv "$ROOT$CONFIG.new" "$ROOT$CONFIG"
        CONFIG_CHANGED=1
        echo "written"
    fi
    own "$TUSER:$TGROUP" 600 "$ROOT$CONFIG"
    as_user tunnel --config "$ROOT$CONFIG" ingress validate > /dev/null || die "cloudflared refuses $CONFIG"
    as_user tunnel --config "$ROOT$CONFIG" ingress rule "https://$DOMAIN/" | grep -qF "http://$DOOR" \
        || die "$CONFIG does not send https://$DOMAIN/ to http://$DOOR"

    step "DNS: $DOMAIN to the tunnel (a proxied CNAME, replacing the A record)"
    as_user tunnel route dns --overwrite-dns "$TID" "$DOMAIN" || die "cloudflared could not point $DOMAIN at the tunnel"

    step "The job ($LABEL)"
    sed -e "s|__USER__|$TUSER|g" -e "s|__HOME__|${UHOME#"$ROOT"}|g" "$HERE/mac_tunnel.plist" > "$STAGE/plist"
    if cmp -s "$STAGE/plist" "$ROOT$PLIST" && [ "$CONFIG_CHANGED" = 0 ] && launchctl print "system/$LABEL" > /dev/null 2>&1; then
        echo "unchanged and loaded: left running"
    else
        install -d -m 755 "$ROOT/Library/LaunchDaemons"
        cp "$STAGE/plist" "$ROOT$PLIST"
        own root:wheel 644 "$ROOT$PLIST"
        reload_job
        echo "loaded"
    fi

    step "The watchdog's tunnel mode ($MARKER) and the capped log"
    echo "$TNAME" > "$ROOT$MARKER"
    own root:wheel 644 "$ROOT$MARKER"
    TLOG="${UHOME#"$ROOT"}/Library/Logs/cbase-mac-tunnel.log"
    grep -qxF "$TLOG" "$ROOT$CAPPED" 2>/dev/null || echo "$TLOG" >> "$ROOT$CAPPED"
    own root:wheel 644 "$ROOT$CAPPED"
    [ -n "$ROOT" ] || launchctl kickstart system/com.cbase.mac-watchdog 2>/dev/null

    step "Verify"
    n=0
    until ready || [ $n -ge "$READY_TRIES" ]; do
        sleep 1
        n=$((n + 1))
    done
    verify_fails=0
    check "$LABEL running" "launchctl print system/$LABEL | grep -q 'state = running'"
    check "cloudflared is connected to Cloudflare (http://$METRICS/ready)" "ready"
    check "Caddy's tunnel door answers for $DOMAIN (http://$DOOR/)" "curl -fsS -m 10 -H 'Host: $DOMAIN' http://$DOOR/"
    check "public DNS sends $DOMAIN to Cloudflare (no longer the house's address; a few minutes after the change)" \
        "[ -n \"\$(dig +short $DOMAIN @1.1.1.1)\" ] && ! dig +short $DOMAIN @1.1.1.1 | grep -qxF \"\$(curl -4 -s -m 10 https://checkip.amazonaws.com)\""
    check "https://$DOMAIN/ answers through Cloudflare (its cf-ray header)" "curl -fsS -m 20 -D - -o /dev/null https://$DOMAIN/ | grep -qi '^cf-ray:'"
    check "the watchdog is in tunnel mode" "[ -s $ROOT$MARKER ]"
    [ "$verify_fails" -eq 0 ] || exit 1
}

do_status() {
    launchctl print "system/$LABEL" 2>/dev/null | grep -E '^\s*(state|pid|last exit code|runs) =' || echo "$LABEL is not loaded"
    if ready; then echo "connected to Cloudflare"; else echo "not connected to Cloudflare (http://$METRICS/ready)"; fi
    if [ -s "$ROOT$MARKER" ]; then echo "watchdog: tunnel mode ($(cat "$ROOT$MARKER"))"; else echo "watchdog: router mode"; fi
}

do_remove() {
    step "The job ($LABEL)"
    launchctl bootout "system/$LABEL" 2>/dev/null
    rm -f "$ROOT$PLIST"
    echo "unloaded and its plist removed"
    step "The watchdog back to router mode"
    rm -f "$ROOT$MARKER"
    echo "Kept: $CFDIR (the tunnel's credentials and config), the tunnel itself at Cloudflare, and the DNS record."
    echo "To serve the name from the house again: in Cloudflare's DNS, replace the CNAME for the public name with an"
    echo "A record to the house's address (DNS only, grey cloud), and forward TCP 80 and 443 to this Mac at the router."
}

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
case "$VERB" in
    install) do_install ;;
    status) do_status ;;
    remove) do_remove ;;
esac
