#!/bin/bash
# mac_app.sh - a cbase app on the Mac server (MAC_RUNBOOK.md "Running a cbase app"): its binary, its env file, its
# data directory, a LaunchDaemon that keeps it running at boot with nobody logged in, its log capped by the
# watchdog, and its Caddy site at the root of its own name on the tunnel's door (--host NAME).
#
#   sudo providers/local/ops/mac_app.sh install <name> --binary PATH --port N [--prefix /<name>] [--host NAME] [--user $SUDO_USER]
#   sudo providers/local/ops/mac_app.sh upgrade <name> --binary PATH
#   sudo providers/local/ops/mac_app.sh status  <name>
#   sudo providers/local/ops/mac_app.sh remove  <name>
#
# install puts each piece in place and leaves alone every piece that is already right, so it is re-run after any
# change; upgrade swaps the binary by rename and restarts the job; remove takes out everything but the data
# directory, the env file and the log; status prints the job's state, the log's last lines and the health check.
# Every one of them ends with the health check. An app with a host site asks its own name at the tunnel's door
# (Host NAME, http://127.0.0.1:8780/health). An app with no host site asks the public name and its prefix.
#
# --host NAME serves the app at the root of its own name (openloops.alexsave.com) on Caddy's tunnel door
# (127.0.0.1:8780, mac_tunnel.sh), from mac_app_host.caddy into /etc/cbase-mac/hosts/<name>.caddy. A new env file
# then names https://NAME as CBASE_PUBLIC_URL (the issuer) and allows NAME's origin; with the public-name Caddyfile
# it allows the public name's origin too, whose prefix keeps working. An env file that exists is never rewritten:
# install says which lines to change by hand, in two phases (the allowed origins first, the issuer once NAME
# answers from outside). An install without --host leaves a host site that exists as it is; remove takes it out.
#
# Needs mac_setup.sh run first: it installs Caddy (com.cbase.mac-caddy) and the main Caddyfile. The default Caddyfile
# (mac_Caddyfile) holds the tunnel's door and imports /etc/cbase-mac/hosts/*.caddy; install then needs --host. Only the
# public-name Caddyfile (mac_Caddyfile_public, mac_setup.sh --public-name) imports /etc/cbase-mac/sites/*.caddy, where
# an app under a path prefix of the public name has its site.
#
# --root DIR prefixes every path the script reads or writes, for the test (test/mac_app_test.sh): ownership is then
# recorded in DIR/.mac_app_owners instead of set, and Caddy is not reloaded. MAC_APP_PATH and MAC_APP_CADDY point
# it at stub commands.
set -u
umask 077
PATH="${MAC_APP_PATH:-/usr/bin:/bin:/usr/sbin:/sbin}"
CADDY="${MAC_APP_CADDY:-/opt/homebrew/bin/caddy}"
HERE="$(cd "$(dirname "$0")" && pwd)"
HEALTH_TRIES=30

die() { echo "mac_app.sh: $*" >&2; exit 1; }
step() { printf '==> %s\n' "$*"; }
usage() { sed -n '6,9p' "$0" | sed 's/^# *//' >&2; exit 1; }

[ $# -ge 2 ] || usage
VERB=$1
NAME=$2
shift 2
BINARY="" PORT="" PREFIX="" APP_HOST="" APP_USER="" ROOT=""
while [ $# -gt 0 ]; do
    [ $# -ge 2 ] || die "$1 needs a value"
    case "$1" in
        --binary) BINARY=$2 ;;
        --port) PORT=$2 ;;
        --prefix) PREFIX=$2 ;;
        --host) APP_HOST=$2 ;;
        --user) APP_USER=$2 ;;
        --root) ROOT=$2 ;;
        *) die "unknown option $1" ;;
    esac
    shift 2
done
case "$VERB" in install|upgrade|remove|status) ;; *) usage ;; esac

# The name is in a launchd label, a Caddy matcher, file names and sed replacements: lowercase letters, digits, -.
[[ $NAME =~ ^[a-z][a-z0-9-]{0,31}$ ]] || die "the name '$NAME' is not a lowercase letter then up to 31 of a-z 0-9 -"
if [ -n "$ROOT" ]; then
    if [ "${ROOT:0:1}" != / ] || [ ! -d "$ROOT" ]; then
        die "--root must be an existing absolute directory"
    fi
elif [ "$(id -u)" -ne 0 ]; then
    die "run it with sudo: it writes /Library/LaunchDaemons, /usr/local and /etc/cbase-mac"
fi

LABEL=com.cbase.app.$NAME
APP_DIR=/usr/local/cbase/$NAME
BIN=$APP_DIR/bin/cbase
DATA=$APP_DIR/data
CONF=/etc/cbase-mac
ENVF=$CONF/apps/$NAME.env
SNIP=$CONF/sites/$NAME.caddy
HSNIP=$CONF/hosts/$NAME.caddy
CADDYFILE=$CONF/Caddyfile
CAPPED=$CONF/capped-logs
PLIST=/Library/LaunchDaemons/$LABEL.plist
LOG=/var/log/cbase-mac/$NAME.log
CADDY_PLIST=/Library/LaunchDaemons/com.cbase.mac-caddy.plist
SITES_IMPORT='import /etc/cbase-mac/sites/*.caddy'
HOSTS_IMPORT='import /etc/cbase-mac/hosts/*.caddy'
DOOR=127.0.0.1:8780

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

# ---- ownership and files ---------------------------------------------------------

# set_owner <user:group> <path>: chown, or under --root a line "<path> <user:group>" in $ROOT/.mac_app_owners.
set_owner() {
    if [ -n "$ROOT" ]; then
        local f="$ROOT/.mac_app_owners"
        [ "$(awk -v p="$2" '$1 == p { print $2 }' "$f" 2>/dev/null)" = "$1" ] && return
        { awk -v p="$2" '$1 != p' "$f" 2>/dev/null; echo "$2 $1"; } > "$STAGE/owners"
        mv -f "$STAGE/owners" "$f"
    elif [ "$(stat -f '%Su:%Sg' "$2")" != "$1" ]; then
        chown "$1" "$2" || die "could not chown $1 $2"
    fi
}

forget_owner() {
    local f="$ROOT/.mac_app_owners"
    if [ -z "$ROOT" ] || [ ! -f "$f" ]; then
        return 0
    fi
    awk -v p="$1" '$1 != p' "$f" > "$STAGE/owners"
    cmp -s "$STAGE/owners" "$f" || mv -f "$STAGE/owners" "$f"
}

# set_mode <mode> <user:group> <path>: each changed only when it differs, so a run that has nothing to do writes nothing.
set_mode() {
    [ "$(stat -f %Lp "$ROOT$3")" = "$1" ] || chmod "$1" "$ROOT$3" || die "could not chmod $1 $3"
    set_owner "$2" "$3"
}

# ensure_dir <mode> <user:group> <path>
ensure_dir() {
    if [ ! -d "$ROOT$3" ]; then
        [ -z "$ROOT" ] || mkdir -p "$(dirname "$ROOT$3")"
        mkdir "$ROOT$3" || die "could not make $3"
    fi
    set_mode "$1" "$2" "$3"
}

# put_file <source> <mode> <user:group> <path>: the source's bytes into path, through a temp file beside it that is
# renamed over it, so a reader (launchd, Caddy, a running binary's next exec) sees the old file or the new one.
# Sets CHANGED to 1 when the bytes were new, 0 when the file already held them.
put_file() {
    local dest="$ROOT$4" t
    if [ -f "$dest" ] && cmp -s "$1" "$dest"; then
        CHANGED=0
        set_mode "$2" "$3" "$4"
        return
    fi
    t="$(mktemp "$(dirname "$dest")/.$(basename "$dest").mac_app.XXXXXX")" || die "could not write beside $4"
    if ! cp "$1" "$t" || ! chmod "$2" "$t"; then
        rm -f "$t"
        die "could not write $4"
    fi
    [ -n "$ROOT" ] || chown "$3" "$t" || { rm -f "$t"; die "could not chown $4"; }
    mv -f "$t" "$dest" || { rm -f "$t"; die "could not rename into $4"; }
    set_owner "$3" "$4"
    CHANGED=1
}

# fill <template>: the template from this directory with every __PLACEHOLDER__ filled in, on stdout.
fill() {
    sed -e "s|__NAME__|$NAME|g" -e "s|__USER__|$APP_USER|g" -e "s|__GROUP__|$APP_GROUP|g" \
        -e "s|__PREFIX__|$PREFIX|g" -e "s|__PORT__|$PORT|g" -e "s|__HOST__|$HOST|g" \
        -e "s|__APP_HOST__|$APP_HOST|g" -e "s|__PUBLIC_URL__|$PUBLIC_URL|g" \
        "$HERE/$1" > "$STAGE/filled"
    # The secret goes in with bash's own substitution, never on a command line that ps would show.
    local t
    t="$(cat "$STAGE/filled")"
    printf '%s\n' "${t//__JWT_SECRET__/${SECRET:-}}" > "$STAGE/filled"
    if grep -q '__[A-Z][A-Z_]*__' "$STAGE/filled"; then
        die "$1 has a placeholder fill does not know: $(grep -o '__[A-Z][A-Z_]*__' "$STAGE/filled" | head -1)"
    fi
    cat "$STAGE/filled"
}

# ---- the app's settings ----------------------------------------------------------

# The issuer path rule of cb_config_issuer_url_ok (core/src/config.c): one or more "/segment", each of A-Z a-z 0-9
# - . _ ~, none empty, none "." or "..", no trailing slash.
prefix_ok() {
    local rest="${1#/}" seg re='^[A-Za-z0-9._~-]+$'
    [ "${1:0:1}" = / ] || return 1
    while :; do
        seg="${rest%%/*}"
        [[ $seg =~ $re ]] || return 1
        if [ "$seg" = . ] || [ "$seg" = .. ]; then
            return 1
        fi
        [ "$rest" = "$seg" ] && return 0
        rest="${rest#*/}"
    done
}

env_get() { sed -n "s/^$1=//p" "$2" | tail -1; }
env_port() { env_get CBASE_LISTEN "$1" | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p'; }
env_prefix() { env_get CBASE_PUBLIC_URL "$1" | sed -n 's|^https://[^/]*||p'; }
# The prefix an installed site serves (its "handle_path /<prefix>/* {" line): the one record of the prefix once the
# app's issuer has moved to its own name, whose CBASE_PUBLIC_URL then holds none.
site_prefix() { sed -n 's|^handle_path \(/[^ ]*\)/\* {$|\1|p' "$1" 2>/dev/null | head -1; }

env_url_host() { env_get CBASE_PUBLIC_URL "$1" | sed -n 's|^https://\([^/]*\).*|\1|p'; }

# The public name and Caddy's HOME, from the plist mac_setup.sh installed for Caddy.
read_caddy_plist() {
    [ -f "$ROOT$CADDY_PLIST" ] || die "$CADDY_PLIST is missing: run mac_setup.sh first"
    # The tunnel-only Caddy names no public name: HOST is then empty.
    HOST="$(plutil -extract EnvironmentVariables.CBASE_MAC_DOMAIN raw -o - "$ROOT$CADDY_PLIST" 2>/dev/null)"
    CADDY_HOME="$(plutil -extract EnvironmentVariables.HOME raw -o - "$ROOT$CADDY_PLIST" 2>/dev/null)"
    [ -z "$HOST" ] || [[ $HOST =~ ^[A-Za-z0-9.-]+$ ]] || die "$CADDY_PLIST names a bad public name (CBASE_MAC_DOMAIN)"
    PUBLIC_SITES=0
    ! grep -qF "$SITES_IMPORT" "$ROOT$CADDYFILE" 2>/dev/null || PUBLIC_SITES=1
}

# The port and prefix: the env file's once it exists (it is what serve reads), the options' before.
settle_port_and_prefix() {
    if [ -f "$ROOT$ENVF" ]; then
        local p q
        p="$(env_port "$ROOT$ENVF")"
        [ -z "$PORT" ] || [ "$PORT" = "$p" ] || die "--port $PORT differs from $ENVF's CBASE_LISTEN port $p: edit the env file, or leave --port out"
        PORT=$p
        # The installed site holds the prefix; before one exists, an env file whose public URL is under the public
        # name does. An env file at the app's own name (--host) holds none: the option's, or the default, then.
        if [ -f "$ROOT$SNIP" ]; then
            q="$(site_prefix "$ROOT$SNIP")"
            [ -z "$PREFIX" ] || [ "$PREFIX" = "$q" ] || die "--prefix $PREFIX differs from the installed site's $q ($SNIP): remove the app first, or leave --prefix out"
            PREFIX=$q
        elif [ "$(env_url_host "$ROOT$ENVF")" = "$HOST" ]; then
            q="$(env_prefix "$ROOT$ENVF")"
            [ -z "$PREFIX" ] || [ "$PREFIX" = "$q" ] || die "--prefix $PREFIX differs from $ENVF's CBASE_PUBLIC_URL path $q: edit the env file, or leave --prefix out"
            PREFIX=$q
        fi
    fi
    PREFIX=${PREFIX:-/$NAME}
    [ -n "$PORT" ] || die "--port N is needed for a new app"
    if ! [[ $PORT =~ ^[0-9]{4,5}$ ]] || [ "$PORT" -lt 1024 ] || [ "$PORT" -gt 65535 ]; then
        die "the port $PORT is not 1024-65535"
    fi
    prefix_ok "$PREFIX" || die "the prefix '$PREFIX' breaks the issuer path rule: /segment..., each of A-Z a-z 0-9 - . _ ~, none . or .., no trailing /"
    local f
    for f in "$ROOT$CONF"/apps/*.env; do
        if [ ! -f "$f" ] || [ "$f" = "$ROOT$ENVF" ]; then
            continue
        fi
        [ "$(env_port "$f")" != "$PORT" ] || die "the port $PORT is taken: ${f#"$ROOT"} listens on it"
        if [ "$(env_url_host "$f")" = "$HOST" ] && [ "$(env_prefix "$f")" = "$PREFIX" ]; then
            die "the prefix $PREFIX is taken: ${f#"$ROOT"} serves under it"
        fi
        [ "$(site_prefix "$ROOT$CONF/sites/$(basename "$f" .env).caddy")" != "$PREFIX" ] \
            || die "the prefix $PREFIX is taken: $CONF/sites/$(basename "$f" .env).caddy serves under it"
        [ -z "$APP_HOST" ] || [ ! -f "$ROOT$CONF/hosts/$(basename "$f" .env).caddy" ] \
            || ! grep -qF "http://$APP_HOST:" "$ROOT$CONF/hosts/$(basename "$f" .env).caddy" \
            || die "the name $APP_HOST is taken: ${f#"$ROOT"}'s app is served at it"
    done
}

# ---- launchd and the health check -------------------------------------------------

loaded() { launchctl print "system/$LABEL" > /dev/null 2>&1; }

# bootout returns before the job has stopped, and a bootstrap sent then fails (mac_setup.sh reload_job).
unload() {
    local n=0
    launchctl bootout "system/$LABEL" 2>/dev/null
    while loaded && [ $n -lt 30 ]; do
        sleep 1
        n=$((n + 1))
    done
}

# Through Caddy on this Mac (--resolve), so it checks the proxy, the certificate and the app, whatever DNS says.
health() {
    # The app's answer through Caddy must be the answer the app gives itself on 127.0.0.1: a 200 alone
    # proves nothing (a Caddyfile from before its 404 answered every path no app serves), and the body is
    # the app's own (cbase serve's "ok cbase ..." or the app's /health, openloops' "openloops ok"). Asked
    # once a second up to $1 times: the snippet's reload and the app's start take a moment.
    local url="https://$HOST$PREFIX/health" direct="http://127.0.0.1:$PORT/health" n=0 pc dc pb db
    # In tunnel mode (mac_tunnel.sh) Caddy is asked through the tunnel's door: its 443 certificate may have run out,
    # with nothing to renew it through the router, and the door serves the same site.
    [ ! -s "$ROOT$CONF/tunnel" ] || url="http://$DOOR$PREFIX/health (the tunnel's door, Host $HOST)"
    while [ $n -lt "$1" ]; do
        dc="$(curl -sS -m 5 -o "$STAGE/direct" -w '%{http_code}' "$direct" 2>/dev/null)" || dc=000
        if [ -s "$ROOT$CONF/tunnel" ]; then
            pc="$(curl -sS -m 5 -o "$STAGE/public" -w '%{http_code}' -H "Host: $HOST" "http://$DOOR$PREFIX/health" 2>/dev/null)" || pc=000
        else
            pc="$(curl -sS -m 5 -o "$STAGE/public" -w '%{http_code}' --resolve "$HOST:443:127.0.0.1" "$url" 2>/dev/null)" || pc=000
        fi
        db="$(head -c 200 "$STAGE/direct" 2>/dev/null)"
        pb="$(head -c 200 "$STAGE/public" 2>/dev/null)"
        if [ "$dc" = 200 ] && [ "$pc" = 200 ] && [ -n "$db" ] && [ "$db" = "$pb" ]; then
            echo "$url: ok, $pb"
            return 0
        fi
        n=$((n + 1))
        if [ $n -lt "$1" ]; then
            sleep 1
        fi
    done
    if [ "$dc" != 200 ]; then
        echo "$url: the app itself answers $dc on $direct after $1 tries (\"${db:0:80}\"); the log is $LOG"
    elif [ "$pc" = 200 ]; then
        echo "$url: public 200 \"${pb:0:80}\" is not the app's own answer \"${db:0:80}\": is the Caddy snippet loaded?"
    else
        echo "$url: public $pc \"${pb:0:80}\" after $1 tries, while the app answers 200 on $direct: is the Caddy snippet loaded?"
    fi
    return 1
}

# The app at its own name (a host site): its answer through the tunnel's door, asked on this Mac with the name as Host,
# must be the app's own, as health() asks of the public name. Without a host site there is nothing to ask.
door_health() {
    local name direct="http://127.0.0.1:$PORT/health" n=0 hc dc hb db
    [ -f "$ROOT$HSNIP" ] || return 0
    name="$(sed -n 's|^http://\([^:]*\):8780 {$|\1|p' "$ROOT$HSNIP" | head -1)"
    [ -n "$name" ] || { echo "$HSNIP names no site on the tunnel's door"; return 1; }
    while [ $n -lt "$1" ]; do
        dc="$(curl -sS -m 5 -o "$STAGE/direct" -w '%{http_code}' "$direct" 2>/dev/null)" || dc=000
        hc="$(curl -sS -m 5 -o "$STAGE/door" -w '%{http_code}' -H "Host: $name" "http://$DOOR/health" 2>/dev/null)" || hc=000
        db="$(head -c 200 "$STAGE/direct" 2>/dev/null)"
        hb="$(head -c 200 "$STAGE/door" 2>/dev/null)"
        if [ "$dc" = 200 ] && [ "$hc" = 200 ] && [ -n "$db" ] && [ "$db" = "$hb" ]; then
            echo "$name (the tunnel's door, http://$DOOR/health): ok, $hb"
            return 0
        fi
        n=$((n + 1))
        if [ $n -lt "$1" ]; then
            sleep 1
        fi
    done
    echo "$name (the tunnel's door, http://$DOOR/health): $hc \"${hb:0:80}\", while the app answers $dc \"${db:0:80}\": is the host site loaded?"
    return 1
}

# The end of install, upgrade and status: an app with a host site asks its own name at the tunnel's door, and no other
# name. An app with no host site asks the public name and its prefix. Asked once a second up to $1 times.
app_health() {
    if [ -f "$ROOT$HSNIP" ]; then
        door_health "$1"
    else
        health "$1"
    fi
}

reload_caddy() {
    if [ -n "$ROOT" ]; then
        echo "skipped under --root: caddy reload --config $CADDYFILE --adapter caddyfile"
        return
    fi
    # The Caddyfile is read here, so it gets the environment Caddy's plist gives it (the access log is under HOME).
    HOME="$CADDY_HOME" CBASE_MAC_DOMAIN="$HOST" "$CADDY" reload --config "$CADDYFILE" --adapter caddyfile \
        || die "caddy reload failed; Caddy keeps the config it had"
}

# The main Caddyfile with the sites as they would be: the others as they are, this app's from $1 (empty: it has no
# site under the public name) and its host site from $2, when given. A copy in the stage directory, so nothing live is touched; HOME is the stage too, so the access
# log validate opens is a scratch one.
validate_sites() {
    local f
    mkdir -p "$STAGE/sites" "$STAGE/hosts" "$STAGE/home"
    for f in "$ROOT$CONF"/sites/*.caddy; do
        [ -f "$f" ] && [ "$f" != "$ROOT$SNIP" ] && cp "$f" "$STAGE/sites/"
    done
    for f in "$ROOT$CONF"/hosts/*.caddy; do
        [ -f "$f" ] && [ "$f" != "$ROOT$HSNIP" ] && cp "$f" "$STAGE/hosts/"
    done
    [ -z "$1" ] || cp "$1" "$STAGE/sites/$NAME.caddy"
    if [ -n "${2:-}" ]; then
        cp "$2" "$STAGE/hosts/$NAME.caddy"
    elif [ -f "$ROOT$HSNIP" ]; then
        cp "$ROOT$HSNIP" "$STAGE/hosts/$NAME.caddy"
    fi
    sed -e 's|import /etc/cbase-mac/sites/\*\.caddy|import '"$STAGE"'/sites/*.caddy|' \
        -e 's|import /etc/cbase-mac/hosts/\*\.caddy|import '"$STAGE"'/hosts/*.caddy|' "$ROOT$CADDYFILE" > "$STAGE/Caddyfile"
    grep -qF "import $STAGE/hosts/*.caddy" "$STAGE/Caddyfile" || die "could not point a copy of $CADDYFILE at the staged hosts"
    [ "$PUBLIC_SITES" = 0 ] || grep -qF "import $STAGE/sites/*.caddy" "$STAGE/Caddyfile" || die "could not point a copy of $CADDYFILE at the staged sites"
    if ! HOME="$STAGE/home" CBASE_MAC_DOMAIN="$HOST" "$CADDY" validate --config "$STAGE/Caddyfile" --adapter caddyfile \
        > "$STAGE/validate.out" 2>&1; then
        tail -5 "$STAGE/validate.out" >&2
        die "caddy validate refused the Caddyfile with ${1:-$HSNIP}; nothing was changed in Caddy"
    fi
}

# ---- the verbs -----------------------------------------------------------------------

do_install() {
    read_caddy_plist
    [ -n "$BINARY" ] || die "--binary PATH is needed"
    if [ ! -f "$BINARY" ] || [ ! -x "$BINARY" ]; then
        die "$BINARY is not an executable file"
    fi
    APP_USER=${APP_USER:-${SUDO_USER:-$(id -un)}}
    if ! [[ $APP_USER =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]] || ! id -u "$APP_USER" > /dev/null 2>&1; then
        die "no user '$APP_USER'"
    fi
    [ "$APP_USER" != root ] || die "the app runs as a user, not root: pass --user"
    APP_GROUP="$(id -gn "$APP_USER")"
    settle_port_and_prefix
    if [ -n "$APP_HOST" ]; then
        [[ $APP_HOST =~ ^[a-z0-9]([a-z0-9-]{0,62}\.)+[a-z]{2,63}$ ]] || die "--host '$APP_HOST' is not a lowercase hostname"
        [ "$APP_HOST" != "$HOST" ] || die "--host $APP_HOST is the public name itself: the app is under its prefix there"
        PUBLIC_URL="https://$APP_HOST"
        ORIGINS="https://$APP_HOST${HOST:+,https://$HOST}"
    else
        [ "$PUBLIC_SITES" = 1 ] || die "$CADDYFILE serves apps at their own names only: pass --host NAME"
        PUBLIC_URL="https://$HOST$PREFIX"
    fi
    [ -x "$CADDY" ] || die "$CADDY is missing: brew install caddy"
    if [ -n "$APP_HOST" ] && ! grep -qF "$HOSTS_IMPORT" "$ROOT$CADDYFILE" 2>/dev/null; then
        die "$CADDYFILE does not $HOSTS_IMPORT: re-run mac_setup.sh to install the current mac_Caddyfile"
    fi
    if [ "$PUBLIC_SITES" = 0 ]; then
        :
    elif ! grep -qF "$SITES_IMPORT" "$ROOT$CADDYFILE" 2>/dev/null; then
        die "$CADDYFILE does not $SITES_IMPORT: re-run mac_setup.sh to install the current mac_Caddyfile"
    fi
    local me="$APP_USER:$APP_GROUP" bin_changed plist_changed

    if [ "$PUBLIC_SITES" = 1 ]; then
        step "$NAME: $BIN, its data in $DATA (user $APP_USER), port $PORT, https://$HOST$PREFIX${APP_HOST:+ and https://$APP_HOST}"
    else
        step "$NAME: $BIN, its data in $DATA (user $APP_USER), port $PORT, https://$APP_HOST"
    fi
    ensure_dir 755 root:wheel /usr/local/cbase
    ensure_dir 755 root:wheel "$APP_DIR"
    ensure_dir 755 root:wheel "$APP_DIR/bin"
    ensure_dir 700 "$me" "$DATA"
    put_file "$BINARY" 755 root:wheel "$BIN"
    bin_changed=$CHANGED

    step "The env file: $ENVF"
    ensure_dir 755 root:wheel "$CONF/apps"
    if [ -f "$ROOT$ENVF" ]; then
        set_mode 600 "$me" "$ENVF"
        echo "kept as it is (mac_app.sh never rewrites it):"
    else
        SECRET="$(openssl rand -hex 32)"
        [[ $SECRET =~ ^[0-9a-f]{64}$ ]] || die "openssl rand gave no secret"
        fill mac_app.env > "$STAGE/env"
        # At its own name the issuer is that name, and the page still served under the public name's prefix opens its
        # socket from the public name's origin: both are allowed (serve's own origin always is, so listing it costs
        # nothing and keeps the line the same in both phases of a move).
        [ -z "$APP_HOST" ] || echo "CBASE_ALLOWED_ORIGINS=$ORIGINS" >> "$STAGE/env"
        put_file "$STAGE/env" 600 "$me" "$ENVF"
        echo "written, with a new CBASE_JWT_SECRET; check every key:"
    fi
    sed -n 's/^\(CBASE_JWT_SECRET\)=.\{1,\}$/\1=(set)/; s/^\(CBASE_JWT_SECRET\)=$/\1=(empty: fill it, openssl rand -hex 32)/; /^[A-Z_]*=/s/^/  /p' "$ROOT$ENVF"
    # A move to its own name, in two phases, each an edit of the env file (sudo -e) and a restart of the job: first
    # both origins allowed, so the page's socket opens at either name while the issuer is still the old one; then,
    # once https://NAME answers from outside (mac_tunnel.sh), the issuer.
    if [ -n "$APP_HOST" ] && [ "$(env_get CBASE_ALLOWED_ORIGINS "$ROOT$ENVF")" != "$ORIGINS" ]; then
        echo "WARN: phase 1 of the move to $APP_HOST, now (sudo -e $ENVF, then sudo launchctl kickstart -k system/$LABEL):"
        echo "        CBASE_ALLOWED_ORIGINS=$ORIGINS"
    fi
    if [ -n "$APP_HOST" ] && [ "$(env_get CBASE_PUBLIC_URL "$ROOT$ENVF")" != "https://$APP_HOST" ]; then
        echo "WARN: phase 2, once https://$APP_HOST answers from outside (mac_tunnel.sh install $APP_HOST): the issuer"
        echo "      (sudo -e $ENVF, then sudo launchctl kickstart -k system/$LABEL; then the connector at the new name):"
        echo "        CBASE_PUBLIC_URL=https://$APP_HOST"
    fi

    step "The log: $LOG, capped by the watchdog"
    ensure_dir 755 root:wheel /var/log/cbase-mac
    [ -f "$ROOT$LOG" ] || : > "$ROOT$LOG"
    set_mode 600 "$me" "$LOG"
    # newsyslog cannot rotate it: launchd keeps it open for the job, so the watchdog cuts it in place (mac_watchdog.sh).
    { cat "$ROOT$CAPPED" 2>/dev/null; grep -qxF "$LOG" "$ROOT$CAPPED" 2>/dev/null || echo "$LOG"; } > "$STAGE/capped"
    put_file "$STAGE/capped" 644 root:wheel "$CAPPED"

    step "The LaunchDaemon: $PLIST"
    fill mac_app.plist > "$STAGE/plist"
    plutil -lint "$STAGE/plist" > /dev/null || die "the plist from mac_app.plist does not pass plutil -lint"
    put_file "$STAGE/plist" 644 root:wheel "$PLIST"
    plist_changed=$CHANGED

    if [ "$PUBLIC_SITES" = 1 ]; then
        step "Caddy: $SNIP"
        ensure_dir 755 root:wheel "$CONF/sites"
        fill mac_app.caddy > "$STAGE/snippet"
        if [ -n "$APP_HOST" ]; then
            fill mac_app_host.caddy > "$STAGE/host"
            validate_sites "$STAGE/snippet" "$STAGE/host"
        else
            validate_sites "$STAGE/snippet"
        fi
        put_file "$STAGE/snippet" 644 root:wheel "$SNIP"
    else
        fill mac_app_host.caddy > "$STAGE/host"
        validate_sites "" "$STAGE/host"
    fi
    if [ -n "$APP_HOST" ]; then
        step "Caddy: $HSNIP (https://$APP_HOST through the tunnel's door)"
        ensure_dir 755 root:wheel "$CONF/hosts"
        put_file "$STAGE/host" 644 root:wheel "$HSNIP"
    fi

    step "Running it: system/$LABEL"
    if [ "$plist_changed" = 1 ] || ! loaded; then
        loaded && unload
        launchctl enable "system/$LABEL"
        launchctl bootstrap system "$ROOT$PLIST" || die "launchctl could not load $PLIST"
        echo "loaded"
    elif [ "$bin_changed" = 1 ]; then
        launchctl kickstart -k "system/$LABEL" || die "launchctl could not restart $LABEL"
        echo "restarted on the new binary"
    else
        echo "loaded and unchanged: left running"
    fi
    # Always: a run after a failed reload (or a failed bootstrap before it) finds the files already right, and must
    # still put them into the running Caddy.
    reload_caddy

    step "Health"
    app_health "$HEALTH_TRIES" || exit 1
}

do_upgrade() {
    read_caddy_plist
    [ -f "$ROOT$PLIST" ] || die "$NAME is not installed ($PLIST is missing): run install"
    [ -n "$BINARY" ] || die "--binary PATH is needed"
    if [ ! -f "$BINARY" ] || [ ! -x "$BINARY" ]; then
        die "$BINARY is not an executable file"
    fi
    PREFIX="$(site_prefix "$ROOT$SNIP")"
    PREFIX=${PREFIX:-$(env_prefix "$ROOT$ENVF")}
    PORT="$(env_port "$ROOT$ENVF")"

    step "$NAME: the binary $BIN"
    put_file "$BINARY" 755 root:wheel "$BIN"
    if [ "$CHANGED" = 1 ]; then
        echo "swapped"
    else
        echo "already this binary; restarting anyway"
    fi
    launchctl kickstart -k "system/$LABEL" || die "launchctl could not restart $LABEL: is it loaded? run install"

    step "Health"
    app_health "$HEALTH_TRIES" || exit 1
}

do_remove() {
    step "$NAME: out of Caddy"
    local appname=""
    [ ! -f "$ROOT$HSNIP" ] || appname="$(sed -n 's|^http://\([^:]*\):8780 {$|\1|p' "$ROOT$HSNIP" | head -1)"
    if [ -f "$ROOT$SNIP" ] || [ -f "$ROOT$HSNIP" ]; then
        read_caddy_plist
        rm -f "$ROOT$SNIP" "$ROOT$HSNIP"
        forget_owner "$SNIP"
        forget_owner "$HSNIP"
        reload_caddy
    fi
    step "$NAME: the job, its plist and its binary"
    loaded && unload
    rm -f "$ROOT$PLIST" "$ROOT$BIN"
    forget_owner "$PLIST"
    forget_owner "$BIN"
    rmdir "$ROOT$APP_DIR/bin" 2> /dev/null && forget_owner "$APP_DIR/bin"
    if [ -f "$ROOT$CAPPED" ]; then
        grep -vxF "$LOG" "$ROOT$CAPPED" > "$STAGE/capped"
        put_file "$STAGE/capped" 644 root:wheel "$CAPPED"
    fi
    # Its own name leaves the watchdog's list of tunnel names (the tunnel file); the tunnel's rule and the DNS record
    # are mac_tunnel.sh's and Cloudflare's, so what is left there is said.
    if [ -n "$appname" ] && [ -s "$ROOT$CONF/tunnel" ] && tail -n +2 "$ROOT$CONF/tunnel" | grep -qxF "$appname"; then
        awk -v n="$appname" 'NR == 1 || $0 != n' "$ROOT$CONF/tunnel" > "$STAGE/tunnel"
        put_file "$STAGE/tunnel" 644 root:wheel "$CONF/tunnel"
        local left
        left="$(tail -n +2 "$ROOT$CONF/tunnel" | tr '\n' ' ')"
        echo "$appname left the watchdog's tunnel names ($CONF/tunnel). The tunnel still routes it to Caddy's door, which"
        echo "now answers 404 there; delete the DNS record of $appname at Cloudflare, and:"
        if [ -n "${left// /}" ]; then
            echo "  sudo providers/local/ops/mac_tunnel.sh install ${left% } --replace"
        else
            echo "  sudo providers/local/ops/mac_tunnel.sh remove   (it was the tunnel's last name)"
        fi
    fi
    echo "Kept: the data in $DATA, the env file $ENVF and the log $LOG."
    echo "Delete them by hand once they are not wanted: rm -r $DATA $ENVF $LOG"
}

do_status() {
    read_caddy_plist
    [ -f "$ROOT$PLIST" ] || die "$NAME is not installed ($PLIST is missing)"
    PREFIX="$(site_prefix "$ROOT$SNIP")"
    PREFIX=${PREFIX:-$(env_prefix "$ROOT$ENVF")}
    PORT="$(env_port "$ROOT$ENVF")"
    step "system/$LABEL"
    launchctl print "system/$LABEL" 2>/dev/null | grep -E '^[[:space:]]*(state|pid|last exit code|runs) = ' \
        || echo "not loaded"
    step "$LOG (the last 20 lines)"
    tail -n 20 "$ROOT$LOG" 2>/dev/null
    step "Health"
    app_health 1
}

"do_$VERB"
