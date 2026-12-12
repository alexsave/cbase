#!/bin/bash
# mac_setup_lib.sh - the parts of mac_setup.sh that decide what goes into a file, sourced by it and tested on their own
# (test/mac_setup_lib_test.sh), since mac_setup.sh itself runs only as root on the server.

# capped_logs <user home> <the installed capped-logs file>: the list the watchdog caps, on stdout. The server's own
# logs, then every line another script added that is still its own kind: the apps' logs under /var/log/cbase-mac/
# (mac_app.sh) and the tunnel's (mac_tunnel.sh), each once.
capped_logs() {
    {
        printf '%s\n' "$1/Library/Logs/cbase-mac-claude.log" "$1/Library/Logs/cbase-mac-caddy.log" /var/log/cbase-mac-ssh.log
        grep -E '^/var/log/cbase-mac/|/Library/Logs/cbase-mac-tunnel\.log$' "$2" 2>/dev/null || true
    } | awk '!seen[$0]++'
}

# install_caddyfile <new Caddyfile> <installed path> <caddy> <public name> <scratch dir>: the new file goes in only once
# the real caddy validates it as it would run (the installed site files it imports, the public name; HOME in the
# scratch directory, so the access log validate opens is a scratch one). The installed file is kept beside it as
# <installed>.prev, for restore_caddyfile. Returns 1, leaving the installed file as it was, when validate refuses.
install_caddyfile() {
    mkdir -p "$5/home"
    if ! HOME="$5/home" CBASE_MAC_DOMAIN="$4" "$3" validate --config "$1" --adapter caddyfile > "$5/validate.out" 2>&1; then
        tail -5 "$5/validate.out" >&2
        return 1
    fi
    if [ -f "$2" ]; then
        cp -p "$2" "$2.prev" || return 1
    fi
    cp "$1" "$2.new" && chmod 644 "$2.new" && mv -f "$2.new" "$2"
}

# restore_caddyfile <installed path>: the file install_caddyfile kept, back in place; 1 when there is none.
restore_caddyfile() {
    [ -f "$1.prev" ] || return 1
    mv -f "$1.prev" "$1"
}

# public_route <public name> <conf dir>: how visitors reach the public name, which mac_setup.sh's Verify then checks:
# "tunnel" when the tunnel serves it (a name line of the tunnel file, after the tunnel's own name), "none" when the
# router cannot forward (no-router: Tailscale alone reaches it), else "router".
public_route() {
    if [ -s "$2/tunnel" ] && tail -n +2 "$2/tunnel" | grep -qxF "$1"; then
        echo tunnel
    elif [ -e "$2/no-router" ]; then
        echo none
    else
        echo router
    fi
}
