#!/bin/bash
# mac_network_test.sh - nothing the Mac server runs or its runbook says holds the address of one house or provider, so
# a new provider, router or LAN address needs no change to any file: every IPv4 address written in
# providers/local/ops/mac_* and MAC_RUNBOOK.md is one of the few that belong to no house, and no global IPv6 address
# is written at all.
#
# Allowed: 127.0.0.1 (loopback), 1.1.1.1 (the public resolver), 100.64.0.0 (Tailscale's range), and in the runbook
# 100.79.167.97 (the Mac's Tailscale address, which follows the Mac, not the house).
#
# Mutation checks (each made on a copy, the test red on the assertion named): a LAN address written into mac_tunnel.yml,
# a public address into MAC_RUNBOOK.md, or 100.79.167.97 into mac_watchdog.sh -> "no file holds a house's address"; a
# 2601: address into mac_pf.conf -> "no file holds a global IPv6 address".
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi; }

files=("$here"/mac_* "$here/MAC_RUNBOOK.md")
check "the Mac server's files are there to read" "$([ ${#files[@]} -ge 18 ] && echo yes)" "yes"
found=""
for f in "${files[@]}"; do
    n="$(basename "$f")"
    while IFS= read -r a; do
        case "$a" in
            127.0.0.1|1.1.1.1|100.64.0.0) continue ;;
            100.79.167.97) [ "$n" != MAC_RUNBOOK.md ] || continue ;;
        esac
        found="$found$n:$a "
    done < <(grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' "$f" | sort -u)
done
check "no file holds a house's address" "$found" ""
check "no file holds a global IPv6 address" "$(grep -lE '(^|[^0-9a-fA-F:])[23][0-9a-fA-F]{3}:[0-9a-fA-F]{1,4}:' "${files[@]}")" ""

[ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"
