#!/bin/bash
# mac_setup_args_test.sh - what mac_setup.sh does with its command line before it touches the server, and which Caddyfile
# it installs. mac_setup.sh runs only as root on the server, so this test reads its arguments' refusals (they exit before
# any step runs, as any user) and checks its text for the one rule: only --public-name installs the public-name Caddyfile.
#
# Covered: the old command line (a public name as the second argument) is refused with a usage line and runs no step;
# --public-name without a name is refused; an unknown option is refused; mac_Caddyfile_public is named only inside the
# branch that tests the public name; a run with no public name removes /etc/cbase-mac/domain; no script, template or test
# of providers/local/ops names the old public name.
#
# Mutation checks: docs/mutation_checks/2026-12-13-old-name-cleanup.md.
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
setup="$here/mac_setup.sh"
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi; }

old="us-east-3.alexsave"".com"
out="$(bash "$setup" us-east-3 "$old" 2>&1)"; rc=$?
check "the old command line (a public name as second argument) is refused" "$rc $(printf '%s\n' "$out" | grep -c 'unknown argument')" "1 1"
check "the refusal runs no step" "$(printf '%s\n' "$out" | grep -c '==>')" "0"
out="$(bash "$setup" us-east-3 --public-name 2>&1)"; rc=$?
check "--public-name without a name is refused" "$rc $(printf '%s\n' "$out" | grep -c 'needs a name')" "1 1"
out="$(bash "$setup" us-east-3 --bogus 2>&1)"; rc=$?
check "an unknown option is refused" "$rc $(printf '%s\n' "$out" | grep -c 'unknown argument')" "1 1"

check "mac_Caddyfile_public is installed only in the branch that tests the public name" \
    "$(grep -B2 'CADDYFILE_SRC="\$HERE/mac_Caddyfile_public"' "$setup" | grep -c 'if \[ -n "\$DOMAIN" \]')" "1"
check "the default branch installs mac_Caddyfile" "$(grep -c 'CADDYFILE_SRC="\$HERE/mac_Caddyfile"$' "$setup")" "1"
check "a run with no public name removes the domain file" "$(grep -c 'rm -f "\$CONF_DIR/domain"' "$setup")" "1"
check "the plist gets CBASE_MAC_DOMAIN only when a public name is given" \
    "$(grep -B1 'plutil -insert EnvironmentVariables.CBASE_MAC_DOMAIN' "$setup" | grep -c 'if \[ -n "\$DOMAIN" \]')" "1"
check "the plist template names no public name" "$(grep -c 'CBASE_MAC_DOMAIN</key>' "$here/mac_caddy.plist")" "0"

check "no script, template, Caddyfile or test of providers/local/ops names the old public name (the runbook's record of the move aside)" \
    "$(grep -rIl -e "$old" "$here" --exclude=MAC_RUNBOOK.md | wc -l | tr -d ' ')" "0"

[ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"
