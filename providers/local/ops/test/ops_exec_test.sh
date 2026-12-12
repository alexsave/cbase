#!/bin/bash
# ops_exec_test.sh - every script that a document or a comment tells the operator to start with `sudo <path>` is
# executable in git. sudo says "command not found" for a file without the mode, and the other tests start the scripts
# with bash, so they cannot see it.
#
# Mutation check: `git update-index --chmod=-x providers/local/ops/mac_tunnel.sh` -> "mac_tunnel.sh is executable in git".
set -u
cd "$(dirname "$0")/../../../.." || exit 1
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi; }

named="$(git grep -hoE 'sudo [^ ]*providers/local/ops/[a-z_]+\.(sh|command)' -- . | sed 's|.*/||' | sort -u)"
check "the documents name mac_app.sh, mac_setup.sh and mac_tunnel.sh" \
    "$(printf '%s\n' "$named" | grep -cxE 'mac_(app|setup|tunnel)\.sh')" 3
for s in $named; do
    check "$s is executable in git" "$(git ls-files -s "providers/local/ops/$s" | cut -c1-6)" 100755
done
[ $fails -eq 0 ] && echo "ops_exec_test.sh: all passed"
exit $((fails > 0))
