#!/usr/bin/env bash
# run_one_test.sh <unit_tempdir binary> - tools/run_one.sh leaves no directory behind, however the run ends.
#
# Each case runs one command through run_one.sh with TMPDIR at a fresh base of this test's own, then counts what is
# left in the base: nothing, every time. The crash cases are the point: unit_tempdir --abort makes two directories
# with tp_tempdir and calls abort() (as an ASan or UBSan failure ends a test), so no exit handler runs; a shell that
# makes a directory and SIGKILLs itself is the other. A passing run and a failing one leave nothing either, and the
# run's TMPDIR is a cbase-run-* directory under the base.
set -u
unit=${1:?usage: run_one_test.sh <path to build/test/unit_tempdir>}
here=$(cd "$(dirname "$0")" && pwd)
run_one="$here/run_one.sh"
fails=0
outer=$(mktemp -d "${TMPDIR:-/tmp}/run_one_test.XXXXXX") || exit 1   # this test's own; removed below
trap 'rm -rf "$outer"' EXIT

# case <name> <want exit: 0 or nonzero> <command>
case_() {
    local name=$1 want=$2 cmd=$3 base="$outer/$1" log="$outer/$1.log" rc=0
    mkdir "$base"
    TMPDIR=$base sh "$run_one" "$log" "$cmd" || rc=$?
    local left
    left=$(find "$base" -mindepth 1 | wc -l | tr -d ' ')
    if [ "$want" = 0 ] && [ "$rc" != 0 ]; then echo "FAIL $name: exit $rc, want 0"; fails=$((fails + 1)); fi
    if [ "$want" != 0 ] && [ "$rc" = 0 ]; then echo "FAIL $name: exit 0, want a failure"; fails=$((fails + 1)); fi
    if [ "$left" != 0 ]; then
        echo "FAIL $name: $left entries left under the base:"; find "$base" -mindepth 1 | sed 's/^/    /'
        fails=$((fails + 1))
    else
        echo "ok   $name: exit $rc, nothing left"
    fi
}

case_ abort nonzero "'$unit' --abort"
grep -q 'cbase-run-.*/cbase-test-' "$outer/abort.log" \
    || { echo "FAIL abort: the run made no tp_tempdir under its run directory:"; cat "$outer/abort.log"; fails=$((fails + 1)); }
# Its own shell, so $$ is the process that dies (in run_one's subshell, $$ would name run_one itself).
case_ sigkill nonzero "sh -c 'mkdir \"\$TMPDIR/x\" && echo data > \"\$TMPDIR/x/f\" && kill -KILL \$\$'"
case_ passes 0 'mkdir "$TMPDIR/y" && echo "$TMPDIR"'
case "$(cat "$outer/passes.log")" in
"$outer/passes/cbase-run-"*) ;;
*) echo "FAIL passes: TMPDIR was $(cat "$outer/passes.log"), not a cbase-run-* under the base"; fails=$((fails + 1)) ;;
esac
case_ fails nonzero 'mkdir "$TMPDIR/z" && exit 3'

if [ "$fails" != 0 ]; then echo "run_one_test: $fails failed"; exit 1; fi
echo "run_one_test: ok"
