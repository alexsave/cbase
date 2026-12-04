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
    TMPDIR=$base bash "$run_one" "$log" "$cmd" || rc=$?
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

# A run that reads stdin ends at once: its stdin is /dev/null. A job of its own (set -m) that read the terminal would
# stop on SIGTTIN for good; here run_one's stdin is a pipe held open for 60 s, which would block the read the same way.
stdin_case() {
    local base="$outer/stdin" log="$outer/stdin.log" fifo="$outer/stdin.fifo" rc=0
    mkdir "$base"
    mkfifo "$fifo"
    sleep 60 > "$fifo" &   # the writer that holds run_one's stdin open
    local writer=$! t0=$SECONDS
    TMPDIR=$base bash "$run_one" "$log" 'read x; echo "read ended: [$x]"' < "$fifo" || rc=$?
    local took=$((SECONDS - t0)) left
    left=$(find "$base" -mindepth 1 | wc -l | tr -d ' ')
    kill "$writer" 2> /dev/null
    wait "$writer" 2> /dev/null
    if [ $took -gt 10 ] || ! grep -q 'read ended: \[\]' "$log"; then
        echo "FAIL stdin: the run's read took $took s (want at once, from /dev/null): $(cat "$log")"; fails=$((fails + 1))
    elif [ "$left" != 0 ]; then
        echo "FAIL stdin: $left entries left under the base"; fails=$((fails + 1))
    else
        echo "ok   stdin: the read ended at once (exit $rc), nothing left"
    fi
}
stdin_case

# A signal to run_one.sh itself mid-run (make check stopped with kill, or its terminal closed): the run directory goes,
# and run_one dies of that same signal. The command is still running when the signal comes.
sig_cases=0
signal_case() {
    local sig=$1 want=$2 base="$outer/sig$1" log="$outer/sig$1.log" n=0 rc=0
    mkdir "$base"
    # The run's sleep carries a duration no other process has: 30 s and this test's pid and case as a fraction, so the
    # check below finds this run's sleep, never another agent's or an earlier case's.
    sig_cases=$((sig_cases + 1))
    local mark="30.$$0$sig_cases"
    TMPDIR=$base bash "$run_one" "$log" "mkdir \"\$TMPDIR/x\" && echo started > \"\$TMPDIR/x/f\" && sleep $mark" &
    local pid=$!
    until [ -n "$(find "$base" -name f 2>/dev/null)" ] || [ $n -gt 100 ]; do sleep 0.05; n=$((n + 1)); done
    local t0=$SECONDS
    kill -s "$sig" "$pid"
    wait "$pid" 2> /dev/null || rc=$?
    # At once, not when the command would have ended (its sleep is 30 s).
    if [ $((SECONDS - t0)) -gt 10 ]; then echo "FAIL sig$sig: run_one took $((SECONDS - t0)) s to stop"; fails=$((fails + 1)); fi
    local left
    left=$(find "$base" -mindepth 1 | wc -l | tr -d ' ')
    # The run's own grandchild (its sleep) goes with its process group.
    n=0; while pgrep -fx "sleep $mark" > /dev/null && [ $n -lt 40 ]; do sleep 0.05; n=$((n + 1)); done
    if pgrep -fx "sleep $mark" > /dev/null; then
        echo "FAIL sig$sig: the run's sleep ($mark) outlived it"; fails=$((fails + 1))
        pkill -fx "sleep $mark"
    fi
    if [ "$rc" != "$want" ]; then echo "FAIL sig$sig: run_one exited $rc, want $want (died of SIG$sig)"; fails=$((fails + 1)); fi
    if [ "$left" != 0 ]; then
        echo "FAIL sig$sig: $left entries left under the base:"; find "$base" -mindepth 1 | sed 's/^/    /'
        fails=$((fails + 1))
    else
        echo "ok   sig$sig: exit $rc, nothing left"
    fi
}
# Job control, so the run_one started in the background keeps SIGINT (a plain background job starts with it ignored,
# where make check in a terminal is in the foreground and gets Ctrl-C's).
set -m
signal_case INT 130
signal_case TERM 143
signal_case HUP 129
set +m

if [ "$fails" != 0 ]; then echo "run_one_test: $fails failed"; exit 1; fi
echo "run_one_test: ok"
