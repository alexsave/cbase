#!/usr/bin/env bash
# run_one.sh <log> <command> - one test run of cbase.mk's RUN_ALL: the command (a quoted shell word, eval'd), its
# output into <log>, its exit status as ours. The run gets a directory of its own, $TMPDIR/cbase-run-XXXXXX, as its
# TMPDIR (so every tp_tempdir it and its children make is under it), and the directory goes when the run ends,
# however it ends: a crash, an ASan or UBSan abort, a signal or _exit runs no exit handler of the test's, and this
# removal does not need one. If run_one itself is stopped (Ctrl-C or a kill of make check, a closed terminal: INT,
# TERM, HUP), it ends the run's whole process group, removes the directory and dies of the same signal, so the caller
# still sees it.
#
# The run is a job of its own (set -m: its own process group, so stop() reaches its grandchildren, and the signals of
# a plain background job, which would start the test with SIGINT ignored, are left as they are), waited for in the
# background so a signal is handled at once (a foreground command would hold the trap until it ended). bash, not sh:
# dash turns job control off without a terminal.
#
# Two owners, two vectors: lib_proc.c's tp_tempdir removes a test's directories when the process that made it exits
# normally (a test run by hand, outside make, a failed check included); this removes what a run that did not exit
# normally left. tools/run_one_test.sh proves this one, core/test/unit_tempdir.c the other.
set -u
log=$1
cmd=$2
base=${TMPDIR:-/tmp}
run=$(mktemp -d "${base%/}/cbase-run-XXXXXX") || { echo "run_one: cannot make a run directory under $base" > "$log"; exit 1; }
set -m
# stdin is /dev/null: a job of its own that read the terminal would stop on SIGTTIN for good.
(TMPDIR=$run; export TMPDIR; eval "$cmd") < /dev/null > "$log" 2>&1 &
child=$!
exec 2> /dev/null   # bash's job notices ("Done", "Terminated") are not the run's output; the run's is in <log>
stop() {   # stop <signal>: end the run's process group, remove the directory, die of <signal>
    kill -TERM -- "-$child" || kill -TERM "$child"
    wait "$child"
    rm -rf "$run"
    trap - "$1"
    kill -s "$1" $$
}
trap 'stop INT' INT
trap 'stop TERM' TERM
trap 'stop HUP' HUP
rc=0
wait "$child" || rc=$?
trap - INT TERM HUP
rm -rf "$run"
exit $rc
