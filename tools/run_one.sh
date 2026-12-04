#!/bin/sh
# run_one.sh <log> <command> - one test run of cbase.mk's RUN_ALL: the command (a quoted shell word, eval'd), its
# output into <log>, its exit status as ours. The run gets a directory of its own, $TMPDIR/cbase-run-XXXXXX, as its
# TMPDIR (so every tp_tempdir it and its children make is under it), and the directory goes when the run ends,
# however it ends: a crash, an ASan or UBSan abort, a signal or _exit runs no exit handler of the test's, and this
# removal does not need one.
#
# Two owners, two vectors: lib_proc.c's tp_tempdir removes a test's directories when the process that made them
# exits normally (a test run by hand, outside make, a failed check included); this removes what a run that did not
# exit normally left. tools/run_one_test.sh proves this one, core/test/unit_tempdir.c the other.
set -u
log=$1
cmd=$2
base=${TMPDIR:-/tmp}
run=$(mktemp -d "${base%/}/cbase-run-XXXXXX") || { echo "run_one: cannot make a run directory under $base" > "$log"; exit 1; }
rc=0
(TMPDIR=$run; export TMPDIR; eval "$cmd") > "$log" 2>&1 || rc=$?
rm -rf "$run"
exit $rc
