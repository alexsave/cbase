# oauth_client.sh: the stamp is compared from a file, not a process substitution (FLK2)

A clang `make check` failed once with `oauth_client.sh: line 59: echo: write error: Interrupted system call`, because `check_inputs` fed `stamp_text` to `diff` through `<(stamp_text)` and bash's echo builtin got EINTR on the pipe.
`check_inputs` now writes `stamp_text` once to a `mktemp` file and runs both diffs on it.

The loop is `heavy.sh ./loop.sh 200`, which runs `oauth_client_test.sh` 200 times beside six `yes > /dev/null`, and counts the runs whose output holds "Interrupted system call".
Before the fix it failed 2 of 200 runs, both with the EINTR write error.
After the fix it failed 0 of 200.

Each mutant was applied to client/hosts/cdom/oauth_client.sh, and the file restored byte for byte from a copy, then slept 1.2 s and touched.

- M1, `diff -u "$stamp" <(stamp_text)` back in the first diff: 0 of 200 under load went red, so the flake is too rare for one pipe to show in this many runs; the 2 of 200 before the fix is the evidence that the pipe is the cause.
- M2, `check_inputs` diffs against an empty temp file (`: > "$now"`): oauth_client_test.sh went red on the stamp-match assertions "the committed stamp: exit 1, not 0" and "equal bytes on the pin", and on every assertion that expects the stamp to match.
