# aws_resident_test: a signal only once the held call is inside the fake's gather (flk1-aws-resident-int)

One run of gcc-16 `make -j4 check` on a Mac failed "INT: the client ended with status 0, not 130".
It did not come back in 201 runs: 100 rounds of the TERM and INT cases alone on an idle Mac, 100 beside a full gcc-16 `make -j4 check`, and the whole test inside that check.
The test waited for the server's handler (a child of the resident server), which says only that the call was accepted, not that the CLI was held in the fake, so the signal could land anywhere from the CLI's start to its GetObject.
Now the fake answers `GET /_fake/gather` ("held H want W"), and the non-gap cases signal only once it says held 1; the gap cases, whose child is held before its handlers and never reaches the fake first, still wait for the handler.
A status other than 128 + the signal now prints the gather's state, the fake's calls since the signal and the call's stderr.

Each mutant was applied alone and restored from a copy:

- A 1.5 s sleep in aws_resident.py child() after its handlers are set, before the CLI runs (so before its GetObject), with the barrier: `aws_resident_test: ok (17 checks)`.
- The same sleep with the barrier removed (`if false`): "INT: the client ended with status 255, not 130", after "--- the gather now: held 0 want 2" (the signal landed before the CLI reached the fake).
- The barrier removed, no sleep: ok, so the window is a matter of timing, which the barrier closes.
- Restored: ok.
