# Mutation checks: ci_llvm.sh bounds each toolchain step (ci-llvm-stall-timeout)

ci_llvm.sh's toolchain install, the second vector (run 47234726353: llvm.sh's own apt refresh stalled 29 minutes); the test is tools/ci_llvm_test.sh, run in CI's make check job.
Each mutant was applied alone and the test run under a GNU timeout stand-in on macOS (bash 3.2), red seen, the file restored, green seen.

- `bounded` without `timeout -k 10 "$s"` -> red at `a stalled attempt held bounded for 70 s (the bound is 2 s)`, `ran 1 attempts, not 2` and `an always-stalled command exited 0, not 124`.
- llvm.sh's run put back to a bare `retry 4` -> red at `a network step of the install is not bounded` and `not 4 bounded steps in the install`.
- `apt_acquire_conf` writing the value unquoted -> red at `apt_acquire_conf wrote: Acquire::Retries 3;`.
