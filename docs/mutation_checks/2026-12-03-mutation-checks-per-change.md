# docs/mutation_checks.md closed, one file per change

tools/repo_gate_test.sh, run by `make check` (repo-gate).
- A line appended to docs/mutation_checks.md -> red: `docs/mutation_checks.md changed (sha256 ...): it is closed, so put the records in a file of their own in docs/mutation_checks/`.
- A file docs/mutation_checks/notes.md -> red: `docs/mutation_checks/notes.md is not named YYYY-MM-DD-<branch>.md`.
- Both restored -> `ok   repo_gate_test`.
