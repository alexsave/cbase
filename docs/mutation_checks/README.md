# Mutation checks, one file per change

Every test is mutation-checked: the code it covers is broken, the named assertion goes red, and the code is restored by rewriting it (never `git checkout`), with its objects deleted or touched, because make compares whole seconds.
Each record is one line: the file, the mutation, and the assertion that failed (or that the mutant was equivalent, and why).

A change records its mutants in a file of its own in this directory, named `YYYY-MM-DD-<branch>.md` (the day it was written and its branch), with one `#` heading that says what the change is.
A change never edits another change's file, so two changes made side by side never touch the same lines and never conflict here.
A later change to the same code adds its own file, and says in it which earlier record it replaces.

The records before 2026-12-03 are in docs/mutation_checks.md, which is closed.
To read everything in order: `cat docs/mutation_checks.md docs/mutation_checks/2*.md`.
