# The OAuth pages' client held to its inputs everywhere and to its bytes on one pinned toolchain (rb1-oauth-client-pin)

check-oauth-client rebuilt core/src/oauth/oauth_client.html and compared it byte for byte on whatever clang the machine had.
The bytes depend on the toolchain's point release: Homebrew clang/LLD 23.1.5 (arm64) and apt.llvm.org 23.1.6 (x86_64, CI) build 35018 B, and Homebrew 23.1.7 (arm64) builds 37878 B, from the same sources and the same cdom pin (2b08f412).
So the check went red on a newer Mac for no change in the tree, and CI, which installed whatever 23.x apt.llvm.org served, would have gone red the day apt moved.

The rule now has one owner, client/hosts/cdom/oauth_client.sh:
- `inputs`, with no toolchain, in every `make check` (the top-level Makefile's `oauth-client-inputs` and the client's `check-oauth-client-inputs`): the sha256 of each input, the cdom pin, the toolchain pin and the file itself, against core/src/oauth/oauth_client.inputs, which gen-oauth-client writes.
- `bytes`, in check-oauth-client: the stamp, then the rebuilt bytes on the pin (tools/wasm_toolchain, 23.1.6, the one home of the version); off the pin it fails under CI=true and prints one skip line anywhere else.
- tools/ci_llvm.sh installs exactly that release from LLVM's release tarball, pinned by the SHA-256 GitHub publishes for each asset, and stops when its clang is not the pin; apt.llvm.org's index keeps only the newest 23.x, so apt cannot pin a point release.

The test is client/hosts/cdom/oauth_client_test.sh (in the client's `make check`), on a scratch copy of the files the rule reads and a fake clang and wasm-ld that only print a version.
Each mutant was applied alone to oauth_client.sh, the test run, and the file restored from a copy:

- the CI branch never taken (`if false`) -> "off the pin under CI: exit 0, not 1", "wasm-ld alone off the pin under CI: exit 0, not 1", "clang alone off the pin under CI: exit 0, not 1".
- the file's own hash left out of the stamp -> "the file edited by hand: exit 0, not 1" (and "the committed stamp", whose format changed).
- the bytes never compared -> "other built bytes on the pin: exit 0, not 1".
- the inputs left out of the stamp -> "an input edited without a regeneration: exit 0, not 1" and "an input edited, on the pin: exit 0, not 1" (and "the committed stamp").
- the toolchain held by clang's version alone, wasm-ld's ignored -> "wasm-ld alone off the pin under CI: exit 0, not 1".

The same cases by hand on the real tree: login.c edited without a regeneration, and one byte of oauth_client.html edited, each make `make oauth-client-inputs` exit 1 naming the file.
CI's half (the tarball install, and the byte check on 23.1.6 from that tarball) has not run: CI is off until one final run, which is the first to do the byte check.
Its failure branch under CI=true is held here by the fake toolchain (the first and fifth mutants above).

check-oauth-client ran `make clean page` as one run, which under -j4 built the page while clean deleted its build/ ("page.html: cannot read the string table build/login.wasm.lits").
`make -j4 -C client check-oauth-client`, five times each: the old recipe failed once, the two runs (clean, then page) never.

The makefiles: the build's MAKEFILE_LIST (`make -pn page` in oauth_login/) is its Makefile, cdom's cdom.mk (under the pin) and client/client.mk, so client.mk is an input, and the variables host.mk gives the build (its `OAUTH_LOGIN_MAKE` line) are a line of the stamp.
`check-oauth-client` holds the list (`oauth_client.sh makefiles`): a makefile that is neither cdom's nor an input fails it.
Each mutant was applied alone to oauth_client.sh and restored from a copy:

- client/client.mk left out of INPUTS -> "a flag in client.mk changed: exit 0, not 1" and "the build's makefiles: exit 1, not 0" (the build reads client/client.mk).
- the invocation line left out of the stamp -> "the invocation in host.mk changed: exit 0, not 1".
- cdom's makefiles not skipped -> "the build's makefiles: exit 1, not 0".
- the makefiles check never failing -> "a makefile that is not an input: exit 0, not 1" (tools/wasm_cc.mk).

The environment: cdom.mk's defaults are `?=` (CDOM_OPT -Oz and eleven more), so a CDOM_OPT in the environment, or on the command line of the make above (MAKEFLAGS), reached the build without changing the stamp.
host.mk now runs the build under `env -i` with PATH, HOME and TMPDIR alone, so only the variables on its `OAUTH_LOGIN_MAKE` line reach it, and that line is stamped.
`check-oauth-client-env` (in check-host-cdom) runs the build's `make -pn` with CDOM_OPT=-O2 in the environment and on the parent's command line, and wants cdom.mk's own value back.
Each mutant was applied alone to host.mk and restored from a copy:

- the clean environment removed -> "the build read CDOM_OPT '-O2' from outside, not cdom.mk's own '-Oz'".
- `env -u CDOM_OPT` in its place, MAKEFLAGS kept -> the same line (the command-line override alone reaches the build).

Built in the clean environment on 23.1.5, login.html is the committed file byte for byte (35018 B).
