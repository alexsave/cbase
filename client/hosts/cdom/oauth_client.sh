#!/usr/bin/env bash
# oauth_client.sh - the one owner of the rule that keeps core/src/oauth/oauth_client.html (the OAuth pages'
# browser client, a build product the server embeds) true to its sources.
#
# The file's bytes depend on the wasm32 toolchain's exact release (measured: Homebrew clang/LLD 23.1.5 and
# apt.llvm.org 23.1.6 build 35018 B, Homebrew 23.1.7 builds 37878 B, from the same sources and cdom). So
# there are two checks, and each says only what it can prove:
#
#   inputs  needs no toolchain, runs everywhere (the top-level `make check` too): the sha256 of every input
#           (INPUTS below), the cdom pin and the toolchain pin, against core/src/oauth/oauth_client.inputs,
#           which gen writes beside the file. An input changed and the file not regenerated is red anywhere.
#   bytes   the file built again from scratch and compared byte for byte, on the pinned toolchain only
#           (tools/wasm_toolchain, the one home of the version, which tools/ci_llvm.sh installs exactly).
#           Another clang or wasm-ld is a failure under CI (CI=true, which GitHub Actions sets), where the
#           pin is the job's own, and one line saying the byte check was skipped anywhere else.
#
#   bash oauth_client.sh inputs <cbase root>
#   bash oauth_client.sh bytes  <cbase root> <wasm cc> <built login.html>
#   bash oauth_client.sh stamp  <cbase root> <wasm cc>      (gen: writes the .inputs file)
#   bash oauth_client.sh makefiles <cbase root> <cdom dir> <makefile...>
#           every makefile the oauth_login build reads (its MAKEFILE_LIST, which check-oauth-client asks it
#           for) is cdom's (under the cdom pin) or in INPUTS; one in neither fails.
#
# host.mk's gen-oauth-client and check-oauth-client call it; the top-level Makefile's check calls `inputs`.
set -euo pipefail

mode="$1"
root="$2"
# The cdom pin is host.mk's CDOM_PIN, read from it, so it has one home.
pin="$(sed -n 's/^CDOM_PIN *:= *//p' "$root/client/hosts/cdom/host.mk")"
[ -n "$pin" ] || { echo "oauth-client: no CDOM_PIN in $root/client/hosts/cdom/host.mk" >&2; exit 2; }
html="$root/core/src/oauth/oauth_client.html"
stamp="$root/core/src/oauth/oauth_client.inputs"
toolchain="$(tr -d ' \n' < "$root/tools/wasm_toolchain")"

# Every file the client's bytes are made from, besides cdom (its pin) and the toolchain (its pin). Its makefiles
# are the build's MAKEFILE_LIST less cdom's own (the makefiles mode holds that).
INPUTS=(
    client/hosts/cdom/oauth_login/login.c
    client/hosts/cdom/oauth_login/page.html
    client/hosts/cdom/oauth_login/Makefile
    client/client.mk
    lib/b64/b64.c
    lib/b64/b64.h
)

sha() {
    if command -v sha256sum > /dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
    else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# The stamp as gen writes it: one line per input, then the two pins, then the file's own hash.
stamp_text() {
    local f
    for f in "${INPUTS[@]}"; do echo "$(sha "$root/$f")  $f"; done
    echo "cdom $pin"
    # how host.mk runs the build: the variables it sets on the build's command line
    echo "invocation $(sed -n 's/^OAUTH_LOGIN_MAKE *= *//p' "$root/client/hosts/cdom/host.mk")"
    echo "toolchain $toolchain"
    echo "$(sha "$html")  core/src/oauth/oauth_client.html"
}

# "X.Y.Z" of the toolchain wasm_cc names: its clang and the wasm-ld it links with, or a line saying which.
toolchain_of() {
    local cc="$1" c l ld
    c="$("$cc" --version 2> /dev/null | head -1 | sed -n 's/.*clang version \([0-9][0-9.]*\).*/\1/p')"
    ld="$("$cc" --target=wasm32 -print-prog-name=wasm-ld 2> /dev/null || true)"
    l="$("$ld" --version 2> /dev/null | head -1 | sed -n 's/.*LLD \([0-9][0-9.]*\).*/\1/p')"
    echo "clang ${c:-unknown} / wasm-ld ${l:-unknown}"
}

check_inputs() {
    if [ ! -f "$stamp" ]; then
        echo "oauth-client: $stamp is missing: run make -C client gen-oauth-client" >&2; return 1
    fi
    # The stamp as it is now goes to a file, then both diffs read files: a bash echo feeding a process
    # substitution's pipe can be cut short by a signal (EINTR, "echo: write error"), a file write is not.
    local now
    now="$(mktemp "${TMPDIR:-/tmp}/oauth_client_stamp.XXXXXX")" || { echo "oauth-client: cannot make a temp file" >&2; return 1; }
    stamp_text > "$now"
    if ! diff -u "$stamp" "$now" > /dev/null; then
        echo "oauth-client: core/src/oauth/oauth_client.html is not what its inputs make (these changed since it was generated):" >&2
        diff "$stamp" "$now" | sed -n 's/^> /  now: /p' >&2 || true
        echo "oauth-client: run make -C client gen-oauth-client on clang and wasm-ld $toolchain (tools/wasm_toolchain)" >&2
        rm -f "$now"; return 1
    fi
    rm -f "$now"
    echo "oauth-client: inputs stamp matches (${#INPUTS[@]} files, cdom ${pin:0:8}, toolchain $toolchain)"
}

case "$mode" in
    inputs)
        check_inputs
        ;;
    stamp)
        have="$(toolchain_of "$3")"
        if [ "$have" != "clang $toolchain / wasm-ld $toolchain" ]; then
            echo "oauth-client: warning: generated on $have, not the pin $toolchain (tools/wasm_toolchain): CI's byte check will tell" >&2
        fi
        stamp_text > "$stamp"
        echo "oauth-client: wrote $stamp"
        ;;
    bytes)
        check_inputs
        have="$(toolchain_of "$3")"
        if [ "$have" != "clang $toolchain / wasm-ld $toolchain" ]; then
            if [ "${CI:-}" = true ]; then
                echo "oauth-client: CI's toolchain is $have, not the pin $toolchain (tools/wasm_toolchain, which tools/ci_llvm.sh installs)" >&2
                exit 1
            fi
            echo "skip  oauth-client: byte check: $have, the pin is $toolchain (tools/wasm_toolchain); the inputs stamp matches"
            exit 0
        fi
        if ! cmp -s "$4" "$html"; then
            echo "oauth-client: core/src/oauth/oauth_client.html is not what clang $toolchain builds from its inputs" >&2
            echo "oauth-client: built $(wc -c < "$4" | tr -d ' ') B sha256 $(sha "$4"), committed $(wc -c < "$html" | tr -d ' ') B sha256 $(sha "$html")" >&2
            echo "oauth-client: run make -C client gen-oauth-client on the pin" >&2
            exit 1
        fi
        echo "oauth-client: core/src/oauth/oauth_client.html is what clang $toolchain builds ($(wc -c < "$html" | tr -d ' ') bytes)"
        ;;
    makefiles)
        cdom="$(cd "$3" && pwd -P)"
        top="$(cd "$root" && pwd -P)"
        shift 3
        bad=0
        for mk in "$@"; do
            abs="$(cd "$root/client/hosts/cdom/oauth_login" && cd "$(dirname "$mk")" && pwd -P)/$(basename "$mk")"
            case "$abs" in "$cdom"/*) continue;; esac
            rel="${abs#"$top"/}"
            found=0
            for f in "${INPUTS[@]}"; do [ "$f" = "$rel" ] && found=1; done
            if [ "$found" = 0 ]; then
                echo "oauth-client: the build reads $rel, which is neither cdom's nor in INPUTS (oauth_client.sh)" >&2
                bad=1
            fi
        done
        [ "$bad" = 0 ] || exit 1
        echo "oauth-client: the build reads $# makefiles, each cdom's or an input"
        ;;
    *)
        echo "usage: oauth_client.sh inputs|stamp|bytes|makefiles <cbase root> [<wasm cc> [<built html>]]" >&2
        exit 2
        ;;
esac
