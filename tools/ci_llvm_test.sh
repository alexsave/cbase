#!/usr/bin/env bash
# ci_llvm_test.sh - tools/ci_llvm.sh's bound on a stalled download (ci, run 47234726353: llvm.sh's own apt refresh
# sat 29 minutes until GitHub cancelled the job): `bounded` kills a stalled attempt and runs the next, gives up
# after its attempts with timeout's status, and every apt step of the toolchain install goes through it (LLVM itself
# is a pinned release tarball, fetched by fetch_verified, whose curl bounds each attempt).
# Needs GNU timeout (Linux; CI runs it in make check's job).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if ! timeout 1 true 2> /dev/null; then echo "skip  ci_llvm_test: needs GNU timeout (Linux)"; exit 0; fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fails=0
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }

# shellcheck source=ci_llvm.sh
CI_LLVM_DEFINE_ONLY=1 . "$here/ci_llvm.sh"
CI_LLVM_RETRY_PAUSE=0

# A download that stalls on its first attempt (70 s, far past the 2 s bound) and succeeds on the next.
cat > "$tmp/stall_once" <<'STUB'
#!/usr/bin/env bash
echo x >> "$1"
if [ "$(wc -l < "$1")" -eq 1 ]; then exec sleep 70; fi
exit 0
STUB
chmod +x "$tmp/stall_once"
start=$SECONDS
rc=0
bounded 2 4 "$tmp/stall_once" "$tmp/once" 2> "$tmp/err1" || rc=$?
took=$((SECONDS - start))
[ "$rc" -eq 0 ] || fail "a stall then a success exited $rc: $(tail -2 "$tmp/err1")"
[ "$took" -lt 30 ] || fail "a stalled attempt held bounded for ${took} s (the bound is 2 s)"
[ "$(wc -l < "$tmp/once")" -eq 2 ] || fail "ran $(wc -l < "$tmp/once") attempts, not 2"

# One that always stalls: every attempt is killed, and bounded gives up with timeout's 124.
start=$SECONDS
rc=0
bounded 1 3 sleep 70 2> "$tmp/err2" || rc=$?
took=$((SECONDS - start))
[ "$rc" -eq 124 ] || fail "an always-stalled command exited $rc, not 124"
[ "$took" -lt 30 ] || fail "three stalled attempts took ${took} s"
[ "$(grep -c 'retry: attempt' "$tmp/err2")" -eq 3 ] || fail "not 3 attempts: $(cat "$tmp/err2")"

# Every apt-get run of the install goes through bounded (a bare `retry` or a bare call can hang).
bare="$(grep -nE 'apt-get' "$here/ci_llvm.sh" | grep -vE '^[0-9]+: *#' | grep -E '^[0-9]+: +[^#]*(apt-get [^-]|apt-get ")' | grep -v 'bounded ' || true)"
[ -z "$bare" ] || fail "a network step of the install is not bounded: $bare"
[ "$(grep -c '^  bounded ' "$here/ci_llvm.sh")" -eq 2 ] || fail "not 2 bounded steps in the install: $(grep -n '^  bounded ' "$here/ci_llvm.sh")"
# And LLVM is the pinned release's tarball, by its SHA-256, on both arches.
for la in ARM64 X64; do
    llvm_sha256 "$(tr -d ' \n' < "$here/wasm_toolchain")" "$la" > /dev/null || fail "no pinned SHA-256 for tools/wasm_toolchain's LLVM on $la"
done

if [ "$fails" -ne 0 ]; then echo "ci_llvm_test: $fails failed"; exit 1; fi
echo "ok   ci_llvm_test: a stalled toolchain step is killed at its bound and retried, every apt step is bounded, LLVM is the pinned release on both arches"
