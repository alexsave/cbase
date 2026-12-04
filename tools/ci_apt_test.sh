#!/usr/bin/env bash
# ci_apt_test.sh - tools/ci_apt.sh against a stub apt-get: an attempt that stalls is killed at its bound and the
# next attempt runs, the options that bound apt's own reads are passed, and Microsoft's lists are removed.
# Needs GNU timeout (Linux; CI runs it in make check's job).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
if ! timeout 1 true 2> /dev/null; then echo "skip  ci_apt_test: needs GNU timeout (Linux)"; exit 0; fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fails=0
fail() { echo "FAIL: $*"; fails=$((fails + 1)); }

mkdir -p "$tmp/bin" "$tmp/lists"
# The stub: logs each call; the first `update` stalls (70 s, far past the 2 s bound), every later call succeeds.
cat > "$tmp/bin/apt-get" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$STUB_LOG"
case " $* " in
    *" update"*) if [ ! -e "$STUB_LOG.stalled" ]; then touch "$STUB_LOG.stalled"; exec sleep 70; fi ;;
esac
exit 0
STUB
chmod +x "$tmp/bin/apt-get"
echo "deb https://packages.microsoft.com/ubuntu/24.04/prod noble main" > "$tmp/lists/microsoft-prod.list"
echo "deb http://archive.ubuntu.com/ubuntu noble main" > "$tmp/lists/ubuntu.list"

start=$SECONDS
rc=0
# CI_APT_SUDO empty: the stub runs as this user, first on the PATH.
PATH="$tmp/bin:$PATH" STUB_LOG="$tmp/log" APT_SOURCES="$tmp/lists" CI_APT_SUDO="" CI_APT_UPDATE_S=2 CI_LLVM_RETRY_PAUSE=0 \
    bash "$here/ci_apt.sh" build-essential clang > "$tmp/out" 2>&1 || rc=$?
took=$((SECONDS - start))

[ "$rc" -eq 0 ] || fail "ci_apt.sh exited $rc: $(tail -3 "$tmp/out")"
[ "$took" -lt 60 ] || fail "a stalled attempt held ci_apt.sh for ${took} s (the bound is 2 s)"
[ "$(grep -c ' update$' "$tmp/log")" = 2 ] || fail "update ran $(grep -c ' update$' "$tmp/log") times, not 2 (the stalled one, then one more): $(cat "$tmp/log")"
grep -q 'install -y build-essential clang$' "$tmp/log" || fail "install was not called with the packages: $(cat "$tmp/log")"
grep -q -- '-o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30' "$tmp/log" || fail "apt's read timeouts are not passed: $(head -1 "$tmp/log")"
[ ! -e "$tmp/lists/microsoft-prod.list" ] || fail "Microsoft's list was not removed"
[ -e "$tmp/lists/ubuntu.list" ] || fail "Ubuntu's list was removed"

if [ "$fails" -ne 0 ]; then echo "ci_apt_test: $fails failed"; exit 1; fi
echo "ok   ci_apt_test: a stalled apt-get update is killed at its bound and retried (${took} s), the read timeouts are passed, Microsoft's lists are removed"
