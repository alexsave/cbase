#!/usr/bin/env bash
# oauth_client_test.sh - oauth_client.sh's rule, on a copy of the files it reads in a scratch tree and a fake
# toolchain (a clang and a wasm-ld that only print a version): no compiler, nothing fetched.
#
#   * the committed stamp matches;
#   * an input edited without a regeneration (a makefile's flag, host.mk's invocation too), or the file itself
#     edited, is red;
#   * a makefile the build reads that is neither cdom's nor an input is red;
#   * on the pin, built bytes that differ are red and equal bytes are green;
#   * off the pin: red under CI=true (clang or wasm-ld alone off it too), one skip line elsewhere.
#
#   bash oauth_client_test.sh <cbase root>
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
src="$(cd "$1" && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
fails=0
fail() { echo "FAIL: oauth_client_test: $*"; fails=$((fails + 1)); }

# The scratch tree: every file the rule reads, at its own path.
for f in client/hosts/cdom/oauth_login/login.c client/hosts/cdom/oauth_login/page.html \
         client/hosts/cdom/oauth_login/Makefile client/client.mk lib/b64/b64.c lib/b64/b64.h \
         client/hosts/cdom/host.mk tools/wasm_cc.mk \
         tools/wasm_toolchain core/src/oauth/oauth_client.html core/src/oauth/oauth_client.inputs; do
    mkdir -p "$T/root/$(dirname "$f")"
    cp "$src/$f" "$T/root/$f"
done
pin="$(tr -d ' \n' < "$T/root/tools/wasm_toolchain")"
html="$T/root/core/src/oauth/oauth_client.html"
mkdir -p "$T/bin"
cat > "$T/bin/clang" <<'EOF'
#!/usr/bin/env bash
case "$*" in
    --version) echo "Homebrew clang version $FAKE_CLANG";;
    *print-prog-name=wasm-ld*) echo "$(dirname "$0")/wasm-ld";;
esac
EOF
# shellcheck disable=SC2016 # $FAKE_LLD is the fake's to expand, when it runs
printf '#!/usr/bin/env bash\necho "Homebrew LLD $FAKE_LLD (compatible with GNU linkers)"\n' > "$T/bin/wasm-ld"
chmod +x "$T/bin/clang" "$T/bin/wasm-ld"

# run <want rc> <what> <env...> -- <mode args...>: the rule's exit status and its output.
run() {
    local want="$1" what="$2" rc=0
    shift 2
    local envs=()
    while [ "$1" != -- ]; do envs+=("$1"); shift; done
    shift
    env -u CI ${envs[@]+"${envs[@]}"} bash "$here/oauth_client.sh" "$@" > "$T/out" 2>&1 || rc=$?
    [ "$rc" = "$want" ] || { fail "$what: exit $rc, not $want: $(cat "$T/out")"; return 0; }
}
on_pin=(FAKE_CLANG="$pin" FAKE_LLD="$pin")
off_pin=(FAKE_CLANG=99.0.1 FAKE_LLD=99.0.1)

run 0 "the committed stamp" -- inputs "$T/root"
grep -q '^oauth-client: inputs stamp matches' "$T/out" || fail "the committed stamp: no match line: $(cat "$T/out")"
# From here the scratch tree's stamp is the one this script writes, so each case below holds the rule, not the
# committed stamp's format.
run 0 "a stamp written" "${on_pin[@]}" -- stamp "$T/root" "$T/bin/clang"

cp "$html" "$T/built.html"
cp "$html" "$T/same.html"
run 0 "equal bytes on the pin" "${on_pin[@]}" -- bytes "$T/root" "$T/bin/clang" "$T/built.html"
grep -q "is what clang $pin builds" "$T/out" || fail "equal bytes on the pin: no byte line: $(cat "$T/out")"

printf 'X' | dd of="$T/built.html" bs=1 seek=100 conv=notrunc 2> /dev/null
run 1 "other built bytes on the pin" "${on_pin[@]}" -- bytes "$T/root" "$T/bin/clang" "$T/built.html"
grep -q 'is not what clang .* builds from its inputs' "$T/out" || fail "other built bytes: not the byte failure: $(cat "$T/out")"

# Off the pin, with bytes that are the committed ones: only the toolchain can fail them.
run 1 "off the pin under CI" "${off_pin[@]}" CI=true -- bytes "$T/root" "$T/bin/clang" "$T/same.html"
grep -q "CI's toolchain is clang 99.0.1 / wasm-ld 99.0.1, not the pin $pin" "$T/out" || fail "off the pin under CI: $(cat "$T/out")"
run 1 "wasm-ld alone off the pin under CI" FAKE_CLANG="$pin" FAKE_LLD=99.0.1 CI=true -- bytes "$T/root" "$T/bin/clang" "$T/same.html"
run 1 "clang alone off the pin under CI" FAKE_CLANG=99.0.1 FAKE_LLD="$pin" CI=true -- bytes "$T/root" "$T/bin/clang" "$T/same.html"
run 0 "off the pin elsewhere" "${off_pin[@]}" -- bytes "$T/root" "$T/bin/clang" "$T/built.html"
grep -q "^skip  oauth-client: byte check: clang 99.0.1 / wasm-ld 99.0.1, the pin is $pin" "$T/out" || fail "off the pin elsewhere: no skip line: $(cat "$T/out")"

echo '// edited' >> "$T/root/client/hosts/cdom/oauth_login/login.c"
run 1 "an input edited without a regeneration" -- inputs "$T/root"
grep -q 'login.c' "$T/out" || fail "an edited input: not named: $(cat "$T/out")"
run 1 "an input edited, on the pin" "${on_pin[@]}" -- bytes "$T/root" "$T/bin/clang" "$html"
cp "$src/client/hosts/cdom/oauth_login/login.c" "$T/root/client/hosts/cdom/oauth_login/login.c"

# A makefile of the build changed: a flag in client.mk, then the variables host.mk gives the build.
cp "$T/root/client/client.mk" "$T/client.mk"
sed -i.bak 's/^CBC_CFLAGS *:=.*/CBC_CFLAGS := -O2/' "$T/root/client/client.mk"
run 1 "a flag in client.mk changed" -- inputs "$T/root"
grep -q 'client/client.mk' "$T/out" || fail "a changed client.mk: not named: $(cat "$T/out")"
cp "$T/client.mk" "$T/root/client/client.mk"
cp "$T/root/client/hosts/cdom/host.mk" "$T/host.mk"
sed -i.bak "s/^\(OAUTH_LOGIN_MAKE *=.*\)$/\1 CDOM_OPT=-O2/" "$T/root/client/hosts/cdom/host.mk"
run 1 "the invocation in host.mk changed" -- inputs "$T/root"
grep -q 'invocation' "$T/out" || fail "a changed invocation: not named: $(cat "$T/out")"
cp "$T/host.mk" "$T/root/client/hosts/cdom/host.mk"
run 0 "the makefiles restored" -- inputs "$T/root"

# The makefiles the build reads (check-oauth-client passes its MAKEFILE_LIST as the build spells it, relative to
# oauth_login/; here they are absolute, as cdom.mk is in that list).
mkdir -p "$T/cdom"
touch "$T/cdom/cdom.mk"
run 0 "the build's makefiles" -- makefiles "$T/root" "$T/cdom" Makefile "$T/cdom/cdom.mk" "$T/root/client/client.mk"
run 1 "a makefile that is not an input" -- makefiles "$T/root" "$T/cdom" Makefile "$T/cdom/cdom.mk" "$T/root/client/client.mk" "$T/root/tools/wasm_cc.mk"
grep -q 'reads tools/wasm_cc.mk, which is neither' "$T/out" || fail "a makefile not an input: not named: $(cat "$T/out")"

printf 'X' | dd of="$html" bs=1 seek=100 conv=notrunc 2> /dev/null
run 1 "the file edited by hand" -- inputs "$T/root"
grep -q 'oauth_client.html' "$T/out" || fail "the edited file: not named: $(cat "$T/out")"

if [ "$fails" -gt 0 ]; then echo "oauth_client_test: $fails failed"; exit 1; fi
echo "ok   oauth_client_test: the stamp, the makefiles, the byte check on the pin, a failure off it under CI and a skip line elsewhere"
