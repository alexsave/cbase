#!/bin/bash
# vm_agent_sig_test.sh - the SSM agent rpm's signature check (vm_boot_lib.sh agent_rpm_verify),
# which vm_deploy.sh runs on every rpm before it pins its sha256, and the pinned key
# (amazon-ssm-agent.gpg). No AWS calls, no network: it builds a small rpm, signs it with a
# throwaway key, and changes it, with rpm's own tools (rpmbuild, rpmsign, rpmkeys) and gpg.
#
# Covered: a package signed by the key passes; the same package with one byte of its signed header
# changed, with one byte of its payload changed, unsigned, or signed by another key, is refused; a
# missing key file or rpm is refused; the pinned key imports (so a refusal of a real rpm is about the
# rpm, not the key) and its fingerprint is the one its comment records, which is the one AWS's page
# states. CBASE_AGENT_RPM=<a downloaded amazon-ssm-agent.rpm> also checks a real one against the
# pinned key (curl -sSfo agent.rpm https://s3.dualstack.us-east-1.amazonaws.com/amazon-ssm-us-east-1/latest/linux_arm64/amazon-ssm-agent.rpm).
#
# Mutation checks (each change made to agent_rpm_verify in turn, the test red on the assertion
# named, then restored; run 2026-12-02 with Homebrew's rpm 6.1.0): the last `return 1` replaced by
# `:` -> "a changed header byte is refused", "a changed payload byte is refused", "an unsigned
# package is refused", "a package signed by another key is refused"; the policy line deleted ->
# "the pinned key imports" (and every pass); --dbpath dropped from the -K call -> "a package signed
# by the key passes". The `"$out" != ...` half of the last comparison deleted stays green on rpm 6,
# whose -K exits 1 on every refusal. rpm 4 (Ubuntu 24.04's 4.18, in CI) answers an unsigned package
# without "SIGNATURES NOT OK" (rpm 4 reports a missing signature as no failure: "<rpm>: digests OK"),
# which is why the string, not the exit status alone, is the test of a signature.
set -u
here="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=providers/local/ops/vm_boot_lib.sh
. "$here/vm_boot_lib.sh"
fails=0
check() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=$((fails + 1)); fi; }

for tool in rpmbuild rpmsign rpmkeys gpg gpgconf; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "FAIL $tool is not installed (brew install rpm gnupg, or apt-get install rpm gnupg)"
        exit 1
    fi
done

# gpg-agent's socket lives in GNUPGHOME, and a Unix socket path is short: mktemp's own directory.
tmp="$(mktemp -d)"
trap 'GNUPGHOME="$tmp/g1" gpgconf --kill gpg-agent 2>/dev/null; GNUPGHOME="$tmp/g2" gpgconf --kill gpg-agent 2>/dev/null; rm -rf "$tmp"' EXIT
mkdir -m 700 "$tmp/g1" "$tmp/g2"

keygen() {   # keygen HOME NAME OUT: a passphrase-less signing key in HOME, its public half to OUT
    GNUPGHOME="$1" gpg --batch --passphrase '' --quick-gen-key "$2 <signer@example.invalid>" rsa2048 sign never >/dev/null 2>&1 &&
        GNUPGHOME="$1" gpg --armor --export > "$3" 2>/dev/null
}
sign() {   # sign HOME NAME RPM
    GNUPGHOME="$1" rpmsign --define "_gpg_name $2" --define "_gpg_path $1" --define "__gpg $(command -v gpg)" --addsign "$3" >/dev/null 2>&1
}
flip() {   # flip FILE OFFSET: one byte at OFFSET becomes another
    local b
    b="$(dd if="$1" bs=1 skip="$2" count=1 2>/dev/null | od -An -tu1 | tr -d ' ')"
    printf '%b' "\\0$(printf '%03o' $(((b + 1) % 256)))" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}
verify() { agent_rpm_verify "$1" "$2" 2>/dev/null && echo pass || echo refused; }

keygen "$tmp/g1" "cbase test signer" "$tmp/signer.asc" || { echo "FAIL cannot make a test key"; exit 1; }
keygen "$tmp/g2" "cbase other signer" "$tmp/other.asc" || { echo "FAIL cannot make a second test key"; exit 1; }

# The package: no files, a summary to find its header by, and a payload of a few KB.
mkdir -p "$tmp/rb/SOURCES"
head -c 4096 /dev/zero | tr '\0' 'p' > "$tmp/rb/SOURCES/payload.txt"
cat > "$tmp/fake.spec" <<'EOF'
Name: fake-agent
Version: 1
Release: 1
Summary: cbase-agent-sig-test-marker
License: none
BuildArch: noarch
Source0: payload.txt
%description
A test package.
%install
mkdir -p %{buildroot}/opt/fake
cp %{SOURCE0} %{buildroot}/opt/fake/payload.txt
%files
/opt/fake/payload.txt
EOF
rpmbuild --define "_topdir $tmp/rb" -bb "$tmp/fake.spec" >/dev/null 2>&1 || { echo "FAIL rpmbuild"; exit 1; }
cp "$tmp/rb/RPMS/noarch/fake-agent-1-1.noarch.rpm" "$tmp/unsigned.rpm"
cp "$tmp/unsigned.rpm" "$tmp/signed.rpm"
sign "$tmp/g1" "cbase test signer" "$tmp/signed.rpm" || { echo "FAIL rpmsign"; exit 1; }
cp "$tmp/unsigned.rpm" "$tmp/other.rpm"
sign "$tmp/g2" "cbase other signer" "$tmp/other.rpm" || { echo "FAIL rpmsign (second key)"; exit 1; }

check "a package signed by the key passes" "$(verify "$tmp/signed.rpm" "$tmp/signer.asc")" "pass"

cp "$tmp/signed.rpm" "$tmp/header.rpm"
at="$(grep -obUa 'cbase-agent-sig-test-marker' "$tmp/header.rpm" | head -1 | cut -d: -f1)"
flip "$tmp/header.rpm" "$((at + 3))"
check "the header edit took" "$(cmp -s "$tmp/signed.rpm" "$tmp/header.rpm" && echo same || echo changed)" "changed"
check "a changed header byte is refused" "$(verify "$tmp/header.rpm" "$tmp/signer.asc")" "refused"

cp "$tmp/signed.rpm" "$tmp/payload.rpm"
flip "$tmp/payload.rpm" "$(($(wc -c < "$tmp/payload.rpm") - 20))"
check "a changed payload byte is refused" "$(verify "$tmp/payload.rpm" "$tmp/signer.asc")" "refused"

check "an unsigned package is refused" "$(verify "$tmp/unsigned.rpm" "$tmp/signer.asc")" "refused"
check "a package signed by another key is refused" "$(verify "$tmp/other.rpm" "$tmp/signer.asc")" "refused"
check "a missing key file is refused" "$(verify "$tmp/signed.rpm" "$tmp/nokey.asc")" "refused"
check "a missing rpm is refused" "$(verify "$tmp/none.rpm" "$tmp/signer.asc")" "refused"
check "the refusal names the rpm's answer" \
    "$(agent_rpm_verify "$tmp/unsigned.rpm" "$tmp/signer.asc" 2>&1 >/dev/null | grep -c "$tmp/unsigned.rpm: digests")" "1"

# The pinned key: it imports (the refusal is about the package, not about the key), and it is the
# key its comment names.
pinned="$here/amazon-ssm-agent.gpg"
check "the pinned key imports" \
    "$(agent_rpm_verify "$tmp/signed.rpm" "$pinned" 2>&1 >/dev/null | grep -c 'cannot import')" "0"
check "the pinned key does not pass a package it did not sign" "$(verify "$tmp/signed.rpm" "$pinned")" "refused"
want="$(sed -n 's/^# Fingerprint: \([0-9A-F ]*\) (key ID.*/\1/p' "$pinned" | tr -d ' ')"
have="$(GNUPGHOME="$tmp/g1" gpg --show-keys --with-colons "$pinned" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')"
check "the pinned key's fingerprint is the one its comment records" "$have" "$want"
check "the recorded fingerprint is AWS's (verify-agent-signature.html, 2026-12-02)" "$want" "1C5B395CBE5E74E2F1CA21592784DBF388D19D46"

if [ -n "${CBASE_AGENT_RPM:-}" ]; then
    check "the real agent rpm passes with the pinned key" "$(verify "$CBASE_AGENT_RPM" "$pinned")" "pass"
fi

if [ "$fails" -ne 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"
