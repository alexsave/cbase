# shellcheck shell=bash
# Sourced by vm_deploy.sh and vm_release.sh (no AWS call in here, so
# role_covers_release.sh has nothing to read): how the instance's boot is built.
#
#   boot_assemble BOOT UNIT OUT   vm_boot.sh with cbase.service spliced in at
#                                 @CBASE_SERVICE@, comments and all. This is the
#                                 object uploaded as vm/cbase-vm-boot-<sha12>.
#   stub_build STUB OUT [LIMIT]   vm_boot_stub.sh without its comments and blank
#                                 lines: the user-data. Fails (return 1, message
#                                 on stderr) over LIMIT bytes, 1024 by default.
#   boot_key SUM                  the object key of a boot script with this sha256.
#   sha256 FILE                   the file's sha256 (sha256sum, or shasum on a Mac).
#   agent_rpm_verify RPM KEY      0 when RPM carries a good OpenPGP signature by KEY (an armored
#                                 public key file, amazon-ssm-agent.gpg) and good digests; else 1,
#                                 with rpmkeys' answer on stderr.

STUB_LIMIT=1024

sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

boot_key() { echo "vm/cbase-vm-boot-${1:0:12}"; }

boot_assemble() {
  awk -v unit="$2" '
    $0 == "@CBASE_SERVICE@" { while ((getline l < unit) > 0) print l; next } { print }
  ' "$1" > "$3"
  if grep -q '^@CBASE_SERVICE@$' "$3" || ! grep -q '^ExecStart=/usr/local/bin/cbase serve$' "$3"; then
    echo "boot_assemble: cbase.service was not spliced into the boot script" >&2
    return 1
  fi
}

stub_build() {
  local limit="${3:-$STUB_LIMIT}" n
  # The shebang stays; every other comment line and blank line goes.
  awk 'NR == 1 || (!/^#/ && !/^$/)' "$1" > "$2"
  n="$(wc -c < "$2" | tr -d ' ')"
  if [ "$n" -gt "$limit" ]; then
    echo "stub_build: the user-data stub is $n bytes; the limit is $limit. It only fetches, checks and runs the pinned boot script: put new logic in vm_boot.sh" >&2
    return 1
  fi
}

# The verifier is rpm's own (rpmkeys -K: brew install rpm), against a throwaway rpm database that
# holds KEY and nothing else, so "signatures OK" can only mean KEY signed it. Fails closed: anything
# but exit 0 with exactly "<RPM>: digests signatures OK" is a refusal (an unsigned rpm and one
# signed by another key say "digests SIGNATURES NOT OK", a changed byte says "DIGESTS SIGNATURES
# NOT OK").
#
# The policy line: rpm 6 checks OpenPGP with Sequoia, whose standard policy refuses SHA-1 in a key's
# self-signature, and AWS's key binds its user id with a SHA-1 self-signature (seen 2026-12-02). So
# the throwaway database is read under a policy that accepts SHA-1 where only second-preimage
# resistance is needed (a key's binding of its own user id, which SHA-1 still provides) and nowhere
# else: the package's signature is RSA/SHA-256, and SHA-1 stays refused for any signature over data.
# An rpm built without Sequoia ignores the variable.
agent_rpm_verify() {
    local rpm="$1" key="$2" dir out rc
    if ! command -v rpmkeys >/dev/null 2>&1; then
        echo "agent_rpm_verify: rpmkeys is not installed (brew install rpm, or apt-get install rpm)" >&2
        return 1
    fi
    [ -f "$key" ] || { echo "agent_rpm_verify: no key at $key" >&2; return 1; }
    [ -f "$rpm" ] || { echo "agent_rpm_verify: no rpm at $rpm" >&2; return 1; }
    dir="$(mktemp -d)" || return 1
    mkdir "$dir/db"
    printf '[hash_algorithms]\nsha1.second_preimage_resistance = "always"\n' > "$dir/policy.toml"
    if ! out="$(RPM_SEQUOIA_CRYPTO_POLICY="$dir/policy.toml" rpmkeys --dbpath "$dir/db" --import "$key" 2>&1)"; then
        rm -rf "$dir"
        echo "agent_rpm_verify: cannot import the key in $key: $out" >&2
        return 1
    fi
    out="$(RPM_SEQUOIA_CRYPTO_POLICY="$dir/policy.toml" rpmkeys --dbpath "$dir/db" -K "$rpm" 2>&1)"
    rc=$?
    rm -rf "$dir"
    if [ "$rc" -ne 0 ] || [ "$out" != "$rpm: digests signatures OK" ]; then
        echo "agent_rpm_verify: $rpm is not signed by the key in $key: $out" >&2
        return 1
    fi
}
