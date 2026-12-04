#!/usr/bin/env bash
# ci_apt.sh PACKAGE... - installs Ubuntu packages on a CI machine, for every workflow step that needs them.
#
# GitHub's runner image lists Microsoft's package servers, and `apt-get update` fails the step when one of
# them answers 403. Every package asked for here is Ubuntu's, so those lists are removed first; both apt-get
# calls are then retried, as ci_llvm.sh retries its own (whose retry this is).
#
# APT_SOURCES is the directory of source lists (/etc/apt/sources.list.d).
set -euo pipefail
[ $# -gt 0 ] || { echo "usage: ci_apt.sh PACKAGE..." >&2; exit 2; }
packages=("$@")
set --
# shellcheck source=ci_llvm.sh
CI_LLVM_DEFINE_ONLY=1 . "$(dirname "${BASH_SOURCE[0]}")/ci_llvm.sh"

# sudo when there is one; CI_APT_SUDO="" runs apt-get as this user (the test).
SUDO=()
s="${CI_APT_SUDO-$(command -v sudo || true)}"
[ -z "$s" ] || SUDO=("$s")
APT_SOURCES="${APT_SOURCES:-/etc/apt/sources.list.d}"
for list in "$APT_SOURCES"/*; do
    if [ -f "$list" ] && grep -q 'packages\.microsoft\.com' "$list"; then ${SUDO[@]+"${SUDO[@]}"} rm -f "$list"; fi
done
# Each apt-get attempt is bounded (ci_llvm.sh `bounded`, which says why and names the other vector it guards):
# twice `apt-get update` stalled here after its last "Get:" line until the job's limit cancelled it (runs
# 47229958464 and #96's). CI_APT_UPDATE_S and CI_APT_INSTALL_S change the bounds.
update_s="${CI_APT_UPDATE_S:-90}"
install_s="${CI_APT_INSTALL_S:-300}"
bounded "$update_s" 4 ${SUDO[@]+"${SUDO[@]}"} apt-get -q "${APT_ACQUIRE_OPTS[@]}" update
bounded "$install_s" 4 ${SUDO[@]+"${SUDO[@]}"} apt-get -q "${APT_ACQUIRE_OPTS[@]}" install -y "${packages[@]}"
