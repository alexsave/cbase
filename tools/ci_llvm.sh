#!/usr/bin/env bash
# CI: install the LLVM this repo's C tooling needs, and export it for the job.
#
# Two things in this repo are libclang programs or wasm32 links, and both are
# part of an ordinary build rather than something a human remembers to run:
#
#   tools/structgen        reads C struct layouts through libclang and writes
#                          the modules sdk/, src/, server/ and e2e/ import
#                          (tools/structgen/gen.sh)
#   c/Makefile wasm-*      compiles the kernel for wasm32
#                          (scripts/wasm_build.sh)
#
# So a lane that type-checks, tests, builds the web or deploys the functions
# needs this, not only a lane that builds a module.
#
# THE EXACT RELEASE (2026-12-04): tools/wasm_toolchain names it (23.1.6), its one home, and this script
# installs that release and no other, from LLVM's own release tarball, pinned by SHA-256. It used to be
# apt.llvm.org's clang-23, which is whatever 23.x that repository serves this week: a point release moved
# the OAuth pages' client (core/src/oauth/oauth_client.html) from 35018 B (23.1.5, 23.1.6) to 37878 B
# (23.1.7), so a build product held byte for byte would have gone red in CI the day apt moved, with no change
# in this repository. apt cannot pin a point release: its index keeps only the newest.
#
# ONE TOOLCHAIN, AND IT IS PINNED - clang 23 (the release above) plus binaryen 130
# from its GitHub release. It used to be Ubuntu's own clang 18 with apt's
# binaryen, and raising it is the price of the wasm modules becoming build
# outputs instead of committed files.
#
# WHY THE PIN MATTERS NOW, when it did not before. While the three .wasm.gz were
# committed, whatever clang this script installed only ever built the throwaway
# TEST module, so its version was free. Now a lane builds the bytes a visitor
# DOWNLOADS, and the version is a kilobyte and a half. Measured on one tree
# while the pin was clang 22 (a newer wasm-ld, LLVM 23, was needed since),
# c/build/bots.wasm and sdk/ts/wasm/bots.wasm.gz:
#
#   clang 22.1.8 + binaryen 130   191,485 B raw   the pin
#   clang 22.1.8 + binaryen 108   191,729 B raw   +244 B
#   clang 18.1.3 + binaryen 108   194,997 B raw   +3,512 B, ~+1,706 B gzipped
#
# AND THE PIN IS WHAT MAKES THE MODULE REPRODUCIBLE, which is the property the
# committed-artifact arrangement assumed was unobtainable. With clang 22.1.8 and
# binaryen 130, c/build/bots.wasm comes out byte-identical on macOS arm64
# (Homebrew), Linux arm64 and Linux x86_64 (apt.llvm.org, and x86_64 is what
# ubuntu-latest runs) - all md5 ac53b4dc5484aabad381d2d7bc451088, 191,485 B. The
# same holds for oracle.wasm and oracle-mt.wasm. scripts/wasm_build.sh --check
# is the gate that keeps it true.
#
# WHY ONE SCRIPT AND NOT TWO. The obvious shape was to leave this at clang 18
# for libclang and add a second script pinning 22 for the wasm build. Both
# export WASM_CC - tools/structgen/gen.sh reads it as "the libclang to generate
# with" and c/Makefile reads it as "the compiler to target wasm32 with" - so two
# scripts writing one variable means the LAST step to run decides which clang
# built the shipped module, silently, for 1.7 KB of download. That is the exact
# class of drift this whole change is removing, so there is one script.
#
# Nothing is lost by generating with 22 instead of 18: the generated TEXT is
# measured byte-identical across Homebrew clang 22.1.8, apt.llvm.org clang
# 22.1.8 and Ubuntu's clang 18.1.3, and the layout hash is independent of the
# libclang version by construction (tools/structgen/test/hash.sh).
# .github/workflows/wasm.yml has pinned 22 from apt.llvm.org for the structgen
# job since before this, for the same reason.
#
# apt.llvm.org IS reachable from this project's environments - verified from the
# owner's Mac (HTTP 200) and from inside clean ubuntu:24.04 containers on both
# arm64 and x86_64, where llvm.sh installs 22 and the modules build.
#
# Explicit LLVM paths, not `clang`: the swift:6.2.4-noble image already has
# Swift's own clang at /usr/bin/clang, and plain ubuntu-latest has gcc as cc.
#
# Idempotent: safe to run again in a job that has already run it.
#
# EVERY DOWNLOAD IS PINNED BY SHA-256, because what this script fetches runs as
# root in the job that builds the shipped wasm. The LLVM tarballs are checked
# against the SHA-256 digests GitHub publishes for the release's assets, and
# the binaryen tarballs against the hashes the release publishes. Raising a pin
# is: tools/wasm_toolchain, then fetch, hash, edit llvm_sha256 below, and
# regenerate the OAuth pages' client on it (make -C client gen-oauth-client).
#
#   ci_llvm.sh --verify-downloads   fetch and verify every pinned download
#                                   into a temporary directory, install
#                                   nothing (runs on a Mac too)
set -euo pipefail

LLVM_RELEASE="$(tr -d ' \n' < "$(dirname "${BASH_SOURCE[0]}")/wasm_toolchain")"
BINARYEN_VERSION="${BINARYEN_VERSION:-130}"
BINARYEN="/opt/binaryen-version_$BINARYEN_VERSION"

# The directory fetch_verified caches the pinned downloads in (see there).
# In CI it is $RUNNER_TEMP/ci-llvm-cache, the path ci.yml's actions/cache steps
# restore and save; outside CI it is unset, and there is no cache. Set it to ""
# to turn it off, or to a directory to use that one.
CI_LLVM_CACHE="${CI_LLVM_CACHE-${RUNNER_TEMP:+$RUNNER_TEMP/ci-llvm-cache}}"

# LLVM's release tarball for an arch (X64, ARM64): zstd at --long=31 (1.1 to 1.2 GB), unpacked in part below.
llvm_url() { echo "https://github.com/llvm/llvm-project/releases/download/llvmorg-$1/LLVM-$1-Linux-$2.tar.zst"; }
llvm_sha256() {  # llvm_sha256 RELEASE ARCH: the digest GitHub publishes for the asset
  case "$1-$2" in
    23.1.6-ARM64) echo be9ce7840a8f5273cb22305cc6227f737f05735d84df889dad0e123660902698 ;;
    23.1.6-X64)   echo 59e14234f145927f982b50627e8bafaf2fca50151b7d973d6a0b40796ddcfe9a ;;
    *) echo "::error::no pinned SHA-256 for LLVM $1 on $2; add one to ${BASH_SOURCE[0]}" >&2; return 1 ;;
  esac
}
binaryen_url() { echo "https://github.com/WebAssembly/binaryen/releases/download/version_$1/binaryen-version_$1-$2-linux.tar.gz"; }
binaryen_sha256() {  # binaryen_sha256 VERSION ARCH
  case "$1-$2" in
    130-aarch64) echo e6ae6e09ac40f4e14bc5be6f687c58e2995c84170013975fa641809dd3b480a0 ;;
    130-x86_64)  echo 0a18362361ad05465118cd8eeb72edaeec89de6894bc283576ef4e07aa3babcc ;;
    *) echo "::error::no pinned SHA-256 for binaryen $1 on $2; add one to ${BASH_SOURCE[0]}" >&2; return 1 ;;
  esac
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
# fetch_verified URL SHA256 DEST [SECONDS] - put the pinned file at DEST (each attempt bounded at SECONDS, 300 by default), from the cache
# when it holds it, else downloaded as the invoking user; either way refuse
# anything whose hash is not the pinned one. This is the one owner of both the
# cache and the download: nothing else here reads or fills the cache.
#
# THE CACHE (CI_LLVM_CACHE, above): ci.yml restores it with actions/cache
# before this runs, so once one run has filled it a job does not need
# github.com's release host at all - that host returned 504 for over 90 s,
# through every retry (ci, run 42572314686). Entries are named by their pinned
# SHA-256, so raising a pin is a miss, never a stale hit. A cached file is never
# trusted: it is hashed exactly like a download, and a mismatch deletes it and
# falls back to the download, whose verified result then replaces it.
#
# The download goes through retry (below), the one retry owner here, so a blip
# gets the same paced attempts as apt-get: curl's own --retry gave up after
# about 7 s of 504s from the release host (ci, run 42567993955). A hash
# mismatch is never retried.
fetch_verified() {
  local got cached=""
  if [ -n "${CI_LLVM_CACHE:-}" ]; then
    cached="$CI_LLVM_CACHE/$2-${1##*/}"
    if [ -f "$cached" ]; then
      got="$(sha256_of "$cached")"
      if [ "$got" = "$2" ]; then
        echo "ci_llvm: cache hit, no download: $cached" >&2
        cp "$cached" "$3"; return 0
      fi
      echo "::warning::cached $cached has SHA-256 $got, pinned $2 - deleting it and downloading" >&2
      rm -f "$cached"
    else
      echo "ci_llvm: cache miss: $cached" >&2
    fi
  fi
  # --connect-timeout/--max-time (wget: --timeout, per read): a host that accepts and then stalls ends the
  # attempt, so retry can start the next one.
  if command -v curl >/dev/null 2>&1; then
    retry 4 curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time "${4:-300}" -o "$3" "$1" || return 1
  else retry 4 wget -q --timeout=30 -O "$3" "$1" || return 1; fi
  got="$(sha256_of "$3")"
  if [ "$got" != "$2" ]; then
    echo "::error::$1 has SHA-256 $got, pinned $2 - refusing to use it" >&2
    rm -f "$3"; return 1
  fi
  # Saved only after the hash check, through a temporary name, so a cache entry
  # is only ever a whole verified file. Failing to save costs the next run a
  # download, not this one its toolchain.
  if [ -n "$cached" ]; then
    if mkdir -p "$CI_LLVM_CACHE" && cp "$3" "$cached.tmp.$$" && mv "$cached.tmp.$$" "$cached"; then
      echo "ci_llvm: saved to cache: $cached" >&2
    else
      rm -f "$cached.tmp.$$"
      echo "::warning::could not save $1 to $cached; the next run downloads it again" >&2
    fi
  fi
}

# retry ATTEMPTS CMD... - run CMD until it succeeds, at most ATTEMPTS times,
# pausing CI_LLVM_RETRY_PAUSE (default 15) seconds times the attempt number
# between tries. Returns CMD's last exit code when every attempt fails.
# It exists for llvm.sh: its reachability check of apt.llvm.org fails fast on a
# network blip and reports it as "Distribution ... is not supported", exit 2
# (validate, run 36955349681; a plain re-run passed). apt-get goes through it too.
retry() {
  local max="$1" n=1 rc; shift
  while :; do
    echo "retry: attempt $n/$max: $*" >&2
    rc=0; "$@" || rc=$?
    [ "$rc" -eq 0 ] && return 0
    if [ "$n" -ge "$max" ]; then
      echo "::error::attempt $n/$max exited $rc, giving up: $*" >&2
      return "$rc"
    fi
    echo "::warning::attempt $n/$max exited $rc, retrying: $*" >&2
    sleep $((n * ${CI_LLVM_RETRY_PAUSE:-15}))
    n=$((n + 1))
  done
}

# bounded SECONDS ATTEMPTS CMD... - retry, with each attempt bounded by timeout(1): TERM at SECONDS, KILL 10 s
# later. retry alone only helps an attempt that ENDS, and an apt fetch can stall without ending: apt's own
# Acquire::*::Timeout (APT_ACQUIRE_OPTS) bounds a connect and a silent read, not a server that drips. The one
# owner of "an attempt that cannot hang"; ci_apt.sh uses it too.
#
# TWO VECTORS, ONE MECHANISM, KEEP BOTH CALL SITES. The stalls this bounds came from two different places and
# each needs its own bound: ci_apt.sh's `apt-get update` (runs 47229958464 and #96's, fuzz jobs) and this
# script's toolchain install, where llvm.sh's own add-apt-repository refresh stalled on archive.ubuntu.com for
# 29 minutes until GitHub cancelled the job (ci, run 47234726353, "client hosts on their platforms"). Fixing
# one does not fix the other; do not fold one call site into the other.
bounded() {
  local s="$1" n="$2"; shift 2
  retry "$n" timeout -k 10 "$s" "$@"
}

# apt's own read timeouts, for every apt-get this repository runs (ci_apt.sh passes them too).
APT_ACQUIRE_OPTS=(-o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30)

# For the test (ci_llvm_test.sh): define the functions above and stop.
if [ "${BASH_SOURCE[0]}" != "$0" ] && [ -n "${CI_LLVM_DEFINE_ONLY:-}" ]; then return 0; fi

# Only when run, never when sourced (several workflows `. ci_llvm.sh`, and a
# sourced $1 is the caller's).
if [ "${BASH_SOURCE[0]}" = "$0" ] && [ "${1:-}" = "--verify-downloads" ]; then
  # The point is to prove the hosts still serve the pinned bytes: no cache.
  CI_LLVM_CACHE=""
  D="$(mktemp -d)"; trap 'rm -rf "$D"' EXIT
  for la in ARM64 X64; do
    sha="$(llvm_sha256 "$LLVM_RELEASE" "$la")" || exit 1
    fetch_verified "$(llvm_url "$LLVM_RELEASE" "$la")" "$sha" "$D/llvm-$la.tar.zst" 1800 || exit 1
    echo "ok llvm $LLVM_RELEASE $la $sha"
  done
  for ba in aarch64 x86_64; do
    sha="$(binaryen_sha256 "$BINARYEN_VERSION" "$ba")" || exit 1
    fetch_verified "$(binaryen_url "$BINARYEN_VERSION" "$ba")" "$sha" "$D/binaryen-$ba.tar.gz" || exit 1
    echo "ok binaryen $BINARYEN_VERSION $ba $sha"
  done
  exit 0
fi

# sudo when there is one (the swift image runs as root and has none).
SUDO=()
s="$(command -v sudo || true)"
[ -z "$s" ] || SUDO=("$s")

case "$(uname -m)" in
  aarch64|arm64) la=ARM64 ;;
  x86_64|amd64)  la=X64 ;;
  *) echo "::error::no LLVM $LLVM_RELEASE release for $(uname -m)" >&2; exit 1 ;;
esac
LLVM="/opt/LLVM-$LLVM_RELEASE-Linux-$la"
if [ ! -f "$LLVM/include/clang-c/Index.h" ] || [ ! -x "$LLVM/bin/wasm-ld" ] || [ ! -x "$LLVM/bin/llvm-nm" ]; then
  # The bounds: an update takes seconds, an install a minute or two. CI_LLVM_UPDATE_S and CI_LLVM_INSTALL_S
  # change them.
  up_s="${CI_LLVM_UPDATE_S:-90}"
  in_s="${CI_LLVM_INSTALL_S:-600}"
  bounded "$up_s" 4 ${SUDO[@]+"${SUDO[@]}"} apt-get "${APT_ACQUIRE_OPTS[@]}" update -qq
  # gcc, for `cc`: tools/structgen/Makefile builds the generator with
  # $(CC), which defaults to cc. ubuntu-latest has it; the swift:6.2.4-noble
  # image this also runs in has Swift's clang at /usr/bin/clang and no cc at
  # all, and a container that is merely `make`-equipped has neither. Name it
  # rather than inherit it. zstd unpacks LLVM's tarball; curl fetches it.
  bounded "$in_s" 4 ${SUDO[@]+"${SUDO[@]}"} apt-get "${APT_ACQUIRE_OPTS[@]}" install -y --no-install-recommends \
      make gcc gzip zstd curl ca-certificates
  TARBALL="$(mktemp)"
  fetch_verified "$(llvm_url "$LLVM_RELEASE" "$la")" "$(llvm_sha256 "$LLVM_RELEASE" "$la")" "$TARBALL" 1800
  # The parts this repository runs, not the whole release (flang alone is 450 MB): clang and its resource
  # directory (headers, the sanitizer runtimes), wasm-ld, the binutils the gates call, and libclang for
  # structgen. --long=31: the release is compressed with a window zstd refuses by default.
  zstd -dc --long=31 "$TARBALL" | ${SUDO[@]+"${SUDO[@]}"} tar -x -C /opt --wildcards \
      "LLVM-$LLVM_RELEASE-Linux-$la/bin/clang*" "LLVM-$LLVM_RELEASE-Linux-$la/bin/lld" \
      "LLVM-$LLVM_RELEASE-Linux-$la/bin/ld.lld" "LLVM-$LLVM_RELEASE-Linux-$la/bin/wasm-ld" \
      "LLVM-$LLVM_RELEASE-Linux-$la/bin/llvm-*" "LLVM-$LLVM_RELEASE-Linux-$la/lib/clang/*" \
      "LLVM-$LLVM_RELEASE-Linux-$la/lib/lib*.so*" "LLVM-$LLVM_RELEASE-Linux-$la/include/clang-c/*"
  rm -f "$TARBALL"
fi
# The release itself, or the job stops: nothing else may stand in for the pin.
got="$("$LLVM/bin/clang" --version | head -1)"
case "$got" in
  *"clang version $LLVM_RELEASE "*|*"clang version $LLVM_RELEASE") ;;
  *) echo "::error::$LLVM/bin/clang is \"$got\", not the pin $LLVM_RELEASE (tools/wasm_toolchain)" >&2; exit 1 ;;
esac

# binaryen from the GitHub release, not apt: Ubuntu 24.04 ships 108 and the pin
# is 130, and wasm-opt's version is worth 244 raw bytes of shipped module.
if [ ! -x "$BINARYEN/bin/wasm-opt" ]; then
  # The asset is named by the KERNEL arch, not apt's: aarch64-linux and
  # x86_64-linux. `arm64` is the macOS spelling and 404s here.
  case "$(uname -m)" in
    aarch64|arm64) ba=aarch64 ;;
    x86_64|amd64)  ba=x86_64 ;;
    *) echo "::error::no binaryen $BINARYEN_VERSION release for $(uname -m)" >&2; exit 1 ;;
  esac
  BINARYEN_SHA256="$(binaryen_sha256 "$BINARYEN_VERSION" "$ba")"
  TARBALL="$(mktemp)"
  fetch_verified "$(binaryen_url "$BINARYEN_VERSION" "$ba")" "$BINARYEN_SHA256" "$TARBALL"
  ${SUDO[@]+"${SUDO[@]}"} tar -xzf "$TARBALL" -C /opt
  rm -f "$TARBALL"
fi

# binaryen FIRST, so its wasm-opt beats any the distro left on PATH.
export PATH="$BINARYEN/bin:$LLVM/bin:$PATH"
export WASM_CC="$LLVM/bin/clang"
export LLVM_PREFIX="$LLVM"
# For the REST of the job, not just this step: a GitHub step is its own shell.
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "WASM_CC=$LLVM/bin/clang" >> "$GITHUB_ENV"
  echo "LLVM_PREFIX=$LLVM" >> "$GITHUB_ENV"
fi
if [ -n "${GITHUB_PATH:-}" ]; then
  { echo "$BINARYEN/bin"; echo "$LLVM/bin"; } >> "$GITHUB_PATH"
fi
"$LLVM/bin/clang" --version | head -1
"$LLVM/bin/wasm-ld" --version
"$BINARYEN/bin/wasm-opt" --version
