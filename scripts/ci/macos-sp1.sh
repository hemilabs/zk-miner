#!/usr/bin/env bash
# SP1 on Metal in the macOS CI (SP1 Metal port ZS7; build-macos.yml's sp1 job, docs/ci-macos.md):
# the SP1 worker and its Metal server built with the kit's settings on the macOS runner, the kit
# with SP1 (KIT_SP1=1) put together from them and the RISC Zero kit of the same run, and the SP1
# tests that need no GPU. Never a download of SP1's Groth16 circuit, never a proof.
#
#   macos-sp1.sh check <setting> [<sp1 ref>]   the workflow's SP1 setting must be on or off, and a
#                                              ref (a manual run's sp1_ref) a full commit, never on
#                                              a tag (REF_TYPE=tag); prints the setting
#   macos-sp1.sh source <dir> [<rev>]          fetch hemilabs/sp1 at <rev> (default: the commit
#                                              Cargo.toml pins) into <dir>, one commit deep, and
#                                              check it has the Metal backend; SP1_DIR, SP1_SRC
#                                              (git for the pin, local for another commit),
#                                              SP1_CARGO_LOCK (the SHA-256 of its Cargo.lock, for
#                                              the job's cache key) and, for another commit,
#                                              SP1_ALLOW_UNPINNED=1 (Makefile.mac's local mode
#                                              wants the pin in HEAD's history, which a
#                                              one-commit-deep checkout cannot show; the kit
#                                              says sp1_src=local) go to GITHUB_ENV, or are
#                                              printed as export lines
#   macos-sp1.sh build-worker                  Makefile.mac mac-build-sp1-worker
#   macos-sp1.sh unit-tests                    the worker's unit tests (Makefile.mac mac-test-sp1,
#                                              without MACOS_SP1_HOST_TESTS), then the worker's
#                                              target dir down to the binary and its stamp
#   macos-sp1.sh build-server                  Makefile.mac mac-build-sp1-server, then its target
#                                              dir down to the binary and its stamp
#   macos-sp1.sh kit <RISC Zero kit> <out dir> the kit with SP1: the RISC Zero kit's three programs
#                                              (zkminer, the Metal worker, the Keccak STARK CPU unit)
#                                              and the SP1 binaries through assemble-macos.sh
#                                              (KIT_SP1=1, ASSEMBLE_SKIP_BUILD=1); then every file
#                                              of the RISC Zero kit but README.md, BUILDINFO and
#                                              SHA256SUMS must be in it unchanged, and its BUILDINFO
#                                              must be the RISC Zero kit's plus the SP1 lines
#   macos-sp1.sh kit-tests <RISC Zero kit> <SP1 kit>
#                                              check-macos-kit.py and test-check-macos-kit.sh on the
#                                              SP1 kit, test-macos-kit-sp1.sh with the real binaries
#                                              (its GPU case left out: KIT_SP1_TEST_SKIP_GPU=1)
#
# Inputs from the environment: SP1_DIR and SP1_SRC (from `source`), ZKMINER_SP1_GUESTS_DIR (the
# guest ELFs, checked against scripts/mac/sp1-guests.sha256 by Makefile.mac), ZKMINER_MACOS_MIN
# (default 26.0, the kit's), RISC0_SRC (default git), SP1_GIT_URL (default
# https://github.com/hemilabs/sp1), METAL_TC (the Metal compiler; macos-metal-toolchain.sh), and for
# test-macos-sp1.sh only MACOS_SP1_PIN (stands in for the commit Cargo.toml pins) and
# MACOS_SP1_TOOLCHAIN_TOML (stands in for <repo>/rust-toolchain.toml).
# build-worker, unit-tests, build-server, kit and kit-tests fail (and uninstall it again) when the
# step made rustup install a toolchain; a rust-toolchain.toml without a channel fails them first.
# Every cargo run goes through rust-toolchain.toml's Rust (RUSTUP_TOOLCHAIN): the hemilabs/sp1 tree's
# own rust-toolchain.toml names an unpinned "stable" (with llvm-tools and rustc-dev), which rustup
# would otherwise install by itself into the runner user's ~/.rustup (1.1 GB, kept between jobs)
# and build the kit's server with whatever stable was current then. The fork's rust-version is 1.88.
# The builds compile every Metal kernel themselves (SP1_METAL_CACHE_DIR=off: no library from an
# earlier job's cache in the runner user's HOME). Targets: <repo>/target/sp1 and target/sp1-server
# (MACOS_SP1_TARGET replaces <repo>/target, for test-macos-sp1.sh).
set -euo pipefail
ci=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$ci/../.." && pwd)
die() { echo "::error::macos-sp1: $*" >&2; exit 1; }
usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//' >&2; exit 2; }
info() { sed -n "s/^$2=//p" "$1"; }
pin() { [ -z "${MACOS_SP1_PIN:-}" ] || { echo "$MACOS_SP1_PIN"; return; }; sed -n 's/^sp1-sdk = { git = "https:\/\/github.com\/hemilabs\/sp1", rev = "\([0-9a-f]*\)" }.*/\1/p' "$repo/Cargo.toml"; }
targets=${MACOS_SP1_TARGET:-$repo/target}
sp1_target=$targets/sp1
server_target=$targets/sp1-server
worker_bin=$sp1_target/release/zkminer-prove-sp1
server_bin=$server_target/release/sp1-gpu-server
export ZKMINER_MACOS_MIN=${ZKMINER_MACOS_MIN:-26.0}
export SP1_METAL_CACHE_DIR=off
toolchain_toml=${MACOS_SP1_TOOLCHAIN_TOML:-$repo/rust-toolchain.toml}
# Sets ch to rust-toolchain.toml's channel, or fails: an empty RUSTUP_TOOLCHAIN would let rustup
# fall back to the SP1 tree's unpinned "stable".
need_channel() { ch=$(sed -n 's/^channel = "\(.*\)"/\1/p' "$toolchain_toml" 2>/dev/null); [ -n "$ch" ] || die "no channel in $toolchain_toml"; }
toolchains() { rustup toolchain list 2>/dev/null | sed 's/ (.*//' | LC_ALL=C sort; }
# <step command...>: runs it, and fails (uninstalling it again) if it made rustup install a
# toolchain. Every step that runs cargo or a build script goes through it.
guarded() {
  local before new t rc=0
  need_channel
  before=$(toolchains)
  "$@" || rc=$?
  new=$(LC_ALL=C comm -13 <(echo "$before") <(toolchains))
  if [ -n "$new" ]; then
    for t in $new; do rustup toolchain uninstall "$t" >&2 || true; done
    die "$cmd made rustup install $(echo "$new" | tr '\n' ' ')(uninstalled again): every cargo run must use RUSTUP_TOOLCHAIN=$ch"
  fi
  return "$rc"
}

# The SP1 tests that read this host (its CPU's name): a CI runner (a VM) may differ from a Mac.
MACOS_SP1_HOST_TESTS=(
  metal_device::tests::this_mac_is_supported
)

need_env() { local v; for v; do [ -n "${!v:-}" ] || die "$v is not set (macos-sp1.sh source sets SP1_DIR and SP1_SRC)"; done; }
mk() {
  need_env SP1_DIR SP1_SRC ZKMINER_SP1_GUESTS_DIR
  local ch; need_channel
  RUSTUP_TOOLCHAIN=$ch make -C "$repo" -f Makefile.mac ENV_SH=/nonexistent RISC0_SRC="${RISC0_SRC:-git}" SP1_SERVER_RUST="$ch" \
    SP1_SRC="$SP1_SRC" SP1_DIR="$SP1_DIR" ZKMINER_SP1_GUESTS_DIR="$ZKMINER_SP1_GUESTS_DIR" \
    SP1_TARGET_DIR="$sp1_target" SP1_SERVER_TARGET_DIR="$server_target" "$@"
}
# <target dir> <kept path>...: everything else under <target dir> goes (disk: the runner has 14 GB).
prune() {
  local t=$1 k keep; shift
  for k; do [ -e "$t/$k" ] || die "no $t/$k"; done
  local before; before=$(du -sh "$t" | cut -f1)
  keep=$(mktemp -d "$t.keep.XXXXXX")
  for k; do mkdir -p "$keep/$(dirname "$k")"; mv "$t/$k" "$keep/$k"; done
  rm -rf "$t"; mv "$keep" "$t"; chmod 0755 "$t"
  echo "macos-sp1: $t $before -> $(du -sh "$t" | cut -f1) (kept $*)"
}

cmd=${1:-}; [ $# -gt 0 ] && shift
case $cmd in
  check)
    setting=${1:-}; ref=${2:-}
    case $setting in
      on|off) ;;
      *) die "the SP1 setting (input sp1, else the repository variable ZKMINER_MACOS_SP1) must be on or off, not '$setting'" ;;
    esac
    if [ -n "$ref" ]; then
      [[ "$ref" =~ ^[0-9a-f]{40}$ ]] || die "sp1_ref must be a full hemilabs/sp1 commit (40 hex digits), not '$ref'"
      [ "$setting" = on ] || die "sp1_ref is set, but SP1 is off for this run (input sp1: on)"
      [ "${REF_TYPE:-}" != tag ] || die "a tag builds SP1 from the commit Cargo.toml pins only (no sp1_ref)"
    fi
    echo "$setting"
    ;;

  source)
    dir=${1:?usage: $0 source <dir> [<rev>]}; rev=${2:-}
    p=$(pin); [ -n "$p" ] || die "no hemilabs/sp1 rev in Cargo.toml's sp1-sdk patch"
    rev=${rev:-$p}
    [[ "$rev" =~ ^[0-9a-f]{40}$ ]] || die "the SP1 commit must be 40 hex digits, not '$rev'"
    url=${SP1_GIT_URL:-https://github.com/hemilabs/sp1}
    if [ "$rev" = "$p" ]; then mode=git; else mode=local; fi
    rm -rf "$dir"; mkdir -p "$dir"; dir=$(cd "$dir" && pwd)
    git init -q "$dir"
    git -C "$dir" remote add origin "$url"
    git -C "$dir" -c protocol.version=2 fetch -q --depth 1 --no-tags origin "$rev" \
      || die "cannot fetch $rev from $url (it must be a pushed commit, reachable from a branch or tag)"
    git -C "$dir" -c advice.detachedHead=false checkout -q --detach FETCH_HEAD
    head=$(git -C "$dir" rev-parse HEAD)
    [ "$head" = "$rev" ] || die "$dir is at $head after fetching $rev"
    [ -f "$dir/sp1-gpu/scripts/metal-env.sh" ] \
      || die "hemilabs/sp1 $rev has no Metal backend (sp1-gpu/scripts/metal-env.sh)$([ "$mode" = git ] && echo ": it is the commit Cargo.toml pins, which must be a commit with the Metal port (hemilabs/sp1 #30 or later)")"
    [ -f "$dir/crates/sdk/Cargo.toml" ] && [ -f "$dir/SP1_CIRCUIT_VERSION" ] \
      || die "$dir is not an SP1 tree (no crates/sdk/Cargo.toml or SP1_CIRCUIT_VERSION)"
    if [ "$mode" = local ]; then
      echo "::warning::SP1 from hemilabs/sp1 $rev, not the commit Cargo.toml pins ($p): the kit says sp1_src=local, and a release refuses it"
    fi
    echo "macos-sp1: hemilabs/sp1 $rev ($mode; Cargo.toml pins $p) in $dir, $(du -sh "$dir" | cut -f1), circuit $(tr -d ' \n' < "$dir/SP1_CIRCUIT_VERSION")"
    [ -f "$dir/Cargo.lock" ] || die "$dir has no Cargo.lock"
    lock=$(shasum -a 256 "$dir/Cargo.lock" | cut -d' ' -f1)
    unpinned=0; [ "$mode" = git ] || unpinned=1
    if [ -n "${GITHUB_ENV:-}" ]; then
      printf '%s\n' "SP1_DIR=$dir" "SP1_SRC=$mode" "SP1_CARGO_LOCK=$lock" "SP1_ALLOW_UNPINNED=$unpinned" >> "$GITHUB_ENV"
    else
      printf 'export SP1_DIR=%q SP1_SRC=%s SP1_CARGO_LOCK=%s SP1_ALLOW_UNPINNED=%s\n' "$dir" "$mode" "$lock" "$unpinned"
    fi
    ;;

  build-worker)
    guarded mk mac-build-sp1-worker || exit $?
    ;;

  unit-tests)
    [ -x "$worker_bin" ] && [ -f "$worker_bin.sp1-commit" ] || die "no $worker_bin with its stamp (macos-sp1.sh build-worker first)"
    skips=(); for t in "${MACOS_SP1_HOST_TESTS[@]}"; do skips+=(--skip "$t"); done
    echo "== zkminer-prove-sp1's unit tests (without ${MACOS_SP1_HOST_TESTS[*]})"
    guarded mk mac-test-sp1 SP1_TEST_ARGS="${skips[*]}" || exit $?
    prune "$sp1_target" release/zkminer-prove-sp1 release/zkminer-prove-sp1.sp1-commit
    ;;

  build-server)
    need_env SP1_DIR
    need_channel
    v=$(cd "$SP1_DIR" && RUSTUP_TOOLCHAIN=$ch rustc -V) || die "rustc $ch does not run in $SP1_DIR (macos-toolchains.sh installs it)"
    echo "macos-sp1: the SP1 server is built with $v (RUSTUP_TOOLCHAIN=$ch; $SP1_DIR/rust-toolchain.toml says $(sed -n 's/^channel = //p' "$SP1_DIR/rust-toolchain.toml" 2>/dev/null | tr -d '"'))"
    guarded mk mac-build-sp1-server || exit $?
    prune "$server_target" release/sp1-gpu-server release/sp1-gpu-server.sp1-commit
    ;;

  kit)
    r0=${1:?usage: $0 kit <RISC Zero kit> <out dir>}; out=${2:?usage: $0 kit <RISC Zero kit> <out dir>}
    need_env SP1_DIR SP1_SRC
    for f in "$worker_bin" "$server_bin"; do [ -x "$f" ] && [ -f "$f.sp1-commit" ] || die "no $f with its stamp"; done
    w=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/zkminer-sp1-kit.XXXXXX")
    trap 'rm -rf "$w"' EXIT
    mkdir -p "$w/r0" "$w/sp1"
    tar -xzf "$r0" -C "$w/r0" || die "cannot unpack $r0"
    k0=$(echo "$w"/r0/zkminer-*-macos-arm64)
    [ -f "$k0/BUILDINFO" ] || die "$r0 has no BUILDINFO"
    [ "$(info "$k0/BUILDINFO" sp1)" = no ] || die "$r0 is not a RISC Zero kit (BUILDINFO sp1=$(info "$k0/BUILDINFO" sp1))"
    head=$(git -C "$repo" rev-parse HEAD)
    [ "$(info "$k0/BUILDINFO" commit)" = "$head" ] || die "$r0 is of commit $(info "$k0/BUILDINFO" commit), this checkout is $head"
    mkdir -p "$repo/target/release"
    cp "$k0/zkminer" "$repo/target/release/zkminer"
    cp "$k0/provers/zkminer-prove-risc0-metal" "$repo/target/release/zkminer-prove-risc0-metal"
    cp "$k0/provers/zkminer-prove-risc0-cpu" "$repo/target/release/zkminer-prove-risc0-cpu"
    chmod 0755 "$repo/target/release/zkminer" "$repo/target/release/zkminer-prove-risc0-metal" \
      "$repo/target/release/zkminer-prove-risc0-cpu"
    guarded env KIT_SP1=1 ASSEMBLE_SKIP_BUILD=1 AOT_ARCHES=none ENV_SH=/nonexistent \
      SP1_DIR="$SP1_DIR" SP1_SRC="$SP1_SRC" SP1_TARGET_DIR="$sp1_target" SP1_SERVER_TARGET_DIR="$server_target" \
      "$ci/assemble-macos.sh" "$out" || exit $?
    kit=$(echo "$out"/zkminer-*-macos-arm64.tar.gz)
    [ -f "$kit" ] || die "assemble-macos.sh left no kit in $out"
    tar -xzf "$kit" -C "$w/sp1"
    k1=$(echo "$w"/sp1/zkminer-*-macos-arm64)
    [ "$(basename "$k0")" = "$(basename "$k1")" ] || die "the kits are named $(basename "$k0") and $(basename "$k1")"
    # The RISC Zero half of the SP1 kit is the RISC Zero kit the build job built and checked.
    bad=0
    while IFS= read -r f; do
      case $f in README.md|BUILDINFO|SHA256SUMS) continue ;; esac
      cmp -s "$k0/$f" "$k1/$f" || { echo "::error::$f differs from the RISC Zero kit's" >&2; bad=1; }
    done < <(cd "$k0" && find . -type f | sed 's|^\./||' | LC_ALL=C sort)
    extra=$(comm -13 <(cd "$k0" && find . -type f | sed 's|^\./||' | LC_ALL=C sort) <(cd "$k1" && find . -type f | sed 's|^\./||' | LC_ALL=C sort) | tr '\n' ' ')
    want_extra="provers/sp1-gpu-server-metal provers/zkminer-prove-sp1 tools/sp1-groth16.sh tools/sp1-groth16.sha256 "
    [ "$extra" = "$want_extra" ] || { echo "::error::the SP1 kit adds '$extra' to the RISC Zero kit, want '$want_extra'" >&2; bad=1; }
    d=$(diff <(grep -v '^sp1=no$' "$k0/BUILDINFO") <(grep -v '^sp1' "$k1/BUILDINFO") || true)
    [ -z "$d" ] || { echo "::error::the SP1 kit's BUILDINFO is not the RISC Zero kit's plus the SP1 lines:" >&2; echo "$d" >&2; bad=1; }
    [ "$bad" = 0 ] || die "the SP1 kit is not the RISC Zero kit plus SP1"
    echo "macos-sp1: $(basename "$kit"): the RISC Zero kit's files unchanged, plus $want_extra"
    grep '^sp1' "$k1/BUILDINFO" | sed 's/^/  /'
    ;;

  kit-tests)
    r0=${1:?usage: $0 kit-tests <RISC Zero kit> <SP1 kit>}; kit=${2:?usage: $0 kit-tests <RISC Zero kit> <SP1 kit>}
    need_env SP1_DIR
    for f in "$worker_bin" "$server_bin"; do [ -x "$f" ] || die "no $f"; done
    version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$repo/Cargo.toml" | head -1)
    head=$(git -C "$repo" rev-parse HEAD)
    echo "== check-macos-kit.py on the SP1 kit"
    python3 -I "$ci/check-macos-kit.py" --version "$version" --commit "$head" "$kit"
    echo "== test-check-macos-kit.sh on the SP1 kit"
    "$ci/test-check-macos-kit.sh" "$kit" "$head"
    echo "== test-macos-kit-sp1.sh (the real worker and server; no GPU case)"
    guarded env KIT_SP1_TEST_SKIP_GPU=1 SP1_TEST_TREE="$SP1_DIR" "$ci/test-macos-kit-sp1.sh" "$r0" "$server_bin" "$worker_bin" || exit $?
    ;;

  *) usage ;;
esac
