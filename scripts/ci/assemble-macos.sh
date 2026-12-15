#!/usr/bin/env bash
# Builds and assembles the macOS (Apple Silicon, Metal) beta release kit (B9-PKG):
#
#   assemble-macos.sh <release dir>
#
# The macOS counterpart of assemble-release.sh. It builds on this Mac (Makefile.mac), so run it from
# a clean checkout. <release dir> gets:
# - zkminer-<version>-macos-arm64.tar.gz, which unpacks into zkminer-<version>-macos-arm64/:
#     zkminer                            the CLI
#     provers/zkminer-prove-risc0-metal  the Metal worker
#     provers/zkminer-prove-risc0-cpu    the Keccak STARK stage's CPU unit (a risc0 worker without a
#                                        GPU feature, crates/zkminer-prover/src/pq_unit.rs): it
#                                        re-proves the Metal worker's succinct receipt for the Keccak
#                                        STARK proof systems; without it the miner claims none of them
#     provers/zkminer-prove-sp1          with KIT_SP1=1: the SP1 worker (SP1 on Metal, on by default
#                                        only on M5 Max Macs with 36 GB or more, KS1B; kill switch
#                                        KS1, ZKMINER_SP1_METAL; BUILDINFO sp1_metal_default=m5max-36gb)
#     provers/sp1-gpu-server-metal       with KIT_SP1=1: its Metal sp1-gpu-server (hemilabs/sp1)
#     metal-aot/                         the offline (AOT) Metal archive set of that worker, for the GPU
#                                        families in AOT_ARCHES (manifest.jsonl, SHA256SUMS, WORKER)
#     install.sh                         installs into ~/.zkminer (packaging/macos/install.sh)
#     tools/                             install-metal-aot.sh and build-metal-aot.sh (scripts/mac),
#                                        macos-smoke.sh (scripts/ci: launch, device probe, one proof);
#                                        with KIT_SP1=1 also sp1-groth16.sh and sp1-groth16.sha256
#                                        (scripts/mac: SP1's Groth16 circuit, pinned file by file)
#     README.md                          packaging/macos/README.md, its <!-- kit:sp1 --> or
#                                        <!-- kit:no-sp1 --> blocks kept as the kit has SP1 or not
#     LICENSE, BUILDINFO                 what was built from what, and what install.sh checks
#     SHA256SUMS                         over every file above
# - SHA256SUMS over the tarball.
# The risc0-groth16 component (2.4 GB) and SP1's Groth16 circuit (8.4 GB) are never in the kit
# (install.sh --with-sp1-groth16 or the SP1 worker's warm-up fetch the latter). The risc0 worker
# downloads its component, pinned by its
# SHA-256, at its first warm-up (install.sh --with-groth16 fetches it ahead). The kit is unsigned
# (no Developer ID, not notarized): install.sh clears com.apple.quarantine from what it installs.
# check-macos-release.sh checks the tarball at the end (Mach-O libraries, minimum macOS, metallib
# target, archives against the worker, no Groth16 files).
#
# Settings (environment):
# - ZKMINER_MACOS_MIN    the minimum macOS: the binaries' LC_BUILD_VERSION minos and the Metal
#                        libraries' target (default 26.0, B9-M26; docs/macos-beta.md says why).
#                        27.0 is B9-PKG's kit (revert knob). `sdk` changes no build flag (revert
#                        knob): the binaries keep minos 11.0 and the Metal libraries target the build
#                        SDK, so the kit's minimum (BUILDINFO min_macos, which install.sh enforces)
#                        is the newer of the two, the SDK's version (27.2 with the CLT 27.2 SDK).
# - AOT_ARCHES           GPU families of the archive set (default applegpu_g17s; `none`: no set, as
#                        CI and the beta build it). packaging/macos/README.md describes a kit
#                        without archives; a kit with them needs its archive text back first
#                        (check-macos-kit.py fails a README that does not match the kit, BETA-FIX)
# - AOT_OS_MAJORS        the macOS major versions the set has archives for, each keyed macos<N> and
#                        built with metal-tt -macos-version-min <N>.0 (the runtime opens only its own
#                        major's files). Default: the validated ones (macos-validated.sh
#                        VALIDATED_AOT_OS_MAJORS: 27), whatever macOS the build host runs: a macOS 27
#                        runtime opens a macos26 archive (renamed to its key) but takes no pipeline
#                        from it (B9-M26 note), so a macos26 set is unvalidated GPU code, and macOS 26
#                        compiles the pipelines once at first start instead (~1 min on an M5 Max).
#                        A major outside the validated ones (e.g. `26 27`) also needs
#                        AOT_ALLOW_UNVALIDATED_OS=1 (BUILDINFO aot_os_unvalidated then lists it).
#                        Must not be older than the kit's minimum.
# - METAL_COMPILER_UNVALIDATED=1  accept metallibs from another compiler than the validated one
#                        (macos-validated.sh VALIDATED_METAL_COMPILER; CI gets it from
#                        fetch-metal-toolchain.sh); without it such a build is refused
# - AOT_VALIDATED        families install.sh installs archives for (default applegpu_g17s: the only one
#                        validated on hardware); other Macs compile their pipelines at first start
# - AOT_SRC              a prebuilt set for exactly this worker instead of building one (e.g. made on a
#                        Mac with a GPU when the build host has none; the digests are checked)
# - RISC0_SRC            passed to Makefile.mac (default git: the hemilabs/risc0 rev Cargo.toml pins).
#                        Either way the risc0 commit built must contain the M2 NTT fix
#                        (macos-validated.sh RISC0_M2_NTT_FIX; checked in cargo's git database or
#                        the RISC0_DIR checkout, fail-closed; BUILDINFO risc0_m2_ntt_fix=<sha> ok)
# - KIT_SP1              1: build (Makefile.mac mac-build-sp1) and ship the SP1 worker and its Metal
#                        server (SP1 Metal port ZS6); 0 (default): the RISC Zero kit as before, so
#                        CI's macOS build, which has no SP1 checkout and no Go, is unchanged (ZS7
#                        moves CI). SP1 on Metal in the kit is on by default only on M5 Max Macs
#                        (not Ultra) with 36 GB or more and off on every other Mac, and
#                        ZKMINER_SP1_METAL or [prover] sp1_metal overrides that (kill switch KS1,
#                        KS1A, KS1B): the worker must carry the switch.
#                        Makefile.mac reads SP1_SRC (auto: local when SP1_DIR holds a checkout),
#                        SP1_DIR (default <repo>/../deps/sp1-metal), SP1_TARGET_DIR,
#                        SP1_SERVER_TARGET_DIR, SP1_ALLOW_DIRTY and SP1_ALLOW_UNPINNED from the
#                        environment; they also tell this script where the binaries are. A local
#                        SP1_DIR must contain the commit Cargo.toml pins (Makefile.mac refuses the
#                        default deps/sp1-metal, on the pre-pin branch, SP1-PIN); CI builds the pin
#                        itself, SP1_SRC=git with SP1_DIR from `macos-sp1.sh source <dir>`. The kit's minimum macOS reaches
#                        the SP1 builds as ZKMINER_MACOS_MIN.
# - ZKMINER_VERSION      default [workspace.package].version of Cargo.toml
# - ASSEMBLE_SKIP_BUILD=1  package target/release as it is (it must have been built by this script's
#                        settings, which the checks verify)
# - ASSEMBLE_BUILD_ONLY=1  stop after the build and its checks (minimum macOS, compiler), before the
#                        archives and the kit (CI: tests run between the build and the packaging,
#                        which then runs with ASSEMBLE_SKIP_BUILD=1; B9-CI)
# - ASSEMBLE_ENV_OUT=<file>  write the build environment this script sets (the target rustflags,
#                        METAL_TC) to <file> as export lines, so a later cargo call (CI's tests)
#                        builds with the kit's settings (B9-CI)
# - ASSEMBLE_ENV_ONLY=1  with ASSEMBLE_ENV_OUT: write it and stop, before the build (B9-CI)
# Needs what Makefile.mac needs (RELEASE-DEPS.md): the Metal toolchain (metal, metallib, metal-tt),
# the rzup Rust guest toolchain, protoc, python3, and a Metal device for the AOT dump tests.
set -euo pipefail

out=${1:?usage: $0 <release dir>}
ci=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$ci/../.." && pwd)
# shellcheck source=macos-validated.sh
. "$ci/macos-validated.sh"
mkdir -p "$out"
out=$(cd "$out" && pwd)

die() { echo "::error::$*" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || die "build the macOS kit on an Apple Silicon Mac (this is $(uname -s) $(uname -m))"
[ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 0 ] || die "this shell runs under Rosetta"

version=${ZKMINER_VERSION:-$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$repo/Cargo.toml" | head -1)}
[ -n "$version" ] || die "no [workspace.package].version in Cargo.toml"
macos_min=${ZKMINER_MACOS_MIN:-26.0}
aot_arches=${AOT_ARCHES:-applegpu_g17s}
aot_validated=${AOT_VALIDATED:-applegpu_g17s}
risc0_src=${RISC0_SRC:-git}
name=zkminer-$version-macos-arm64
worker=$repo/target/release/zkminer-prove-risc0-metal
pq_unit=$repo/target/release/zkminer-prove-risc0-cpu
cli=$repo/target/release/zkminer
kit_sp1=${KIT_SP1:-0}
case "$kit_sp1" in 0|1) ;; *) die "KIT_SP1 must be 0 or 1 (got '$kit_sp1')" ;; esac
sp1_dir=${SP1_DIR:-$(dirname "$repo")/deps/sp1-metal}
sp1_worker=${SP1_TARGET_DIR:-$repo/target/sp1}/release/zkminer-prove-sp1
sp1_server=${SP1_SERVER_TARGET_DIR:-$repo/target/sp1-server}/release/sp1-gpu-server
sp1_bins=()
[ "$kit_sp1" = 0 ] || sp1_bins=("$sp1_worker" "$sp1_server")

# Makefile.mac sources env.sh (the Metal toolchain on PATH) in every recipe, and env.sh sets METAL_TC,
# which would replace the compiler chosen below: source it here, once, and tell make there is none.
env_sh=${ENV_SH:-$(dirname "$repo")/env.sh}
if [ -f "$env_sh" ]; then
  echo "== sourcing $env_sh"
  set +eu
  # shellcheck disable=SC1090
  source "$env_sh"
  set -eu
fi
mk() { make -C "$repo" -f Makefile.mac ENV_SH=/nonexistent RISC0_SRC="$risc0_src" "$@"; }

# The risc0 M2 NTT fix (macos-validated.sh RISC0_M2_NTT_FIX, item KS1F): the risc0 commit the build
# uses must have it in its history, or every proof fails on an Apple M2. Asked of the source cargo
# builds from, not of a branch name: in git mode the commit Cargo.lock resolves hemilabs/risc0 to
# (the build is --locked) in cargo's own git database ($CARGO_HOME/git/db, a full clone), in local
# mode the checkout at RISC0_DIR (Makefile.mac's mode rule for RISC0_SRC=auto). Fails closed: a
# source whose history cannot be read (no such commit there, a shallow clone, no Cargo.lock line)
# refuses the build. Checked before the build (a git-mode commit cargo has not fetched yet is then
# left to the second check) and after it, mandatory; the second sets risc0_fix_rev for BUILDINFO.
r0dir=${RISC0_DIR:-$(dirname "$repo")/deps/risc0-3.1}
case "$risc0_src" in
  git|local) risc0_mode=$risc0_src ;;
  auto) if [ -f "$r0dir/risc0/zkvm/Cargo.toml" ]; then risc0_mode=local; else risc0_mode=git; fi ;;
  *) die "RISC0_SRC must be git, local or auto (got '$risc0_src')" ;;
esac
risc0_fix_rev=
risc0_fix_check() { # <final: 0 before the build, 1 after it>
  local final=$1 rev pin where d src= rc
  if [ "$risc0_mode" = local ]; then
    where="the risc0 checkout $r0dir"
    rev=$(git -C "$r0dir" rev-parse --verify -q 'HEAD^{commit}' 2>/dev/null) || rev=
    if [ -n "$rev" ] && [ "$(git -C "$r0dir" rev-parse --is-shallow-repository 2>/dev/null)" = false ]; then src=$r0dir; fi
  else
    pin=$(sed -n 's/^risc0-zkvm = { git = "https:\/\/github.com\/hemilabs\/risc0", rev = "\([0-9a-f]*\)" }.*/\1/p' "$repo/Cargo.toml")
    [ -n "$pin" ] || die "Cargo.toml pins no hemilabs/risc0 rev for risc0-zkvm: cannot tell whether the build's risc0 has the M2 NTT fix $RISC0_M2_NTT_FIX"
    rev=$(sed -n "s|^source = \"git+https://github.com/hemilabs/risc0?rev=$pin#\([0-9a-f]\{40\}\)\"\$|\1|p" "$repo/Cargo.lock" 2>/dev/null | sort -u)
    [ -n "$rev" ] && [ "$(grep -c . <<<"$rev")" = 1 ] \
      || die "Cargo.lock does not resolve hemilabs/risc0 rev $pin to one commit (${rev:-none}): cannot tell whether the build's risc0 has the M2 NTT fix $RISC0_M2_NTT_FIX"
    where="cargo's git database (${CARGO_HOME:-$HOME/.cargo}/git/db)"
    for d in "${CARGO_HOME:-$HOME/.cargo}"/git/db/risc0-*; do
      [ -d "$d" ] && [ "$(git -C "$d" rev-parse --is-shallow-repository 2>/dev/null)" = false ] || continue
      if git -C "$d" cat-file -e "$rev^{commit}" 2>/dev/null; then src=$d; break; fi
    done
  fi
  if [ -z "$src" ]; then
    if [ "$final" = 0 ] && [ "$risc0_mode" = git ]; then
      echo "== risc0 M2 NTT fix: risc0 $rev is not in $where yet; checked after the build"
      return 0
    fi
    die "cannot read the history of risc0 ${rev:-(no commit)} in $where (missing or a shallow clone), so cannot tell whether it has the M2 NTT fix $RISC0_M2_NTT_FIX (macos-validated.sh): refusing to build a kit that may fail every proof on an Apple M2"
  fi
  git -C "$src" merge-base --is-ancestor "$RISC0_M2_NTT_FIX" "$rev" 2>/dev/null && rc=0 || rc=$?
  [ "$rc" = 0 ] || die "risc0 $rev (RISC0_SRC=$risc0_src, $src) does not contain hemilabs/risc0 $RISC0_M2_NTT_FIX, the Metal NTT barrier fix (macos-validated.sh RISC0_M2_NTT_FIX): every proof of such a kit fails on an Apple M2 (applegpu_g14). Pin a hemilabs/risc0 commit that has it (git merge-base --is-ancestor $RISC0_M2_NTT_FIX <rev>)"
  echo "== risc0 M2 NTT fix: risc0 $rev contains $RISC0_M2_NTT_FIX ($src)"
  risc0_fix_rev=$rev
}

# Never MACOSX_DEPLOYMENT_TARGET, in any mode: it changes the Metal compiler's target without changing
# risc0's kernel cache key (metal-tc.sh), and breaks the build's proc-macros (below).
[ -z "${MACOSX_DEPLOYMENT_TARGET:-}" ] || die "unset MACOSX_DEPLOYMENT_TARGET (ZKMINER_MACOS_MIN sets the minimum macOS)"
if [ "$macos_min" = sdk ]; then
  echo "== minimum macOS: what the toolchains default to (ZKMINER_MACOS_MIN=sdk)"
else
  [[ "$macos_min" =~ ^[0-9]+\.[0-9]+$ ]] || die "ZKMINER_MACOS_MIN must be <major>.<minor> or sdk (got '$macos_min')"
  [ -z "${RUSTFLAGS:-}" ] || die "RUSTFLAGS is set; it would replace the target rustflags this build needs"
  # Not MACOSX_DEPLOYMENT_TARGET: risc0-build passes the environment (all but CARGO*) to the guest
  # builds, whose proc-macros it would break like ours below. The minimum goes to the two places that
  # decide where the kit runs:
  # 1. The Mach-O binaries' LC_BUILD_VERSION minos (dyld refuses to start them on an older macOS),
  #    through the linker. The release profile's `strip = "debuginfo"` runs the Command Line Tools'
  #    strip on every linked image; for a minimum of 12.0 or later its output has a string table that
  #    is not 8-byte aligned, which dyld refuses to load ("mis-aligned LINKEDIT string pool"; the build's
  #    own proc-macros fail first, E0463). So no strip step (`-C strip=none`, after cargo's own
  #    `-C strip=debuginfo`: the last wins), and the linker's -S drops the same debug symbols (STABS).
  #    Only this cargo sees these flags (risc0-build drops CARGO* for the guests).
  export CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS="${CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS:+$CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS }-C strip=none -C link-arg=-Wl,-S -C link-arg=-mmacosx-version-min=$macos_min"
  # 2. The Metal libraries' target OS (Metal does not load a library built for a newer macOS; by
  #    default the compiler targets the build SDK's version). risc0-build-kernel takes no target flag,
  #    but finds its compiler through METAL_TC: metal-tc.sh makes a toolchain directory whose `metal`
  #    adds -mmacosx-version-min and whose `--version` names it, which also keys risc0's kernel cache
  #    (~/Library/Caches/com.risczero.RISC-Zero.risc0, keyed by that version line, not by any target)
  #    apart from builds for another target: a 26.0 build never reuses a 27.x library, or the
  #    reverse. The AOT dump tests build with the same compiler, so their metallibs match.
  #    The directory's name holds a fingerprint of the real compiler (metal-tc.sh --in): cargo reruns
  #    the kernel build scripts only when METAL_TC's value changes, so another compiler behind one
  #    fixed path would leave the old compiler's metallibs in the build (B9-M26 review).
  real_metal=${METAL_TC:+$METAL_TC/usr/bin/metal}
  [ -n "$real_metal" ] && [ -x "$real_metal" ] || real_metal=$(xcrun --sdk macosx --find metal 2>/dev/null || command -v metal || true)
  [ -x "$real_metal" ] || die "no Metal compiler (xcrun --sdk macosx --find metal): RELEASE-DEPS.md"
  # A METAL_TC that is itself a metal-tc.sh directory (a rerun): wrap the compiler it wraps.
  if grep -q '^# metal-tc.sh: real=' "$real_metal" 2>/dev/null; then
    real_metal=$(sed -n 's/^# metal-tc.sh: real=//p' "$real_metal")
  fi
  tc=$("$ci/metal-tc.sh" "$macos_min" --in "$repo/target/macos-kit" "$real_metal") || die "metal-tc.sh failed"
  export METAL_TC=$tc
  echo "== minimum macOS $macos_min (linker minos; Metal compiler $real_metal with -mmacosx-version-min=$macos_min, METAL_TC=$tc)"
fi

if [ -n "${ASSEMBLE_ENV_OUT:-}" ]; then
  : > "$ASSEMBLE_ENV_OUT"
  for v in CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS METAL_TC; do
    [ -n "${!v:-}" ] && printf 'export %s=%q\n' "$v" "${!v}" >> "$ASSEMBLE_ENV_OUT"
  done
  echo "== build environment written to $ASSEMBLE_ENV_OUT"
  [ "${ASSEMBLE_ENV_ONLY:-0}" != 1 ] || exit 0
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/zkminer-macos-kit.XXXXXX")
trap 'rm -rf "$work"' EXIT

risc0_fix_check 0
echo "== build (Makefile.mac, RISC0_SRC=$risc0_src)"
if [ "${ASSEMBLE_SKIP_BUILD:-0}" != 1 ]; then
  mk mac-build-worker
  if [ "$kit_sp1" = 1 ]; then
    echo "== build the SP1 worker and server (Makefile.mac mac-build-sp1, SP1_DIR=$sp1_dir)"
    ZKMINER_MACOS_MIN=$macos_min mk SP1_DIR="$sp1_dir" \
      SP1_TARGET_DIR="$(dirname "$(dirname "$sp1_worker")")" SP1_SERVER_TARGET_DIR="$(dirname "$(dirname "$sp1_server")")" \
      mac-build-sp1
  fi
fi
[ -x "$worker" ] && [ -x "$pq_unit" ] && [ -x "$cli" ] || die "missing $worker, $pq_unit or $cli"
for f in ${sp1_bins[@]+"${sp1_bins[@]}"}; do
  [ -x "$f" ] || die "missing $f (KIT_SP1=1: make -f Makefile.mac mac-build-sp1, or this script without ASSEMBLE_SKIP_BUILD=1)"
done
risc0_fix_check 1

# The build's minimum macOS: LC_BUILD_VERSION of both binaries and the target OS of every metallib
# the worker embeds; a Mac must satisfy both (dyld refuses an older macOS than minos, Metal a library
# for a newer macOS than the Mac's). check-macos-release.sh repeats this on the tarball.
if [ "$macos_min" != sdk ]; then
  "$ci/check-macos-release.sh" --binaries "$macos_min" "$worker" "$pq_unit" "$cli" ${sp1_bins[@]+"${sp1_bins[@]}"} \
    || die "the build is not for macOS $macos_min (ASSEMBLE_SKIP_BUILD=1 with a build of other settings?)"
  bin_minos=$macos_min metal_target=$macos_min
else
  read -r bin_minos metal_target < <("$ci/check-macos-release.sh" --requirements "$worker" "$pq_unit" "$cli" ${sp1_bins[@]+"${sp1_bins[@]}"}) \
    || die "cannot read the build's minos and metallib target"
  [ "$metal_target" != none ] || die "$worker embeds no metallib"
fi
expect_os=$(printf '%s\n' "$bin_minos" "$metal_target" | sort -t. -k1,1n -k2,2n | tail -1)
echo "== minimum macOS $expect_os (binaries: minos $bin_minos; Metal libraries: macOS $metal_target)"

# The compiler that built the metallibs, as their AIR names it (not as the compiler on PATH says: a
# build reused from another compiler would be mislabelled). One compiler, the wrapped one (when this
# script chose it), and the validated one unless METAL_COMPILER_UNVALIDATED=1.
# The SP1 server's metallib too: one compiler for every GPU kernel in the kit.
kernels=("$worker"); [ "$kit_sp1" = 0 ] || kernels+=("$sp1_server")
metal_version=$("$ci/check-macos-release.sh" --compilers "${kernels[@]}") || die "cannot read the compiler of the metallibs in ${kernels[*]}: $metal_version"
[ "$(grep -c . <<<"$metal_version")" = 1 ] || die "${kernels[*]} embed metallibs of more than one compiler: $(echo $metal_version)"
if [ -n "${real_metal:-}" ]; then
  want=$("$real_metal" --version 2>/dev/null | head -1)
  [ "$metal_version" = "$want" ] || die "$worker's metallibs were built by '$metal_version', not by $real_metal ('$want'): a stale build (cargo clean -p the kernel crates, or a fresh target dir)"
fi
metal_validated=yes
if [ "$metal_version" != "$VALIDATED_METAL_COMPILER" ]; then
  [ "${METAL_COMPILER_UNVALIDATED:-0}" = 1 ] \
    || die "$worker's metallibs were built by '$metal_version', not by the validated '$VALIDATED_METAL_COMPILER' (scripts/ci/fetch-metal-toolchain.sh gives it; METAL_COMPILER_UNVALIDATED=1 accepts another)"
  echo "== warning: metallibs by '$metal_version', not the validated compiler (METAL_COMPILER_UNVALIDATED=1)"
  metal_validated=no
fi
echo "== Metal compiler: $metal_version"

# SP1 (KIT_SP1=1): a worker and a server from one SP1 tree (Makefile.mac's .sp1-commit stamps, the
# server's own commit=), the server the SDK accepts (--version = Cargo.lock's sp1-sdk) and a Metal
# build, a worker with the kill switch (KS1: without it SP1 on Metal could not be turned off in the
# kit, and it would ignore the M5 Max default of KS1B), and the pins of the Groth16 circuit this SP1
# tree uses.
if [ "$kit_sp1" = 1 ]; then
  sp1_tag=$(cat "$sp1_worker.sp1-commit" 2>/dev/null || true)
  sp1_server_tag=$(cat "$sp1_server.sp1-commit" 2>/dev/null || true)
  [ -n "$sp1_tag" ] || die "$sp1_worker has no .sp1-commit stamp (Makefile.mac mac-build-sp1-worker writes it after its checks)"
  [ "$sp1_tag" = "$sp1_server_tag" ] || die "the SP1 worker's SDK is from hemilabs/sp1 '$sp1_tag', the server from '$sp1_server_tag': not one tree"
  sp1_commit=${sp1_tag%%+*}
  [[ "$sp1_commit" =~ ^[0-9a-f]{40}$ ]] || die "the SP1 stamp '$sp1_tag' names no commit"
  sp1_dirty=no
  if [ "$sp1_tag" != "$sp1_commit" ]; then
    [ "${SP1_ALLOW_DIRTY:-0}" = 1 ] || die "the SP1 worker and server were built from uncommitted SP1 changes ($sp1_tag); SP1_ALLOW_DIRTY=1 packages them anyway"
    sp1_dirty=yes
  fi
  caps=$("$sp1_server" --capabilities) || die "$sp1_server --capabilities failed"
  grep -qx 'backend=metal' <<<"$caps" || die "$sp1_server is not a Metal build (--capabilities: $(echo $caps))"
  [ "$(sed -n 's/^commit=//p' <<<"$caps")" = "$sp1_commit" ] || die "$sp1_server names commit '$(sed -n 's/^commit=//p' <<<"$caps")', its stamp $sp1_commit"
  sp1_sdk=$(awk '$0 == "name = \"sp1-sdk\"" { getline; gsub(/"/, "", $3); print $3; exit }' "$repo/Cargo.lock")
  sp1_server_version=$("$sp1_server" --version) || die "$sp1_server --version failed"
  [ -n "$sp1_sdk" ] && [ "$sp1_server_version" = "$sp1_sdk" ] || die "$sp1_server --version says '$sp1_server_version', Cargo.lock's sp1-sdk is '$sp1_sdk': the worker's SDK would refuse it"
  LC_ALL=C grep -aqF ZKMINER_SP1_METAL "$sp1_worker" \
    || die "$sp1_worker has no SP1-on-Metal kill switch (ZKMINER_SP1_METAL, item KS1): in the kit SP1 on Metal could not be turned off, and it would ignore the M5 Max default (KS1B)"
  # The circuit: the version and the verifying key of this SP1 tree, and the pins of that version.
  [ -f "$sp1_dir/SP1_CIRCUIT_VERSION" ] || die "no $sp1_dir/SP1_CIRCUIT_VERSION (SP1_DIR must be the tree the SP1 binaries were built from)"
  if git -C "$sp1_dir" rev-parse HEAD > /dev/null 2>&1; then
    [ "$(git -C "$sp1_dir" rev-parse HEAD)" = "$sp1_commit" ] || die "$sp1_dir is at $(git -C "$sp1_dir" rev-parse HEAD), the SP1 binaries were built at $sp1_commit"
  fi
  sp1_circuit=$(tr -d ' \n' < "$sp1_dir/SP1_CIRCUIT_VERSION")
  sp1_pins=$repo/scripts/mac/sp1-groth16-$sp1_circuit.sha256
  [ -f "$sp1_pins" ] || die "no $sp1_pins: hash SP1's Groth16 circuit $sp1_circuit file by file (as scripts/mac/sp1-groth16-v6.1.0.sha256 was) before packaging it"
  vk=$sp1_dir/crates/verifier/vk-artifacts/groth16_vk.bin
  [ -f "$vk" ] && [ "$(shasum -a 256 "$vk" | cut -d' ' -f1)" = "$(awk '$2 == "groth16_vk.bin" { print $1 }' "$sp1_pins")" ] \
    || die "$sp1_pins does not pin the Groth16 verifying key SP1's verifier embeds ($vk)"
  sp1_url_base=https://sp1-circuits.s3-us-east-2.amazonaws.com
  LC_ALL=C grep -aqF "$sp1_url_base" "$sp1_worker" || die "$sp1_worker does not name $sp1_url_base (another SDK?)"
  # Makefile.mac's SP1_SRC=auto: local when SP1_DIR holds a checkout.
  sp1_src=${SP1_SRC:-auto}
  if [ "$sp1_src" = auto ]; then
    [ -f "$sp1_dir/crates/sdk/Cargo.toml" ] && sp1_src=local || sp1_src=git
  fi
  echo "== SP1: hemilabs/sp1 $sp1_tag ($sp1_src), sp1-gpu-server $sp1_server_version (Metal), circuit $sp1_circuit"
fi
if [ "${ASSEMBLE_BUILD_ONLY:-0}" = 1 ]; then
  echo "== ASSEMBLE_BUILD_ONLY=1: built and checked; no archives, no kit"
  exit 0
fi

echo "== offline Metal archives ($aot_arches)"
aot=$work/metal-aot
aot_unvalidated=
if [ "$aot_arches" = none ]; then
  mkdir -p "$aot"
elif [ -n "${AOT_SRC:-}" ]; then
  [ -f "$AOT_SRC/SHA256SUMS" ] || die "AOT_SRC=$AOT_SRC has no SHA256SUMS"
  cp -R "$AOT_SRC/." "$aot/"
else
  # One set per macOS major version: the runtime opens only macos<its major> archives (after
  # os<its build>), on every release of that major (risc0 tools/metal_aot README). By default only
  # the validated majors, never the build host's own (see AOT_OS_MAJORS above). Each is built by mac-build-aot with
  # metal-tt -macos-version-min <major>.0 into its own directory (reused while the worker is
  # unchanged), then merged: one SHA256SUMS, one manifest.jsonl, one WORKER line per set.
  min_major=${expect_os%%.*}
  majors=${AOT_OS_MAJORS:-$VALIDATED_AOT_OS_MAJORS}
  for m in $majors; do
    [[ "$m" =~ ^[0-9]+$ ]] || die "AOT_OS_MAJORS: '$m' is not a macOS major version"
    [ "$m" -ge "$min_major" ] || die "AOT_OS_MAJORS: macOS $m is older than the kit's minimum $expect_os"
    if [[ " $VALIDATED_AOT_OS_MAJORS " != *" $m "* ]]; then
      [ "${AOT_ALLOW_UNVALIDATED_OS:-0}" = 1 ] \
        || die "AOT_OS_MAJORS: macos$m archives are not validated on hardware (validated: $VALIDATED_AOT_OS_MAJORS); AOT_ALLOW_UNVALIDATED_OS=1 builds them anyway"
      aot_unvalidated="${aot_unvalidated:+$aot_unvalidated }macos$m"
    fi
  done
  echo "== archive keys: $(for m in $majors; do printf 'macos%s ' "$m"; done)${aot_unvalidated:+(unvalidated: $aot_unvalidated)}"
  mkdir -p "$aot"; : > "$aot/manifest.jsonl"; : > "$aot/WORKER"
  for m in $majors; do
    AOT_MACOS_MIN=$m.0 mk AOT_ARCHES="$aot_arches" AOT_OUT="$repo/target/macos-kit/aot-macos$m" mac-build-aot
    set_dir=$repo/target/macos-kit/aot-macos$m
    n=$(find "$set_dir" -name "*-macos$m-*.binarchive" | wc -l | tr -d ' ')
    [ "$n" -gt 0 ] && [ "$n" = "$(find "$set_dir" -name '*.binarchive' | wc -l | tr -d ' ')" ] \
      || die "$set_dir does not hold only macos$m archives"
    cp "$set_dir"/*.binarchive "$aot/"
    cat "$set_dir/manifest.jsonl" >> "$aot/manifest.jsonl"
    cat "$set_dir/WORKER" >> "$aot/WORKER"
  done
  (cd "$aot" && shasum -a 256 *.binarchive > SHA256SUMS)
fi

echo "== stage $name"
kit=$work/$name
mkdir -p "$kit/provers" "$kit/tools"
cp "$cli" "$kit/zkminer"
cp "$worker" "$kit/provers/"
cp "$pq_unit" "$kit/provers/"
cp -R "$aot" "$kit/metal-aot"
cp "$repo/packaging/macos/install.sh" "$kit/install.sh"
# The README's SP1 and no-SP1 blocks (marker lines of their own): the kit's kind stays, the other
# goes, and so do the markers. A marker out of place stops the kit (check-macos-kit.py rechecks).
readme_kind=$([ "$kit_sp1" = 1 ] && echo sp1 || echo no-sp1)
awk -v keep="$readme_kind" '
  /^<!-- kit:(sp1|no-sp1) -->$/ { if (blk != "") bad = 1; blk = $0; sub(/^<!-- kit:/, "", blk); sub(/ -->$/, "", blk); next }
  /^<!-- \/kit:(sp1|no-sp1) -->$/ { t = $0; sub(/^<!-- \/kit:/, "", t); sub(/ -->$/, "", t); if (t != blk) bad = 1; blk = ""; next }
  /<!-- \/?kit:/ { bad = 1 }
  blk == "" || blk == keep { print }
  END { if (bad || blk != "") exit 1 }' "$repo/packaging/macos/README.md" > "$kit/README.md" \
  || die "packaging/macos/README.md: its <!-- kit:sp1 --> / <!-- kit:no-sp1 --> blocks do not nest (each opens and closes on a line of its own)"
cp "$repo/scripts/mac/install-metal-aot.sh" "$repo/scripts/mac/build-metal-aot.sh" "$kit/tools/"
cp "$repo/scripts/ci/macos-smoke.sh" "$kit/tools/"
if [ "$kit_sp1" = 1 ]; then
  cp "$sp1_worker" "$kit/provers/zkminer-prove-sp1"
  cp "$sp1_server" "$kit/provers/sp1-gpu-server-metal"
  cp "$repo/scripts/mac/sp1-groth16.sh" "$kit/tools/"
  cp "$sp1_pins" "$kit/tools/sp1-groth16.sha256"
fi
cp "$repo/LICENSE" "$kit/LICENSE"

# The Groth16 component the worker downloads (crates/zkminer-prove-risc0/src/groth16_component.rs),
# for install.sh --with-groth16; check-macos-release.sh checks that the worker pins the same blob.
g16=$repo/crates/zkminer-prove-risc0/src/groth16_component.rs
g16_version=$(sed -n 's/^pub(crate) const VERSION: &str = "\(.*\)";/\1/p' "$g16")
g16_sha=$(sed -n 's/^const ARCHIVE_SHA256: &str = "\([0-9a-f]\{64\}\)";/\1/p' "$g16")
[ -n "$g16_version" ] && [ -n "$g16_sha" ] || die "cannot read the risc0-groth16 pin from $g16"
# rzup's current download host (the old S3 bucket answers 403); install.sh checks the hash.
g16_url=https://artifacts.risczero.net/rzup/components/risc0-groth16/sha256/$g16_sha

commit=$(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)
dirty=$( [ -z "$(git -C "$repo" status --porcelain --untracked-files=no 2>/dev/null)" ] && echo no || echo yes)
risc0_rev=$(sed -n 's/^risc0-zkvm = { git = "https:\/\/github.com\/hemilabs\/risc0", rev = "\([0-9a-f]*\)" }.*/\1/p' "$repo/Cargo.toml")
# RISC0_SRC=local builds the checkout at RISC0_DIR (Makefile.mac's default path when unset), not the
# pinned rev: record the commit that was built, whether its tracked files had changes, and the pin.
risc0_local=
if [ "$risc0_mode" = local ]; then
  risc0_pinned=$risc0_rev
  risc0_rev=$(git -C "$r0dir" rev-parse HEAD 2>/dev/null || echo unknown)
  r0_dirty=$( [ -z "$(git -C "$r0dir" -c filter.lfs.process= -c filter.lfs.required=false status --porcelain --untracked-files=no 2>/dev/null)" ] && echo no || echo yes)
  risc0_local="risc0_dirty=$r0_dirty
risc0_pinned_rev=$risc0_pinned
"
fi
# The commit the M2 NTT check passed for is the one BUILDINFO names.
[ "$risc0_rev" = "$risc0_fix_rev" ] || die "BUILDINFO would name risc0 $risc0_rev, but the M2 NTT fix was checked on $risc0_fix_rev"
built_arches=$(cd "$kit/metal-aot" && ls | sed -n 's/^[a-z0-9_]*-[0-9a-f]\{24\}-\(applegpu_[a-z0-9]*\)-.*\.binarchive$/\1/p' | sort -u | tr '\n' ' ' | sed 's/ $//')
built_keys=$(cd "$kit/metal-aot" && ls | sed -n 's/^[a-z0-9_]*-[0-9a-f]\{24\}-applegpu_[a-z0-9]*-\(macos[0-9]*\)-.*\.binarchive$/\1/p' | sort -u | tr '\n' ' ' | sed 's/ $//')
# Recomputed from the files (an AOT_SRC set included); check-macos-release.sh refuses them without the opt-in.
aot_unvalidated=$(for k in $built_keys; do [[ " $VALIDATED_AOT_OS_MAJORS " == *" ${k#macos} "* ]] || printf '%s ' "$k"; done | sed 's/ $//')
metal_sdk=$(xcrun --sdk macosx --show-sdk-version 2>/dev/null || echo unknown)
cat > "$kit/BUILDINFO" <<EOF
version=$version
commit=$commit
commit_dirty=$dirty
risc0_rev=$risc0_rev
risc0_src=$risc0_src
risc0_m2_ntt_fix=$RISC0_M2_NTT_FIX ok
${risc0_local}min_macos=$expect_os
binaries_minos=$bin_minos
metal_target=$metal_target
metal_compiler=$metal_version
metal_compiler_validated=$metal_validated
metal_sdk=$metal_sdk
build_macos=$(sw_vers -productVersion) ($(sw_vers -buildVersion))
aot_arches=$built_arches
aot_os_keys=$built_keys
aot_os_unvalidated=$aot_unvalidated
aot_validated=$aot_validated
groth16_version=$g16_version
groth16_sha256=$g16_sha
groth16_url=$g16_url
EOF
if [ "$kit_sp1" = 1 ]; then
  cat >> "$kit/BUILDINFO" <<EOF
sp1=yes
sp1_rev=$sp1_commit
sp1_rev_dirty=$sp1_dirty
sp1_tree=$sp1_tag
sp1_src=$sp1_src
sp1_sdk_version=$sp1_sdk
sp1_server=sp1-gpu-server $sp1_server_version, backend=metal
sp1_metal_default=m5max-36gb
sp1_aot=none
sp1_circuit_version=$sp1_circuit
sp1_groth16_url=$sp1_url_base/$sp1_circuit-groth16.tar.gz
EOF
else
  echo "sp1=no" >> "$kit/BUILDINFO"
fi
cat "$kit/BUILDINFO"

# Modes as a release ships them, a fixed mtime (the commit's), and no macOS metadata in the tarball
# (COPYFILE_DISABLE: no ._ AppleDouble entries; --no-xattrs: a quarantine flag on the build host
# never ends up in the kit).
find "$kit" -type d -exec chmod 0755 {} +
find "$kit" -type f -exec chmod 0644 {} +
chmod 0755 "$kit/zkminer" "$kit/provers/zkminer-prove-risc0-metal" "$kit/provers/zkminer-prove-risc0-cpu" \
  "$kit/install.sh" "$kit/tools/"*.sh
[ "$kit_sp1" = 0 ] || chmod 0755 "$kit/provers/zkminer-prove-sp1" "$kit/provers/sp1-gpu-server-metal"
xattr -cr "$kit" 2>/dev/null || true
(cd "$kit" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do shasum -a 256 "$f"; done > SHA256SUMS)
chmod 0644 "$kit/SHA256SUMS"
stamp=$(git -C "$repo" log -1 --format=%cd --date=format-local:%Y%m%d%H%M.%S 2>/dev/null || date +%Y%m%d%H%M.%S)
find "$kit" -exec touch -h -t "$stamp" {} +

tarball=$out/$name.tar.gz
(cd "$work" && find "$name" | LC_ALL=C sort > "$work/list" &&
  COPYFILE_DISABLE=1 tar --no-xattrs --no-acls --uid 0 --gid 0 --uname root --gname wheel \
    -n -cf - -T "$work/list" | gzip -n -9 > "$tarball.tmp")
mv -f "$tarball.tmp" "$tarball"
echo "$name.tar.gz: $(du -sh "$kit" | cut -f1) unpacked, $(du -h "$tarball" | cut -f1) packed"

echo "== check"
"$ci/check-macos-release.sh" "$tarball"

echo "== SHA256SUMS"
(cd "$out" && shasum -a 256 "$name.tar.gz" > SHA256SUMS && cat SHA256SUMS)
