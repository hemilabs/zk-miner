#!/usr/bin/env bash
# The pins the release builds take from outside the repository agree everywhere they are written, and
# no build pipes a downloaded script into a shell:
#
# - Dockerfile.build's RISC0_REV is the hemilabs/risc0 rev Cargo.toml pins (rzup is built from it);
# - the RISC Zero guest Rust toolchain version is the same in Dockerfile.build, build-windows.yml and
#   macos-toolchains.sh (the guests' image ids depend on it);
# - sp1up's pinned commit and SHA-256 are the same in Dockerfile.build, build-windows.yml and
#   build-macos.yml;
# - no `curl ... | sh` or `| bash` in Dockerfile.build or a workflow.
#
#   scripts/ci/check-docker-pins.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
fail=0
die() { echo "::error::check-docker-pins: $*" >&2; fail=1; }
arg() { sed -n "s/^ARG $1=\(.*\)$/\1/p" Dockerfile.build; }
one() { # <what> <values...>: every value is the same and not empty
  local what=$1 first=$2
  shift
  [ -n "$first" ] || { die "$what: not found"; return; }
  for v in "$@"; do
    [ "$v" = "$first" ] || die "$what differs: $* (want all equal)"
  done
}

cargo_rev=$(sed -n 's/^risc0-zkvm = { git = "https:\/\/github.com\/hemilabs\/risc0", rev = "\([0-9a-f]*\)" }.*/\1/p' Cargo.toml)
one "the hemilabs/risc0 rev (Cargo.toml, Dockerfile.build RISC0_REV)" "$cargo_rev" "$(arg RISC0_REV)"

one "the RISC Zero guest Rust toolchain (Dockerfile.build, build-windows.yml, macos-toolchains.sh)" \
  "$(arg RZUP_RUST_VERSION)" \
  "$(sed -n 's/^ *RZUP_RUST_VERSION: \([0-9.]*\)$/\1/p' .github/workflows/build-windows.yml | sort -u)" \
  "$(sed -n 's/^RZUP_RUST_VERSION=\${RZUP_RUST_VERSION:-\([0-9.]*\)}$/\1/p' scripts/ci/macos-toolchains.sh)"

for key in SP1UP_SCRIPT_REV SP1UP_SCRIPT_SHA256; do
  one "$key (Dockerfile.build, build-windows.yml, build-macos.yml)" "$(arg "$key")" \
    "$(sed -n "s/^ *$key: \([0-9a-f]*\)$/\1/p" .github/workflows/build-windows.yml | sort -u)" \
    "$(sed -n "s/^ *$key: \([0-9a-f]*\)$/\1/p" .github/workflows/build-macos.yml | sort -u)"
done

if piped=$(grep -nE 'curl[^#]*\|[[:space:]]*(sudo[[:space:]]+)?(ba)?sh\b' Dockerfile.build .github/workflows/*.yml); then
  die "a downloaded script piped into a shell (pin it and check its SHA-256 instead):"
  echo "$piped" >&2
fi

[ "$fail" = 0 ] && echo "check-docker-pins: ok (risc0 $cargo_rev, guest Rust $(arg RZUP_RUST_VERSION), sp1up $(arg SP1UP_SCRIPT_REV))"
exit "$fail"
