#!/bin/sh
# The guest lints for the tx-inclusion SP1 guest (guest-sp1), as clippy: it must pass with every
# host input an SP1 guest may not use denied (guest-sp1/clippy.toml): any read of the input stream
# but its one stdin element, hints, unconstrained blocks, deferred proof verification, the
# environment and arguments, early exits, the standard hash maps and interior-mutable types. Clippy
# runs for the zkVM target with SP1's toolchain (sp1up), when it ships clippy. Clippy lints the guest
# crate only (guest-sp1/src): methods/tests/guest_lints.rs scans the statement and the prelude it
# links for the same names.
#
# Usage: check-guest-sp1-lints.sh   (CARGO_TARGET_DIR is honoured; the default is guest-sp1-clippy/ here)
# Exit: 0 the guest passes; 1 it uses a disallowed host input; 2 no clippy in SP1's toolchain; 3 the
# guest (or a dependency) does not build for the zkVM target, which says nothing about the lints.
#
# RUSTFLAGS: sp1-zkvm 6.8.1 depends on getrandom 0.3, which has no backend for the zkVM target and
# stops the build unless the custom one is selected; sp1-zkvm provides it (`__getrandom_v03_custom`),
# and `cargo prove build` passes the same cfg (sp1-build's compiler flags). The risc0 twin,
# check-guest-lints.sh, does the same. To be confirmed with SP1's toolchain on Linux.
set -eu
cd "$(dirname "$0")"
here=$PWD
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$here/guest-sp1-clippy}"
export RUSTFLAGS='--cfg getrandom_backend="custom"'
cargo +succinct clippy --version >/dev/null 2>&1 || { echo "check-guest-sp1-lints.sh: no clippy in SP1's toolchain (sp1up)" >&2; exit 2; }
out=$(mktemp)
trap 'rm -f "$out"' EXIT
if (cd guest-sp1 && CLIPPY_CONF_DIR="$here/guest-sp1" cargo +succinct clippy --locked --target riscv64im-succinct-zkvm-elf -- \
    -D clippy::disallowed_methods -D clippy::disallowed_types -D clippy::disallowed_macros) >"$out" 2>&1; then
    echo "check-guest-sp1-lints.sh: the tx-inclusion SP1 guest crate passes (its libraries: methods/tests/guest_lints.rs)"
    exit 0
fi
cat "$out"
# clippy's disallowed_* lints report "use of a disallowed method/type/macro"; any other failure is
# the build's.
if grep -Eq 'disallowed (method|type|macro)' "$out"; then
    echo "check-guest-sp1-lints.sh: the SP1 guest uses a disallowed host input" >&2
    exit 1
fi
echo "check-guest-sp1-lints.sh: the SP1 guest did not build for the zkVM target (not a lint failure; see the errors above)" >&2
exit 3
