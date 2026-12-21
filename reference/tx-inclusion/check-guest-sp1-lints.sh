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
set -eu
cd "$(dirname "$0")"
here=$PWD
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$here/guest-sp1-clippy}"
cargo +succinct clippy --version >/dev/null 2>&1 || { echo "check-guest-sp1-lints.sh: no clippy in SP1's toolchain (sp1up)" >&2; exit 2; }
lint() {
    (cd guest-sp1 && CLIPPY_CONF_DIR="$here/guest-sp1" cargo +succinct clippy --target riscv64im-succinct-zkvm-elf -- \
        -D clippy::disallowed_methods -D clippy::disallowed_types -D clippy::disallowed_macros 2>&1)
}
lint >/dev/null || { lint; echo "check-guest-sp1-lints.sh: the SP1 guest uses a disallowed host input" >&2; exit 1; }
echo "check-guest-sp1-lints.sh: the tx-inclusion SP1 guest crate passes (its libraries: methods/tests/guest_lints.rs)"
