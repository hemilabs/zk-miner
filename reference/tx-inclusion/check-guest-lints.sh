#!/bin/sh
# The guest lints of plan §21.1 item 4, as clippy, for the tx-inclusion guest: it must pass with
# every host input a guest may not use denied (guest/clippy.toml). Clippy runs for the zkVM target
# with the risc0 toolchain (rzup), which ships clippy. That the lints catch each violation is shown
# by proxy-slots' check-guest-lints.sh, against its lint control guest. Clippy lints the guest crate
# only (guest/src): the statement and the prelude it links are path dependencies outside the guest's
# workspace, which clippy does not reach. methods/tests/guest_lints.rs covers them, with the source
# scan of every library this guest links and the check of its built ELF.
#
# Usage: check-guest-lints.sh   (CARGO_TARGET_DIR is honoured; the default is guest-clippy/ here)
set -eu
cd "$(dirname "$0")"
here=$PWD
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$here/guest-clippy}"
export RUSTFLAGS='--cfg getrandom_backend="custom"'
cargo +risc0 --version >/dev/null 2>&1 || { echo "check-guest-lints.sh: no risc0 toolchain (rzup install rust)" >&2; exit 2; }
lint() {
    (cd guest && CLIPPY_CONF_DIR="$here/guest" cargo +risc0 clippy --locked --target riscv32im-risc0-zkvm-elf -- \
        -D clippy::disallowed_methods -D clippy::disallowed_types -D clippy::disallowed_macros 2>&1)
}
lint >/dev/null || { lint; echo "check-guest-lints.sh: the guest uses a disallowed host input" >&2; exit 1; }
echo "check-guest-lints.sh: the tx-inclusion guest crate passes (its libraries: methods/tests/guest_lints.rs)"
