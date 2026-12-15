//! The guest lints of plan §21.1 item 4 for the tx-inclusion guest: nothing the prover's host
//! controls may reach its journal. The same checks as the proxy-slots guest's (shared,
//! `reference/guest-lints.rs`, and shown there to catch every violation of its lint control guest):
//!
//! 1. **The built ELF**: no call to the host-input syscalls or `env::exit`, an `ecall` only in the
//!    platform's wrappers and risc0's keccak batcher, the syscall name strings referenced only by
//!    their wrappers, no default-seeded hash map linked.
//! 2. **The sources** of the guest, the statement and the prelude (the statement's builder-only
//!    modules too, though the guest does not link them): no banned name outside comments, strings
//!    and test modules.
//!
//! The third, clippy with `guest/clippy.toml`, is `../check-guest-lints.sh` (the risc0 toolchain's
//! clippy). The ELF is the one risc0-build made (`TX_INCLUSION_ELF`), or the file
//! `TX_INCLUSION_GUEST_ELF` names (a program binary built elsewhere, `export-guest`'s output: risc0's
//! toolchain does not run on Windows).

use std::collections::BTreeMap;

use hemiprove_tx_inclusion_methods::TX_INCLUSION_ELF;

#[path = "../../../guest-lints.rs"]
mod checks;
use checks::*;

fn guest_elf() -> Vec<u8> {
    match std::env::var_os("TX_INCLUSION_GUEST_ELF") {
        Some(path) => {
            std::fs::read(&path).unwrap_or_else(|e| panic!("TX_INCLUSION_GUEST_ELF {path:?}: {e}"))
        }
        None => {
            assert!(
                !TX_INCLUSION_ELF.is_empty(),
                "the guest was not built (RISC0_SKIP_BUILD?): set TX_INCLUSION_GUEST_ELF"
            );
            TX_INCLUSION_ELF.to_vec()
        }
    }
}

#[test]
fn the_guest_elf_reaches_no_host_input() {
    let v = elf_violations(&guest_elf());
    assert!(v.is_empty(), "{v:#?}");
}

#[test]
fn the_guest_sources_use_no_banned_name() {
    let mut violations = BTreeMap::new();
    let dirs = [
        "tx-inclusion/guest/src",
        "tx-inclusion/statement/src",
        "eth-prelude/src",
    ];
    let mut files = 0;
    for d in dirs {
        for f in sources(&reference_dir().join(d)) {
            files += 1;
            let found = banned_names(&std::fs::read_to_string(&f).unwrap());
            if !found.is_empty() {
                violations.insert(f.display().to_string(), found);
            }
        }
    }
    // The guest's, the statement's and the prelude's (15 when written): fewer means a directory
    // dropped out of the scan.
    assert!(files >= 14, "only {files} source files found");
    assert!(violations.is_empty(), "{violations:#?}");
}

/// The lint list is proxy-slots' (whose script runs it against a lint control guest: the methods
/// and types the control uses are reported; the macros are denied too, and the source scan holds
/// them as well): the two lists stay the same, comments aside.
#[test]
fn the_clippy_list_is_the_proven_one() {
    let lines = |p: &str| -> Vec<String> {
        std::fs::read_to_string(reference_dir().join(p))
            .unwrap()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(String::from)
            .collect()
    };
    assert_eq!(
        lines("tx-inclusion/guest/clippy.toml"),
        lines("proxy-slots/guest/clippy.toml")
    );
}
