//! The sandbox's self-test, for real: the probe inside each role's AppContainer, job and mitigations.
#![cfg(windows)]

use std::path::Path;

use zkminer_witness_winsandbox::{self_test, Role};

#[test]
fn every_role_passes_the_self_test() {
    let probe = Path::new(env!("CARGO_BIN_EXE_zkminer-witness-winsandbox-probe"));
    let reports = self_test(probe).expect("the self-test ran");
    let mut failed = Vec::new();
    for r in &reports {
        for c in &r.checks {
            println!("{:?} {:<28} {:<5} {}", r.role, c.name, if c.ok { "ok" } else { "FAIL" }, c.observed);
            if !c.ok {
                failed.push(format!("{:?} {}: {}", r.role, c.name, c.observed));
            }
        }
    }
    assert_eq!(reports.len(), Role::ALL.len());
    assert!(failed.is_empty(), "{failed:#?}");
}
