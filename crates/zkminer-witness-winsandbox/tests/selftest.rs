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
            println!(
                "{:?} {:<28} {:<5} {}",
                r.role,
                c.name,
                if c.ok { "ok" } else { "FAIL" },
                c.observed
            );
            if !c.ok {
                failed.push(format!("{:?} {}: {}", r.role, c.name, c.observed));
            }
        }
    }
    assert_eq!(reports.len(), Role::ALL.len());
    assert!(failed.is_empty(), "{failed:#?}");
}

/// A sandboxed process and its thread are created with a descriptor no Low-integrity process can
/// open (a Medium label, no read, write or execute up): with the creator's default, a Low GPU
/// worker of the same user could open it, inject code, and forge what it reports.
#[test]
fn a_sandboxed_process_carries_a_medium_no_up_label() {
    let probe = std::path::PathBuf::from(env!("CARGO_BIN_EXE_zkminer-witness-winsandbox-probe"));
    zkminer_witness_winsandbox::grant_program_once(
        &probe,
        zkminer_witness_winsandbox::Role::BuilderRunner,
    )
    .unwrap();
    let child = zkminer_witness_winsandbox::spawn(
        &probe,
        zkminer_witness_winsandbox::Role::BuilderRunner,
        zkminer_witness_winsandbox::Limits {
            memory_bytes: Some(64 << 20),
            active_processes: 1,
            cpu_weight: None,
        },
        &[],
        |_| Vec::new(),
    )
    .unwrap();
    let sddl = zkminer_witness_winsandbox::security_sddl(child.process_handle()).unwrap();
    let _ = child.kill();
    assert!(sddl.contains("S:(ML;;NWNRNX;;;ME)"), "{sddl}");
    assert!(sddl.contains("D:P"), "protected DACL: {sddl}");
    // The owner may only see, wait for, end and duplicate a handle into it; nobody else but SYSTEM
    // is named.
    assert!(
        !sddl.contains(";;;WD)") && !sddl.contains(";;;AU)"),
        "{sddl}"
    );
}
