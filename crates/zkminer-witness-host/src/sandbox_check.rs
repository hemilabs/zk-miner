//! Windows: the sandbox self-test the miner runs before it serves witness jobs and every hour after
//! (§10.3), the counterpart of `zkminer_witness_sandbox::self_test` on Linux:
//! `zkminer-witness-winsandbox-probe` ([`crate::paths::PROBE_BINARY`], beside the miner's other
//! binaries) runs in every role's sandbox (the builder runner's, the execute worker's and the
//! broker's AppContainer, job object and mitigations) and reports from inside what it could do.
//! Serving stays off unless every check of every role passed.

use std::path::Path;

/// What a passed self-test checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    pub roles: usize,
    pub checks: usize,
}

/// Runs the probe `probe` in every role's sandbox; `Err` names each failed check (or why the test
/// could not run). Blocking (each probe runs for up to a minute): call it from a thread of its own.
pub fn self_test(probe: &Path) -> Result<Passed, String> {
    let reports = zkminer_witness_winsandbox::self_test(probe)
        .map_err(|e| format!("the sandbox self-test could not run: {e}"))?;
    let failures: Vec<String> = reports
        .iter()
        .flat_map(|r| {
            r.failures()
                .into_iter()
                .map(move |c| format!("{:?} {}: {}", r.role, c.name, c.observed))
        })
        .collect();
    if reports.is_empty() || reports.iter().any(|r| !r.passed()) || !failures.is_empty() {
        return Err(if failures.is_empty() {
            "the sandbox self-test reported nothing".into()
        } else {
            failures.join("; ")
        });
    }
    Ok(Passed {
        roles: reports.len(),
        checks: reports.iter().map(|r| r.checks.len()).sum(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_probe_fails_the_self_test() {
        let e = self_test(Path::new(
            r"C:\nonexistent\zkminer-witness-winsandbox-probe.exe",
        ))
        .unwrap_err();
        assert!(e.contains("could not run"), "{e}");
    }
}
