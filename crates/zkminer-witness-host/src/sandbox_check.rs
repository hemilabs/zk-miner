//! Windows: the sandbox self-test the miner runs before it serves witness jobs and every hour after
//! (§10.3), the counterpart of `zkminer_witness_sandbox::self_test` on Linux:
//! `zkminer-witness-winsandbox-probe` ([`crate::paths::PROBE_BINARY`], beside the miner's other
//! binaries) runs in every role's sandbox (the builder runner's, the execute worker's and the
//! broker's AppContainer, job object and mitigations) and reports from inside what it could do.
//! Serving stays off unless every check of every role passed.
//!
//! [`sp1_execute_check`] adds the SP1 jobs' execute worker (`zkminer-prove-sp1`): the probe stands
//! for every program of a role, but a program fails in its AppContainer by what it loads, before
//! its first line, so the SP1 worker itself must start and answer there.

use std::path::Path;
use std::time::Duration;

use zkminer_prover::witness_exec::{witness_execute_build, ExecFlavour, ExecSpec};

use crate::pipeline::{
    execute_build_id, EXECUTE_BUILD_MEMORY_BYTES, SIMULATION_CPU_WEIGHT_WINDOWS,
};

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

/// The SP1 execute worker's check: `binary` starts inside the execute worker's sandbox (its
/// AppContainer, job object and mitigations, with win32k off) and answers its build handshake
/// (`--witness-execute --build`), as an SP1 worker. What fails it: a program that imports a DLL
/// from its own directory (the spawn refuses it: the release links the C runtime in), one that
/// imports a DLL needing win32k at load (it dies with STATUS_DLL_INIT_FAILED), and a binary that
/// is not the SP1 worker. `Ok` is its build id, as a bundle records it ([`execute_build_id`]).
/// Blocking: call it from a thread of its own.
pub fn sp1_execute_check(binary: &Path, timeout: Duration) -> Result<String, String> {
    let spec = ExecSpec {
        name: format!("wexec-sp1-check-{}", std::process::id()),
        memory_max: EXECUTE_BUILD_MEMORY_BYTES,
        cpu_weight: SIMULATION_CPU_WEIGHT_WINDOWS,
    };
    let build = witness_execute_build(binary, spec, timeout).map_err(|e| {
        let tail = e.log_tail().map(str::trim).unwrap_or_default();
        format!(
            "the SP1 execute worker {} did not start in its sandbox: {e}{}{tail}",
            binary.display(),
            if tail.is_empty() { "" } else { "; its log: " }
        )
    })?;
    if !build.sdk_version.starts_with("sp1-sdk ") {
        return Err(format!(
            "{} is not the SP1 worker: its execute mode names {:?} (set [witness] \
             sp1_execute_binary to zkminer-prove-sp1)",
            binary.display(),
            build.sdk_version
        ));
    }
    Ok(execute_build_id(
        ExecFlavour::Sp1,
        &build.sdk_version,
        &build.worker_version,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_sp1_worker_fails_its_check() {
        let e = sp1_execute_check(
            Path::new(r"C:\nonexistent\zkminer-prove-sp1.exe"),
            Duration::from_secs(10),
        )
        .unwrap_err();
        assert!(e.contains("did not start in its sandbox"), "{e}");
    }

    /// The real SP1 worker passes, when one is named (`ZKMINER_TEST_SP1_WORKER`: a release build of
    /// `zkminer-prove-sp1`, as `tests/witness_execute_windows.rs` in that crate builds it); the
    /// risc0 CPU worker, which answers the same handshake, is not taken for it
    /// (`ZKMINER_TEST_RISC0_CPU_WORKER`, when named).
    #[test]
    fn the_sp1_worker_passes_its_check() {
        let Some(sp1) = std::env::var_os("ZKMINER_TEST_SP1_WORKER") else {
            eprintln!("SKIPPED the_sp1_worker_passes_its_check: ZKMINER_TEST_SP1_WORKER unset");
            return;
        };
        let id = sp1_execute_check(Path::new(&sp1), Duration::from_secs(60))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(id.starts_with("sp1/sp1-sdk "), "{id}");
        if let Some(risc0) = std::env::var_os("ZKMINER_TEST_RISC0_CPU_WORKER") {
            let e = sp1_execute_check(Path::new(&risc0), Duration::from_secs(60)).unwrap_err();
            assert!(e.contains("is not the SP1 worker"), "{e}");
        }
    }

    #[test]
    fn a_missing_probe_fails_the_self_test() {
        let e = self_test(Path::new(
            r"C:\nonexistent\zkminer-witness-winsandbox-probe.exe",
        ))
        .unwrap_err();
        assert!(e.contains("could not run"), "{e}");
    }
}
