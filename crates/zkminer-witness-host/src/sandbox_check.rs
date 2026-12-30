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

use std::path::{Path, PathBuf};
use std::time::Duration;

use zkminer_config::ZkMinerConfig;
use zkminer_prover::witness_exec::{witness_execute_build, ExecFlavour, ExecSpec};
pub use zkminer_witness_winsandbox::Secrets;

use crate::pipeline::{
    execute_build_id, EXECUTE_BUILD_MEMORY_BYTES, SIMULATION_CPU_WEIGHT_WINDOWS,
};

/// What a passed self-test checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Passed {
    pub roles: usize,
    pub checks: usize,
}

/// The files of `config`'s that no witness sandbox may read, each that exists: the miner's
/// configuration file (`config_path`, else the one it was read from), its key file (where the key
/// comes from one) and its `.env`, in every role; the broker's configuration file and the key files
/// it names, in every role but the broker's (which reads them). The self-test fails for each one
/// that a sandboxed process can read, as Linux's fails for a readable config.
pub fn secrets_of(config: &ZkMinerConfig, config_path: Option<&Path>) -> Secrets {
    let mut miner: Vec<PathBuf> = config_path
        .map(Path::to_path_buf)
        .or_else(|| config.source.clone())
        .into_iter()
        .collect();
    if config.wallet.key_source == "file" {
        miner.extend(config.wallet.key_file_path.as_deref().map(PathBuf::from));
    }
    miner.push(ZkMinerConfig::default_dir().join(".env"));
    let mut broker = Vec::new();
    if let Some(b) = &config.broker {
        broker.push(b.config.clone());
        // Every `key_file` it names, valid or not (`key_file_paths`); one that cannot be read or is
        // not TOML names none, and the broker does not start then.
        broker.extend(crate::broker_proc::broker_key_files(&b.config).unwrap_or_default());
    }
    let keep = |files: &mut Vec<PathBuf>| {
        files.retain(|f| f.is_file());
        files.dedup();
    };
    keep(&mut miner);
    keep(&mut broker);
    broker.retain(|f| !miner.contains(f));
    Secrets { miner, broker }
}

/// Runs the probe `probe` in every role's sandbox, which must be refused every one of `secrets`
/// its role may not read; `Err` names each failed check (or why the test could not run). Blocking
/// (each probe runs for up to a minute): call it from a thread of its own.
pub fn self_test(probe: &Path, secrets: &Secrets) -> Result<Passed, String> {
    self_test_excusing(probe, secrets, |_| false).map(|(passed, _)| passed)
}

/// [`self_test`], with the failed checks `excused` picks taken as passed and returned beside
/// (`zkminer doctor`: a broker file `run` would lock down before its own self-test).
pub fn self_test_excusing(
    probe: &Path,
    secrets: &Secrets,
    excused: impl Fn(&zkminer_witness_winsandbox::Check) -> bool,
) -> Result<(Passed, Vec<String>), String> {
    let reports = zkminer_witness_winsandbox::self_test(probe, secrets)
        .map_err(|e| format!("the sandbox self-test could not run: {e}"))?;
    let excused_checks: Vec<String> = reports
        .iter()
        .flat_map(|r| r.failures().into_iter().filter(|c| excused(c)))
        .map(|c| c.observed.clone())
        .collect();
    let failures: Vec<String> = reports
        .iter()
        .flat_map(|r| {
            r.failures()
                .into_iter()
                .filter(|c| !excused(c))
                .map(move |c| format!("{:?} {}: {}", r.role, c.name, c.observed))
        })
        .collect();
    if reports.is_empty() || reports.iter().any(|r| r.checks.is_empty()) || !failures.is_empty() {
        return Err(if failures.is_empty() {
            "the sandbox self-test reported nothing".into()
        } else {
            failures.join("; ")
        });
    }
    Ok((
        Passed {
            roles: reports.len(),
            checks: reports.iter().map(|r| r.checks.len()).sum(),
        },
        excused_checks,
    ))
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
        let e = self_test(
            Path::new(r"C:\nonexistent\zkminer-witness-winsandbox-probe.exe"),
            &Secrets::default(),
        )
        .unwrap_err();
        assert!(e.contains("could not run"), "{e}");
    }

    /// The miner's own files are secrets for every role, the broker's for every role but the
    /// broker's; a file that is not there is left out.
    #[test]
    fn the_secrets_are_the_miners_files_and_the_brokers() {
        let dir = tempfile::tempdir().unwrap();
        let config_file = dir.path().join("config.toml");
        let key = dir.path().join("prover.key");
        let broker_config = dir.path().join("broker.toml");
        let rpc_key = dir.path().join("rpc.key");
        std::fs::write(&key, b"k").unwrap();
        std::fs::write(&rpc_key, b"k").unwrap();
        std::fs::write(
            &broker_config,
            "[[evm_rpc]]\nkey_file = \"rpc.key\"\n[artifacts]\nkey_file = \"absent.key\"\n",
        )
        .unwrap();
        std::fs::write(&config_file, b"").unwrap();
        let mut config = ZkMinerConfig::default();
        config.wallet.key_source = "file".into();
        config.wallet.key_file_path = Some(key.display().to_string());
        config.broker = Some(zkminer_config::witness::BrokerSection {
            config: broker_config.clone(),
            binary: None,
            memory_bytes: 1 << 30,
        });
        let s = secrets_of(&config, Some(&config_file));
        assert_eq!(s.miner[..2], [config_file.clone(), key.clone()]);
        assert!(s.miner.iter().all(|f| f.is_file()));
        assert_eq!(s.broker, [broker_config, rpc_key]);
        // A key that comes from the environment has no file.
        config.wallet.key_source = "env".into();
        assert!(!secrets_of(&config, Some(&config_file)).miner.contains(&key));
    }
}
