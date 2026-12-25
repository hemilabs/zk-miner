//! `zkminer witness …`: operator commands for witness-construction jobs
//! (docs/witness-construction-jobs.md §10.3, §15.1, §20.1).
//!
//! - `init-store`: initialises the retention store in an empty directory and prints the
//!   `store_uuid` that `[retention] store_uuid` must name. The miner never creates a store itself,
//!   so a disk that failed to mount reads as unavailable, never as an empty store.
//! - `self-test`: the sandbox self-test the miner runs at startup and hourly (every profile's
//!   properties, by the probe binary next to `zkminer`), then, with a `[broker]` section, the broker
//!   started in its sandbox and its own self-test. Exits non-zero when any check fails.
//!
//! Linux and Windows. On Windows the sandbox self-test is the AppContainer one
//! (`zkminer-witness-winsandbox-probe` in the builder runner's, the execute worker's and the broker's
//! AppContainer and job object), and there is no cgroup to delegate.

use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", windows))]
use anyhow::Context;
use anyhow::{bail, Result};
#[cfg(any(target_os = "linux", windows))]
use zkminer_config::ZkMinerConfig;

/// The prover address the store is bound to: `[witness] prover_address` (non-secret), else the
/// configured key's address.
#[cfg(any(target_os = "linux", windows))]
fn prover_address(config: &ZkMinerConfig) -> Result<alloy::primitives::Address> {
    match config.witness.prover_address {
        Some(a) => Ok(a),
        None => Ok(zkminer_config::wallet::load_signer(&config.wallet)
            .context("no [witness] prover_address, and the prover key is unavailable")?
            .address()),
    }
}

/// `zkminer witness init-store`.
#[cfg(any(target_os = "linux", windows))]
pub fn init_store(
    config_path: Option<&Path>,
    dir: Option<PathBuf>,
    require_dedicated_mount: bool,
    allow_any_filesystem: bool,
) -> Result<()> {
    let config = ZkMinerConfig::load(config_path)?;
    // Before a sandbox starts: no copy of the key in what it inherits.
    super::run::take_key_env(&config);
    config.validate_network()?;
    let dir = match dir.or_else(|| config.retention.as_ref().map(|r| r.dir.clone())) {
        Some(d) => d,
        None => bail!("name the store directory with --dir, or set [retention] dir"),
    };
    let router: alloy::primitives::Address =
        config.contracts.hemi_prove.parse().with_context(|| {
            format!(
                "contracts.hemi_prove {:?} is not an address",
                config.contracts.hemi_prove
            )
        })?;
    let prover = prover_address(&config)?;
    if !dir.exists() {
        // Windows: this account's alone from its creation (`run::store_access`); the store's files
        // inherit the root's ACL.
        #[cfg(windows)]
        zkminer_config::wallet::create_private_dir(&dir)
            .with_context(|| format!("creating {}", dir.display()))?;
        #[cfg(not(windows))]
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    // Windows: a root the miner did not make (a volume's root, a folder made beforehand) keeps its
    // own ACL, which every file of the store inherits. Checked before anything is written.
    #[cfg(windows)]
    for warning in init_store_exposure(super::run::store_access::check(&[(
        "retention store",
        dir.as_path(),
    )]))? {
        println!("WARNING: {warning}");
    }
    let require = require_dedicated_mount
        || config
            .retention
            .as_ref()
            .is_some_and(|r| r.require_dedicated_mount);
    let any_fs = allow_any_filesystem
        || config
            .retention
            .as_ref()
            .is_some_and(|r| r.allow_any_filesystem);
    let id = zkminer_witness_host::store_open::init_store(
        &dir,
        config.chain.chain_id,
        router,
        prover,
        require,
        any_fs,
    )
    .map_err(|e| anyhow::anyhow!("initialising the retention store at {}: {e}", dir.display()))?;
    println!("Retention store initialised at {}", dir.display());
    println!(
        "  chain id {}, router {}, prover {}",
        id.chain_id, id.router, id.prover
    );
    println!("Put this in the [retention] section of the miner's config:");
    println!("store_uuid = \"{}\"", id.store_uuid);
    Ok(())
}

/// What `init-store` makes of the exposure check of the store root (`run::store_access::check`):
/// refused when another account can write it, or when its ACL cannot be read (a file system
/// without ACLs: FAT under `--allow-any-filesystem`), since the miner takes no witness job from
/// such a store and anyone who can write it can spoil a held lock's bundle or plant a tree that
/// keeps the store from opening; the warnings to print when others can only read it.
#[cfg(windows)]
fn init_store_exposure(
    found: Vec<Result<super::run::store_access::Exposure, String>>,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    for f in found {
        match f {
            Ok(e) if e.refuse => bail!("not initialising the retention store: {}", e.text),
            Ok(e) => warnings.push(e.text),
            Err(why) => bail!(
                "not initialising the retention store: {why}; a store whose ACL cannot be read \
                 cannot be made this account's alone (on FAT or exFAT every account can write it)"
            ),
        }
    }
    Ok(warnings)
}

/// `zkminer witness self-test`.
#[cfg(target_os = "linux")]
pub async fn self_test(config_path: Option<&Path>, probe: Option<PathBuf>) -> Result<()> {
    use zkminer_config::witness::SandboxModeConfig;
    use zkminer_witness_host::{paths, spawner::Spawner};
    let config = ZkMinerConfig::load(config_path)?;
    // Before a sandbox starts: no copy of the key in what it inherits.
    super::run::take_key_env(&config);
    config.validate_network()?;
    let secret = config_path
        .map(PathBuf::from)
        .unwrap_or_else(ZkMinerConfig::default_path);
    if !secret.is_file() {
        bail!(
            "the self-test checks that no sandbox can read the miner's config, so it needs one: {} does not exist",
            secret.display()
        );
    }
    let probe = match probe {
        Some(p) => p,
        None => paths::binary(None, zkminer_witness_sandbox::probe::PROBE_BINARY)?,
    };
    let root = zkminer_witness_sandbox::delegated_root().context(
        "the delegated cgroup (run it as `systemd-run --user --scope -p Delegate=yes -- zkminer witness self-test`)",
    )?;
    let mode = match config.witness.sandbox_mode {
        SandboxModeConfig::System => zkminer_witness_sandbox::SandboxMode::System,
        SandboxModeConfig::Rootless => zkminer_witness_sandbox::SandboxMode::Rootless,
    };
    let spawner = Spawner::new()?;
    let (p, s) = (probe.clone(), secret.clone());
    let report = spawner
        .run_async(move || zkminer_witness_sandbox::self_test(mode, &p, &s))
        .await?;
    for c in &report.checks {
        println!(
            "{} {}: {}",
            if c.passed { "PASS" } else { "FAIL" },
            c.name,
            c.detail
        );
    }
    let mut failed = !report.passed();
    println!(
        "sandbox ({:?}): {} of {} checks passed",
        report.mode,
        report.checks.iter().filter(|c| c.passed).count(),
        report.checks.len()
    );
    failed |= broker_self_test(&config, &spawner, &root).await?;
    if failed {
        bail!("the witness self-test failed");
    }
    println!("witness self-test passed");
    Ok(())
}

/// `zkminer witness self-test` on Windows: the probe in every role's AppContainer and job object
/// (what the miner runs at startup and hourly, `zkminer_witness_host::sandbox_check`), then the
/// broker as on Linux.
#[cfg(windows)]
pub async fn self_test(config_path: Option<&Path>, probe: Option<PathBuf>) -> Result<()> {
    use zkminer_witness_host::{paths, spawner::Spawner};
    let config = ZkMinerConfig::load(config_path)?;
    // Before a sandbox starts: no copy of the key in what it inherits, and what an AppContainer
    // could read made private or said (the broker is not started beside it).
    super::run::take_key_env(&config);
    super::run::protect_secrets(&config);
    config.validate_network()?;
    let probe = match probe {
        Some(p) => p,
        None => paths::binary(None, paths::PROBE_BINARY)?,
    };
    if !probe.is_file() {
        bail!(
            "the sandbox probe {} does not exist (it ships beside zkminer)",
            probe.display()
        );
    }
    let spawner = Spawner::new()?;
    let p = probe.clone();
    // No sandbox may read the miner's config, key file or `.env`, nor (but the broker's) the
    // broker's config and key files.
    let secrets = zkminer_witness_host::sandbox_check::secrets_of(&config, config_path);
    let reports = spawner
        .run_async(move || zkminer_witness_winsandbox::self_test(&p, &secrets))
        .await?
        .map_err(|e| anyhow::anyhow!("the sandbox self-test could not run: {e}"))?;
    let mut failed = reports.is_empty();
    for r in &reports {
        for c in &r.checks {
            println!(
                "{} {:?}/{}: {}",
                if c.ok { "PASS" } else { "FAIL" },
                r.role,
                c.name,
                c.observed
            );
        }
        failed |= !r.passed();
    }
    let checks: Vec<_> = reports.iter().flat_map(|r| &r.checks).collect();
    println!(
        "sandbox (AppContainer, {} roles): {} of {} checks passed",
        reports.len(),
        checks.iter().filter(|c| c.ok).count(),
        checks.len()
    );
    // No cgroups on Windows: the broker's job object holds its limits.
    failed |= broker_self_test(&config, &spawner, Path::new("")).await?;
    if failed {
        bail!("the witness self-test failed");
    }
    println!("witness self-test passed");
    Ok(())
}

/// The broker started in its sandbox, and its own self-test, when a `[broker]` section is configured.
/// `true` when it failed.
#[cfg(any(target_os = "linux", windows))]
async fn broker_self_test(
    config: &ZkMinerConfig,
    spawner: &zkminer_witness_host::spawner::Spawner,
    root: &Path,
) -> Result<bool> {
    use zkminer_witness_host::{broker_proc::BrokerProcess, paths};
    let Some(b) = &config.broker else {
        println!("broker: not configured ([broker] section absent), not tested");
        return Ok(false);
    };
    let binary = paths::binary(b.binary.as_deref(), paths::BROKER_BINARY)?;
    let broker = BrokerProcess::start(spawner, &binary, &b.config, root, b.memory_bytes, config)?;
    match zkminer_witness_host::broker_proc::self_test(&broker.client, &broker.connector).await {
        Ok(r) => {
            for (check, ok) in &r.checks {
                println!("{} broker/{check:?}", if *ok { "PASS" } else { "FAIL" });
            }
            println!("broker: {}", if r.ok { "passed" } else { "FAILED" });
            Ok(!r.ok)
        }
        Err(e) => {
            println!("FAIL broker: {e}");
            Ok(true)
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn init_store(_: Option<&Path>, _: Option<PathBuf>, _: bool, _: bool) -> Result<()> {
    bail!("witness-construction jobs are served on Linux and Windows only")
}

#[cfg(not(any(target_os = "linux", windows)))]
pub async fn self_test(_: Option<&Path>, _: Option<PathBuf>) -> Result<()> {
    bail!("witness-construction jobs are served on Linux and Windows only")
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::commands::run::store_access::Exposure;

    /// `init-store` refuses a root another account can write, or one whose ACL cannot be read,
    /// before it writes anything; one others can only read is a warning.
    #[test]
    fn init_store_refuses_a_root_others_can_write() {
        let exposed = |refuse| {
            Ok(Exposure {
                refuse,
                text: format!("the retention store E:\\ (refuse {refuse})"),
            })
        };
        assert_eq!(init_store_exposure(vec![]).unwrap(), Vec::<String>::new());
        assert_eq!(
            init_store_exposure(vec![exposed(false)]).unwrap(),
            vec!["the retention store E:\\ (refuse false)".to_string()]
        );
        let e = init_store_exposure(vec![exposed(false), exposed(true)]).unwrap_err();
        assert!(format!("{e}").contains("refuse true"), "{e}");
        let e = init_store_exposure(vec![Err("its ACL could not be read".into())]).unwrap_err();
        assert!(format!("{e}").contains("could not be read"), "{e}");
    }
}
