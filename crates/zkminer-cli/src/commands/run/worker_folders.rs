//! Windows: the folders the operator names for the workers to write (`[retention] segment_dir`,
//! `SP1_GROTH16_QUEUE_DIR`), judged the same way by `zkminer run` at its start, by `zkminer doctor`
//! and before `zkminer stop --keep-locks` lets a miner go with its locks kept: one refused at a
//! start keeps that backend's kept locks unproven, so an operator learns of it before, not then.

use std::path::PathBuf;

use zkminer_config::ZkMinerConfig;

/// What the folder checks found wrong with one folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// It is the SP1 final-wrap queue (`SP1_GROTH16_QUEUE_DIR`): no SP1 proof may use it.
    pub queue: bool,
    /// Why, and what to do.
    pub why: String,
}

/// The operator's `SP1_GROTH16_QUEUE_DIR`, as this process's environment names it.
pub(crate) fn queue_dir() -> Option<PathBuf> {
    std::env::var_os("SP1_GROTH16_QUEUE_DIR")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
}

/// Every refusal of the folders `config` and this process's environment name: with Low-integrity
/// workers, one in a cloud-synced folder or one they must not be able to write in
/// (`windows_sandbox::cloud_synced_dir_refusal`, `low_writable_dir_refusal`); and a queue
/// directory another account can write, or that is a link (`windows_sandbox::queue_dir_exposure`).
/// Reads only: a queue directory that is missing is not one (`zkminer run` makes it this
/// account's alone at its start).
pub(crate) fn refusals(config: &ZkMinerConfig) -> Vec<Refusal> {
    use zkminer_prover::windows_sandbox as ws;
    let low = ws::low_il_workers();
    let segments = config.retention.as_ref().map(|r| {
        (
            r.segment_dir.clone(),
            "the segment directory ([retention] segment_dir)",
            false,
        )
    });
    let queue = queue_dir().map(|dir| (dir, "SP1_GROTH16_QUEUE_DIR", true));
    segments
        .into_iter()
        .chain(queue)
        .filter_map(|(dir, what, queue)| {
            let why = low
                .then(|| {
                    // One in a OneDrive (or other cloud-synced) folder first: it is no link to remove.
                    ws::cloud_synced_dir_refusal(&dir, what)
                        .or_else(|| ws::low_writable_dir_refusal(&dir))
                })
                .flatten()
                .or_else(|| queue.then(|| ws::queue_dir_exposure(&dir)).flatten())?;
            Some(Refusal { queue, why })
        })
        .collect()
}

/// What `zkminer run` does at its start with `refused` ([`refusals`]), given whether locks are on
/// record (`locks`): `Err` (it exits, naming each) when none is; else it runs to drive the locks
/// it holds (`Ok`): no new claim, and no SP1 worker when the queue is among them (`Ok(true)`), so
/// a kept SP1 lock is released at its release point rather than proven through a queue another
/// account controls. Exiting would leave every held lock to its deadline. `Ok(false)` with
/// nothing refused.
pub(crate) fn start_verdict(refused: &[Refusal], locks: bool) -> Result<bool, String> {
    if refused.is_empty() {
        return Ok(false);
    }
    let text = refused
        .iter()
        .map(|r| r.why.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    if !locks {
        return Err(text);
    }
    Ok(refused.iter().any(|r| r.queue))
}

/// The page `zkminer run` raises when it runs on with `refused` because locks are held
/// (`start_verdict`'s `Ok`; `no_sp1`: the queue is among them).
pub(crate) fn held_locks_page(refused: &[Refusal], no_sp1: bool) -> String {
    format!(
        "PAGE: CONFIG-REFUSED — {}. Locks are on record, so the miner runs to drive them and takes \
         no new claim{}; fix the folder and start the miner again",
        refused
            .iter()
            .map(|r| r.why.as_str())
            .collect::<Vec<_>>()
            .join("; "),
        if no_sp1 {
            ", and starts no SP1 worker (its held SP1 locks are released at their release point, \
             not proven through that queue)"
        } else {
            ""
        }
    )
}

/// `zkminer stop --keep-locks`'s pre-flight: the next start's refusals of these folders
/// ([`refusals`], with the config at `config_path` and this console's environment), which would
/// keep the kept locks of their backend unproven. `Err` naming each and what to do; `Ok` when there
/// are none, or the config cannot be read here (the start says why then).
pub(crate) fn keep_locks_preflight(config_path: Option<&std::path::Path>) -> Result<(), String> {
    let Ok(config) = ZkMinerConfig::load_for(config_path, zkminer_config::ConfigUse::Chain) else {
        return Ok(());
    };
    let refused = refusals(&config);
    if refused.is_empty() {
        return Ok(());
    }
    Err(format!(
        "not stopped: the next start would refuse {} ({}), and the locks kept for it would not be \
         proven there. Fix it first and stop again, or stop without --keep-locks (the default \
         drain finishes the proofs in flight)",
        if refused.len() == 1 {
            "a folder the workers write"
        } else {
            "folders the workers write"
        },
        refused
            .iter()
            .map(|r| r.why.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(queue: bool) -> Refusal {
        Refusal {
            queue,
            why: format!("folder {queue} refused"),
        }
    }

    /// With nothing refused the start goes on; with something refused and no lock on record it
    /// exits naming each; with locks on record it runs on for them, with no SP1 worker when the
    /// queue is refused, and pages so.
    #[test]
    fn a_refused_folder_exits_only_without_locks() {
        assert_eq!(start_verdict(&[], false), Ok(false));
        assert_eq!(start_verdict(&[], true), Ok(false));
        let both = [refusal(false), refusal(true)];
        let text = start_verdict(&both, false).unwrap_err();
        assert!(
            text.contains("folder false refused") && text.contains("folder true refused"),
            "{text}"
        );
        assert_eq!(start_verdict(&both, true), Ok(true));
        assert_eq!(start_verdict(&[refusal(false)], true), Ok(false));
        let page = held_locks_page(&both, true);
        assert!(
            page.starts_with("PAGE: CONFIG-REFUSED — ") && page.contains("no SP1 worker"),
            "{page}"
        );
        assert!(!held_locks_page(&[refusal(false)], false).contains("SP1"));
    }

    /// A queue directory another account can write is a refusal of the folder checks (with Medium
    /// workers too), named with what to do; one only this account reaches, and a missing one, are
    /// not.
    #[test]
    fn a_queue_directory_others_can_write_is_refused_by_the_checks() {
        let root = tempfile::tempdir().unwrap();
        let shared = root.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let grant = std::process::Command::new("icacls")
            .arg(&shared)
            .args(["/grant", "*S-1-5-11:(OI)(CI)M"])
            .output()
            .unwrap();
        assert!(grant.status.success(), "{grant:?}");
        let why = zkminer_prover::windows_sandbox::queue_dir_exposure(&shared).unwrap();
        assert!(why.contains("icacls"), "{why}");
        let own = root.path().join("own");
        zkminer_config::wallet::create_private_dir(&own).unwrap();
        assert_eq!(
            zkminer_prover::windows_sandbox::queue_dir_exposure(&own),
            None
        );
        assert_eq!(
            zkminer_prover::windows_sandbox::queue_dir_exposure(&root.path().join("missing")),
            None
        );
    }
}
