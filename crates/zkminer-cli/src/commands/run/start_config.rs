//! A start whose config is refused while the journal holds locks.
//!
//! A config the miner cannot start with (a misspelt key, a Windows path in a double-quoted string,
//! a file saved as UTF-16, a value out of range, a value an older build took and this one refuses)
//! ended `run` before the journal was read: every lock a keep-locks stop had kept went undriven to
//! a slash, and the error reached stderr only. So:
//! - every start whose config is accepted keeps a copy of the file as the last one that started
//!   ([`last_good_path`], as private as the config: it holds the RPC URLs);
//! - with locks on record (the journal holds an entry, parsed or not, or cannot be read), a refused
//!   config does not end the start. The refusals this release added that only bound what is sent or
//!   price new claims are set to what is accepted for the run
//!   (`ZkMinerConfig::clamp_for_held_locks`); anything else runs on the last config that started.
//!   Either way the run claims nothing (held-locks-only), and `PAGE: CONFIG-REFUSED` says what was
//!   refused, what the run uses instead, and to fix the file and start again;
//! - with nothing on record, or no last config to fall back on, the start ends as before, now
//!   paged too (the log file, `pages.log`, the event log), with by when to start again when locks are
//!   held.
//!
//! `zkminer stop --keep-locks` asks [`next_start`] first, and refuses to stop a miner whose next
//! start would be refused.

use super::*;

/// What the next start makes of its config.
pub(crate) enum NextStart {
    /// Accepted, with the file's text as it was read and checked (`None`: not read from a file, or
    /// read with keys left out), which is what [`save_last_good`] keeps. `page`: with locks on
    /// record, the keys this build does not read that were left out (`CONFIG-KEYS-IGNORED`).
    Good(ZkMinerConfig, Option<String>, Option<String>),
    /// Refused, with locks on record: the run drives them on `config` and claims nothing; `page` is
    /// the `CONFIG-REFUSED` line. `unreadable`: the file could not be read just now (not refused),
    /// so the run reads it again ([`reread`]).
    HeldOnly {
        config: ZkMinerConfig,
        page: String,
        unreadable: bool,
    },
    /// Refused, and no run: the error, with what it means for the locks on record (paged by `run`).
    Refused(anyhow::Error),
}

/// What the journal holds as the start reads it, for the decision ([`next_start`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LocksOnRecord {
    /// Entries, parsed or not.
    pub count: usize,
    /// The journal could not be read: its locks are unknown.
    pub unknown: bool,
    /// The recorded cutoffs (unix seconds, 0 unknown), for the "start it by" time.
    pub cutoffs: Vec<u64>,
}

impl LocksOnRecord {
    /// From the journal at the default path, read but never moved or rewritten (`peek_checked`).
    pub(crate) fn read() -> Self {
        match JobJournal::peek_checked() {
            Ok(j) => Self {
                count: j.entries.len() + j.unparsed.len(),
                unknown: false,
                cutoffs: j.entries.values().map(|e| e.lock_deadline).collect(),
            },
            Err(_) => Self {
                count: 0,
                unknown: true,
                cutoffs: Vec::new(),
            },
        }
    }

    pub(crate) fn any(&self) -> bool {
        self.unknown || self.count > 0
    }

    fn what(&self) -> String {
        if self.unknown {
            "a job journal that cannot be read (its locks are unknown)".to_string()
        } else {
            format!("{} lock(s) on record", self.count)
        }
    }

    /// " Start it again by HH:MM UTC" for the earliest recorded cutoff, or nothing.
    fn start_by(&self) -> String {
        start_by(self.cutoffs.iter().copied())
            .map(|t| format!(" Start it again by {t}, or they are slashed."))
            .unwrap_or_default()
    }
}

/// `~/.zkminer/last-good-config.toml`: the config file of the last start that accepted it.
pub(crate) fn last_good_path() -> PathBuf {
    zkminer_home().join("last-good-config.toml")
}

/// `~/.zkminer/miner.lock.config`: the config file the running miner was started with, beside its
/// lock, for `zkminer stop --keep-locks` to judge the config the next start will read.
fn running_config_record() -> PathBuf {
    zkminer_home().join("miner.lock.config")
}

/// Recorded at the start of `run`, once it holds the instance lock: the config file it was started
/// with (`config_path`, made absolute; the default file when `None`).
pub(crate) fn record_running_config(config_path: Option<&Path>) {
    let path = match config_path {
        Some(p) => std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf()),
        None => ZkMinerConfig::default_path(),
    };
    let _ = std::fs::write(running_config_record(), path.to_string_lossy().as_bytes());
}

/// The config the running miner was started with, as it recorded it.
fn running_config() -> Option<PathBuf> {
    std::fs::read_to_string(running_config_record())
        .ok()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty())
}

/// The config the next start of the running miner reads, for a keep-locks pre-flight given
/// `given` (`-c`): that one, else the one the running miner recorded (`None`: the default).
pub(crate) fn next_start_config(given: Option<&Path>) -> Option<PathBuf> {
    judged_config(given, running_config()).0
}

/// Which config the keep-locks pre-flight judges: the one given to `stop` (`given`), else the one
/// the running miner was started with (`running`), else the default; and a note when `given`
/// differs from the running miner's.
fn judged_config(
    given: Option<&Path>,
    running: Option<PathBuf>,
) -> (Option<PathBuf>, Option<String>) {
    match (given, running) {
        (Some(g), Some(r)) => {
            let same = std::path::absolute(g).is_ok_and(|g| g == r);
            let note = (!same).then(|| {
                format!(
                    "the running miner was started with --config {}, not {}: its next start reads \
                     that one (pass the miner's --config to judge it)",
                    r.display(),
                    g.display()
                )
            });
            (Some(g.to_path_buf()), note)
        }
        (Some(g), None) => (Some(g.to_path_buf()), None),
        (None, Some(r)) if r == ZkMinerConfig::default_path() => (None, None),
        (None, running) => (running, None),
    }
}

/// The config at `path` (`None`: the default), as `run` loads and checks it.
fn load_checked(path: Option<&Path>) -> Result<ZkMinerConfig> {
    let config = ZkMinerConfig::load_for(path, zkminer_config::ConfigUse::Chain)?;
    config.validate_for_chain()?;
    Ok(config)
}

/// What the next `zkminer run` on `config_path` makes of its config, with `locks` on record (see
/// the module docs). Reads nothing but the config, the last good one and (through `locks`) the
/// journal; changes nothing.
pub(crate) fn next_start(config_path: Option<&Path>, locks: &LocksOnRecord) -> NextStart {
    let use_ = zkminer_config::ConfigUse::Chain;
    let (loaded, read) = match ZkMinerConfig::read_text(config_path, use_) {
        Ok(Some((path, text))) => (
            ZkMinerConfig::from_text(&text, path.clone(), use_),
            Some((path, text)),
        ),
        // `Chain` takes no defaults: a missing default file is an error.
        Ok(None) => (ZkMinerConfig::load_for(config_path, use_), None),
        Err(e) => (Err(e), None),
    };
    let lenient = read
        .as_ref()
        .map(|(path, text)| move || ZkMinerConfig::from_text_ignoring_unknown(text, path.clone()));
    let decided = decide(
        loaded,
        locks,
        lenient,
        || load_checked(Some(&last_good_path())),
        &last_good_path(),
    );
    match decided {
        // A config read with keys left out is not kept as one that started as it is.
        NextStart::Good(config, _, None) => NextStart::Good(config, read.map(|(_, t)| t), None),
        other => other,
    }
}

/// [`next_start`]'s decision: `loaded` the config as read (not yet checked); `lenient` reads it
/// again with the keys this build does not read left out (`None`: not read from a file);
/// `last_good` reads the last config that started (`at`, for the page).
///
/// With locks on record, keys this build does not read (a later release's, after a rollback; a
/// typo) are left out and paged instead of refusing the start, which would leave the locks
/// undriven: the last good copy cannot help there, since the later release kept the same keys in
/// it. Only a key this build reads with a value it refuses holds the run to its locks.
fn decide<L>(
    loaded: Result<ZkMinerConfig>,
    locks: &LocksOnRecord,
    lenient: Option<L>,
    last_good: impl FnOnce() -> Result<ZkMinerConfig>,
    at: &Path,
) -> NextStart
where
    L: FnOnce() -> Result<(ZkMinerConfig, Vec<String>)>,
{
    let mut ignored = None;
    let loaded = match loaded {
        Err(e) if locks.any() => match lenient.map(|read| read()) {
            Some(Ok((config, keys))) if !keys.is_empty() => {
                ignored = Some(format!(
                    "PAGE: CONFIG-KEYS-IGNORED — the config ({}) holds keys this build does not \
                     read: {} (written for a newer zkminer, or misspelt?). With {} they are \
                     left out (each keeps its default here) instead of refusing the start: \
                     remove or fix them, or run the release that reads them",
                    config.source_display(),
                    keys.join(", "),
                    locks.what()
                ));
                Ok(config)
            }
            _ => Err(e),
        },
        other => other,
    };
    let refusal = match loaded {
        Ok(config) => match config.validate_for_chain() {
            Ok(()) => return NextStart::Good(config, None, ignored),
            Err(e) => {
                // This release's claim-only refusals, set to what is accepted for a held-locks run.
                let mut clamped = config.clone();
                let changed = clamped.clamp_for_held_locks();
                if locks.any() && !changed.is_empty() && clamped.validate_for_chain().is_ok() {
                    let also = ignored
                        .as_deref()
                        .map(|i| format!(" {}", i.trim_start_matches("PAGE: ")))
                        .unwrap_or_default();
                    let page = format!(
                        "PAGE: CONFIG-REFUSED — the config ({}) is refused: {e:#}. With {} this run \
                         drives them and claims nothing, with {} for the run. Fix the file, then \
                         start the miner again to claim.{also}",
                        config.source_display(),
                        locks.what(),
                        changed.join(", ")
                    );
                    return NextStart::HeldOnly {
                        config: clamped,
                        page,
                        unreadable: false,
                    };
                }
                e
            }
        },
        Err(e) => e,
    };
    if !locks.any() {
        return NextStart::Refused(refusal);
    }
    let unreadable = refusal
        .downcast_ref::<zkminer_config::ConfigUnreadable>()
        .is_some();
    match last_good() {
        Ok(config) if unreadable => {
            let page = format!(
                "PAGE: CONFIG-REFUSED — the config could not be read ({refusal:#}). With {} this \
                 run drives them on the last config that started ({}) and claims nothing; it \
                 reads the config again every {} min, and claims again once it reads as that \
                 copy",
                locks.what(),
                at.display(),
                REREAD_EVERY.as_secs() / 60
            );
            NextStart::HeldOnly {
                config,
                page,
                unreadable,
            }
        }
        Ok(config) => {
            let page = format!(
                "PAGE: CONFIG-REFUSED — the config was refused ({refusal:#}). With {} this run \
                 drives them on the last config that started ({}) and claims nothing. Fix the \
                 config, then start the miner again to claim",
                locks.what(),
                at.display()
            );
            NextStart::HeldOnly {
                config,
                page,
                unreadable,
            }
        }
        Err(_) => {
            let why = format!(
                "the miner did not start, with {} that nothing drives until it does: the config \
                 was refused, and no config that started before is kept to drive them on. Fix \
                 it and start the miner again.{}",
                locks.what(),
                locks.start_by()
            );
            NextStart::Refused(refusal.context(why))
        }
    }
}

/// How often a run held to its locks by a config it could not read reads it again.
pub(crate) const REREAD_EVERY: std::time::Duration = std::time::Duration::from_secs(120);

/// What a held-locks-only run whose config could not be read makes of it read again.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reread {
    /// Still cannot be read: try again later.
    Unreadable,
    /// It reads, as the last config that started, which the run uses: claim again.
    Resume,
    /// It reads but is not that copy, or is refused: the run goes on claiming nothing (why).
    Changed(String),
}

/// The config at `config_path` read again, against the last config that started.
pub(crate) fn reread(config_path: Option<&Path>) -> Reread {
    reread_with(
        ZkMinerConfig::read_text(config_path, zkminer_config::ConfigUse::Chain),
        std::fs::read_to_string(last_good_path()).ok(),
    )
}

fn reread_with(read: Result<Option<(PathBuf, String)>>, kept: Option<String>) -> Reread {
    match read {
        Err(e)
            if e.downcast_ref::<zkminer_config::ConfigUnreadable>()
                .is_some() =>
        {
            Reread::Unreadable
        }
        // The copy this run started on: accepted when it was kept, and checked again when it was
        // fallen back on.
        Ok(Some((_, text))) if Some(&text) == kept.as_ref() => Reread::Resume,
        Ok(_) => Reread::Changed(
            "it reads again, but not as the last config that started, which this run uses: start \
             the miner again to use it"
                .to_string(),
        ),
        Err(e) => Reread::Changed(format!(
            "it reads again, but is refused ({e:#}): fix it, then start the miner again"
        )),
    }
}

/// The `CONFIG-REFUSED` page for a start ended after its config was read (`what` refused it: the
/// signing key, the chain endpoint), with what that means for the locks on record.
pub(crate) fn refused_page(locks: &LocksOnRecord, what: &str, e: &anyhow::Error) -> String {
    let held = if locks.any() {
        format!(
            " With {} that nothing drives until it starts.{}",
            locks.what(),
            locks.start_by()
        )
    } else {
        " No lock is on record.".to_string()
    };
    crate::logging::clean_line(&format!(
        "PAGE: CONFIG-REFUSED — the miner did not start: {what} ({e:#}).{held}"
    ))
}

/// After a start that accepted `config`, read from the file as `text`: that text kept as the last
/// config that started (as private as the config; on Windows labelled against Low-integrity
/// workers as the config is). The bytes the start checked, never the file read again: an edit made
/// while the start waited for the chain is not what started. Best effort.
pub(crate) fn save_last_good(config: &ZkMinerConfig, text: Option<&str>) {
    save_last_good_at(config, text, &last_good_path());
}

fn save_last_good_at(config: &ZkMinerConfig, text: Option<&str>, target: &Path) {
    let (Some(source), Some(text)) = (config.source.as_deref(), text) else {
        return;
    };
    if source == target {
        return;
    }
    let bytes = text.as_bytes();
    if std::fs::read(target).is_ok_and(|kept| kept == bytes) {
        return;
    }
    let tmp = target.with_extension("toml.tmp");
    let saved = zkminer_config::replace::replace_file(target, &tmp, |tmp| {
        #[cfg(windows)]
        {
            zkminer_prover::windows_sandbox::write_secret_file(tmp, bytes)
        }
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(tmp)?
                .write_all(bytes)
        }
        #[cfg(not(any(windows, unix)))]
        {
            std::fs::write(tmp, bytes)
        }
    });
    if let Err(e) = saved {
        tracing::warn!(
            "could not keep the config as the last one that started ({}): {:#}",
            target.display(),
            e.context(|| "write".to_string(), || "rename".to_string())
        );
    }
}

/// The `zkminer stop --keep-locks` pre-flight: why the next start would not drive the locks kept
/// (its config refused, and nothing to fall back on), or `None`. A start that would run them on a
/// fallback is said too (`Ok(Some)` with a warning), as is an accepted config (`Ok(None)`).
pub(crate) fn keep_locks_preflight(config_path: Option<&Path>) -> Result<Option<String>, String> {
    let locks = LocksOnRecord::read();
    // Nothing on record: nothing a refused start could leave undriven.
    if !locks.any() {
        return Ok(None);
    }
    // The running miner's config, unless another is named: a service started with --config.
    let (judged, note) = judged_config(config_path, running_config());
    let config_path = judged.as_deref();
    let with_note = |text: String| match &note {
        Some(n) => format!("{text} ({n})"),
        None => text,
    };
    let (config, warning) = match next_start(config_path, &locks) {
        NextStart::Good(config, _, ignored) => (
            config,
            ignored.map(|page| page.trim_start_matches("PAGE: ").to_string()),
        ),
        NextStart::HeldOnly { config, page, .. } => (
            config,
            Some(
                page.trim_start_matches("PAGE: CONFIG-REFUSED — ")
                    .to_string(),
            ),
        ),
        NextStart::Refused(e) => return Err(with_note(format!("{e:#}"))),
    };
    let warning = warning.or_else(|| note.clone());
    // A config or key file another account could replace: the next start holds the locks on what
    // of it may be trusted, or ends (`replaceable_config_held`, as `run` decides it). The folders
    // the workers write are asked by `worker_folders::keep_locks_preflight`.
    #[cfg(windows)]
    let warning = match super::config_replace_refusal(config.source.as_deref(), &config) {
        None => warning,
        Some(why) => {
            let prover = JobJournal::peek_checked().ok().and_then(|j| j.prover);
            let file_refused = config
                .source
                .as_deref()
                .is_some_and(|path| super::config_file_replaceable(path).is_some());
            match super::replaceable_config_held(
                why,
                config,
                &locks,
                file_refused,
                super::load_trusted_last_good,
                |c| super::held_key_usable(c, prover),
            ) {
                Err(text) => return Err(with_note(text)),
                Ok((_, page)) => Some(page.trim_start_matches("PAGE: ").to_string()),
            }
        }
    };
    #[cfg(not(windows))]
    let _ = &config;
    Ok(warning)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No lenient read (a config not read from a file).
    const NO: Option<fn() -> Result<(ZkMinerConfig, Vec<String>)>> = None;

    fn some_locks() -> LocksOnRecord {
        LocksOnRecord {
            count: 2,
            unknown: false,
            cutoffs: vec![1_900_000_000, 0],
        }
    }

    fn refusing(key: &str) -> ZkMinerConfig {
        let mut c = ZkMinerConfig::default();
        match key {
            "fee" => c.chain.fee_ceiling_gwei = Some(0.01),
            "fraction" => c.prover.max_locked_stake_fraction = 50.0,
            _ => unreachable!(),
        }
        c
    }

    /// The decision, every way: accepted; refused for a claim-only value with locks (clamped,
    /// held only); refused otherwise with locks (the last good config, held only; none kept:
    /// refused, saying the locks are not driven and by when to start); refused with nothing on
    /// record (refused, as before).
    #[test]
    fn a_refused_config_with_locks_on_record_still_drives_them() {
        let at = Path::new("last-good-config.toml");
        let none = LocksOnRecord::default();
        let mut good = ZkMinerConfig::default();
        good.contracts.hemi_prove = "0x1".into();
        good.contracts.hemi_token = "0x2".into();
        let accepted = good.validate_for_chain().is_ok();
        let last = || Ok::<_, anyhow::Error>(ZkMinerConfig::default());
        let no_last = || Err::<ZkMinerConfig, _>(anyhow::anyhow!("no such file"));
        if accepted {
            assert!(matches!(
                decide(Ok(good.clone()), &some_locks(), NO, no_last, at),
                NextStart::Good(..)
            ));
        }
        // This release's claim-only refusal, with locks: clamped for the run, if that is all.
        let mut fee = refusing("fee");
        fee.contracts = good.contracts.clone();
        match decide(Ok(fee), &some_locks(), NO, no_last, at) {
            NextStart::HeldOnly { config, page, .. } if accepted => {
                assert_eq!(config.chain.fee_ceiling_gwei, Some(0.02));
                assert!(page.starts_with("PAGE: CONFIG-REFUSED — "), "{page}");
                assert!(
                    page.contains("claims nothing") && page.contains("-> 0.02"),
                    "{page}"
                );
            }
            NextStart::Refused(_) if !accepted => {}
            _ => panic!("a claim-only refusal with locks on record"),
        }
        // Refused for something else, with locks: the last config that started.
        match decide(Ok(refusing("fraction")), &some_locks(), NO, last, at) {
            NextStart::HeldOnly { page, .. } => {
                assert!(page.contains("last config that started"), "{page}");
                assert!(page.contains("max_locked_stake_fraction"), "{page}");
            }
            _ => panic!("refused with locks and a last good config"),
        }
        // A file that does not even load (a misspelt key, UTF-16): the same.
        let unloadable = || Err::<ZkMinerConfig, _>(anyhow::anyhow!("unknown key fee_cieling"));
        assert!(matches!(
            decide(unloadable(), &some_locks(), NO, last, at),
            NextStart::HeldOnly { .. }
        ));
        // No last config: refused, saying the locks wait and by when to start.
        match decide(unloadable(), &some_locks(), NO, no_last, at) {
            NextStart::Refused(e) => {
                let text = format!("{e:#}");
                assert!(text.contains("2 lock(s) on record"), "{text}");
                assert!(text.contains("Start it again by"), "{text}");
                assert!(text.contains("unknown key fee_cieling"), "{text}");
            }
            _ => panic!("no fallback"),
        }
        // Nothing on record: refused as before, with no fallback.
        assert!(matches!(
            decide(unloadable(), &none, NO, last, at),
            NextStart::Refused(_)
        ));
        assert!(matches!(
            decide(Ok(refusing("fraction")), &none, NO, last, at),
            NextStart::Refused(_)
        ));
        // A journal that cannot be read counts as locks on record.
        let unknown = LocksOnRecord {
            unknown: true,
            ..Default::default()
        };
        assert!(matches!(
            decide(unloadable(), &unknown, NO, last, at),
            NextStart::HeldOnly { .. }
        ));
    }

    /// `run` reads its config through this, before anything else, and keeps an accepted one.
    #[test]
    fn run_reads_its_config_through_the_decision() {
        let run = include_str!("../run.rs");
        let start = &run[run.find("\npub async fn run(").unwrap()..];
        let start = &start[..start.find("\n}\n").unwrap()];
        let decided = start
            .find("start_config::next_start(config_path, &locks)")
            .expect("run decides");
        assert!(!start.contains("ZkMinerConfig::load_for(config_path"));
        assert!(!start.contains("config.validate_for_chain()?;"));
        let journal = start.find("JobJournal::load_checked()").unwrap();
        assert!(decided < journal);
        assert!(start.contains("start_config::save_last_good(&config, config_text.as_deref());"));
    }

    /// A config that could not be read is fallen back on and read again; once it reads as the
    /// copy the run uses, claims resume; read otherwise, they do not. A refused one is not read
    /// again.
    #[test]
    fn a_config_unreadable_for_a_moment_is_read_again() {
        let at = Path::new("last-good-config.toml");
        let last = || Ok::<_, anyhow::Error>(ZkMinerConfig::default());
        let gone = || {
            Err::<ZkMinerConfig, _>(anyhow::Error::new(zkminer_config::ConfigUnreadable(
                "no config at D:\\zk\\config.toml (given with --config)".into(),
            )))
        };
        match decide(gone(), &some_locks(), NO, last, at) {
            NextStart::HeldOnly {
                unreadable, page, ..
            } => {
                assert!(unreadable);
                assert!(page.contains("could not be read") && page.contains("again every"));
            }
            _ => panic!("unreadable with locks"),
        }
        let refused = || Err::<ZkMinerConfig, _>(anyhow::anyhow!("unknown key fee_cieling"));
        assert!(matches!(
            decide(refused(), &some_locks(), NO, last, at),
            NextStart::HeldOnly {
                unreadable: false,
                ..
            }
        ));
        let kept = Some("[chain]\nchain_id = 743111\n".to_string());
        let read = |t: &str| Ok(Some((PathBuf::from("c.toml"), t.to_string())));
        assert_eq!(
            reread_with(
                Err(anyhow::Error::new(zkminer_config::ConfigUnreadable(
                    "x".into()
                ))),
                kept.clone()
            ),
            Reread::Unreadable
        );
        assert_eq!(
            reread_with(read("[chain]\nchain_id = 743111\n"), kept.clone()),
            Reread::Resume
        );
        assert!(matches!(
            reread_with(read("[chain]\nchain_id = 1\n"), kept.clone()),
            Reread::Changed(_)
        ));
        assert!(matches!(
            reread_with(Err(anyhow::anyhow!("no config")), kept),
            Reread::Changed(_)
        ));
    }

    /// The keep-locks pre-flight decides a replaceable config or key file as the start does.
    #[test]
    fn the_keep_locks_preflight_asks_who_can_replace_the_config() {
        let pre = include_str!("start_config.rs");
        let pre = &pre[pre.find("pub(crate) fn keep_locks_preflight(").unwrap()..];
        let pre = &pre[..pre.find("\n}\n").unwrap()];
        assert!(pre.contains("config_replace_refusal(config.source.as_deref(), &config)"));
        assert!(pre.contains("super::replaceable_config_held("));
    }

    /// A key this build does not read (a later release's, after a rollback) does not hold a start
    /// with locks on record: it is left out and paged, and the run claims; with nothing on record
    /// it is refused as before. A known key with a refused value still holds the run to its locks.
    #[test]
    fn unknown_keys_with_locks_on_record_are_left_out_and_paged() {
        let at = Path::new("last-good-config.toml");
        let none = LocksOnRecord::default();
        let text = "[chain]\nchain_id = 743111\n[prover]\nsome_future_key = 1\n\
                    [egress]\nanother = 1\n";
        let refused =
            || ZkMinerConfig::from_text(text, "c.toml".into(), zkminer_config::ConfigUse::Chain);
        let lenient = || ZkMinerConfig::from_text_ignoring_unknown(text, "c.toml".into());
        // The same file as the last good copy: no help there.
        let last = || Err::<ZkMinerConfig, _>(anyhow::anyhow!("the same keys"));
        let mut good = ZkMinerConfig::default();
        good.contracts.hemi_prove = "0x1".into();
        let accepted = lenient()
            .map(|(c, _)| c.validate_for_chain().is_ok())
            .unwrap_or(false);
        match decide(refused(), &some_locks(), Some(lenient), last, at) {
            NextStart::Good(_, text, Some(page)) => {
                assert!(text.is_none(), "not kept as last good");
                assert!(page.starts_with("PAGE: CONFIG-KEYS-IGNORED — "), "{page}");
                assert!(
                    page.contains("prover.some_future_key") && page.contains("egress.another"),
                    "{page}"
                );
            }
            NextStart::Refused(_) | NextStart::HeldOnly { .. } if !accepted => {}
            _ => panic!("unknown keys with locks on record"),
        }
        assert!(matches!(
            decide(refused(), &none, Some(lenient), last, at),
            NextStart::Refused(_)
        ));
        // A known key with a value this build does not know: not left out.
        let bad = "[chain]\nchain_id = 743111\n[witness]\nsandbox_mode = \"future\"\n";
        let bad_lenient = || ZkMinerConfig::from_text_ignoring_unknown(bad, "c.toml".into());
        let bad_read =
            || ZkMinerConfig::from_text(bad, "c.toml".into(), zkminer_config::ConfigUse::Chain);
        assert!(matches!(
            decide(bad_read(), &some_locks(), Some(bad_lenient), last, at),
            NextStart::Refused(_)
        ));
        let _ = good;
    }

    /// The keep-locks pre-flight judges the config the running miner was started with, unless
    /// another is named, and says when the one named is not the miner's.
    #[test]
    fn the_keep_locks_preflight_judges_the_running_miners_config() {
        let default = ZkMinerConfig::default_path();
        let etc = std::path::absolute(Path::new("etc-zkminer/config.toml")).unwrap();
        assert_eq!(judged_config(None, None), (None, None));
        assert_eq!(judged_config(None, Some(default.clone())), (None, None));
        assert_eq!(
            judged_config(None, Some(etc.clone())),
            (Some(etc.clone()), None)
        );
        let (judged, note) = judged_config(Some(Path::new("other.toml")), Some(etc.clone()));
        assert_eq!(judged.as_deref(), Some(Path::new("other.toml")));
        assert!(note.unwrap().contains("started with --config"));
        assert_eq!(judged_config(Some(&etc), Some(etc.clone())).1, None);
        // `run` records it once it holds the lock.
        let run = include_str!("../run.rs");
        let start = &run[run.find("\npub async fn run(").unwrap()..];
        let lock = start.find("hold_instance_lock(\"miner\")?;").unwrap();
        let record = start
            .find("start_config::record_running_config(config_path);")
            .unwrap();
        assert!(lock < record);
    }

    /// Each cause of a held-locks-only run has its own claim-hold text, and the start's wait for
    /// the chain is told whether the journal could not be read, not whether the run claims: a
    /// refused config's journal was read, so a start whose every recorded cutoff has passed ends
    /// instead of waiting for the chain for ever.
    #[test]
    fn each_held_locks_only_cause_says_its_own_reason() {
        let codes: Vec<&str> = [
            HELD_JOURNAL,
            HELD_CONFIG,
            HELD_DIRECTORY,
            HELD_ACCOUNT,
            HELD_SELECTOR,
        ]
        .into_iter()
        .map(|c| held_locks_only_reason(c).0)
        .collect();
        assert_eq!(
            codes,
            ["JOURNAL", "CONFIG", "DIRECTORY", "ACCOUNT", "SELECTOR"]
        );
        assert_eq!(
            held_locks_only_reason(HELD_CONFIG | HELD_JOURNAL).0,
            "JOURNAL"
        );
        assert!(!held_locks_only_reason(HELD_CONFIG).1.contains("journal"));
        let run = include_str!("../run.rs");
        let start = &run[run.find("\npub async fn run(").unwrap()..];
        let start = &start[..start.find("\n}\n").unwrap()];
        let connect = &start[start.find("match start_reach::connect(").unwrap()..];
        let connect = &connect[..connect.find(".await").unwrap()];
        assert!(connect.contains("journal_unusable,"), "{connect}");
        assert!(!connect.contains("held_locks_only()"), "{connect}");
        assert!(!run.contains("HELD_LOCKS_ONLY.store("));
    }

    /// The last good copy is the text the start checked, not the file as it is when the start has
    /// connected: an edit made meanwhile is not kept.
    #[test]
    fn the_last_good_copy_is_the_text_that_was_checked() {
        let dir = std::env::temp_dir().join(format!("zkminer-lastgood-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("config.toml");
        let target = dir.join("last-good-config.toml");
        let checked = "[chain]\nchain_id = 743111\n";
        std::fs::write(&source, checked).unwrap();
        let mut config = ZkMinerConfig::default();
        config.source = Some(source.clone());
        // Edited (with a typo) while the start waited.
        std::fs::write(&source, "[chain]\nchain_idd = 1\n").unwrap();
        save_last_good_at(&config, Some(checked), &target);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), checked);
        // Nothing read from a file: nothing kept.
        std::fs::remove_file(&target).unwrap();
        save_last_good_at(&config, None, &target);
        assert!(!target.exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
