//! `zkminer doctor`: will this miner claim and prove jobs, and if not, why not.
//!
//! Each check the miner makes before it claims, run once and printed with a verdict: the config and
//! key, the chain and the deployment, gas and stake, and card by card what this host can prove (the
//! same table `zkminer run` prints at startup). Signs and sends nothing, and starts no worker, so it
//! is safe beside a running miner: what goes out is read-only RPC calls and, in public mode, the
//! near-hop probes the miner sends before every requester connection, to the `[chain] rpc_url`
//! endpoint's public address and, only while `[egress] discover_public_addresses` is on,
//! Cloudflare's and Google's public resolvers (port 443; no data is written).

use anyhow::Result;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zkminer_config::ZkMinerConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Pass,
    Info,
    Warn,
    Fail,
}

#[derive(Default)]
struct Report {
    warnings: usize,
    failures: usize,
    /// Tests only: every line said, as (level, what, detail).
    #[cfg(test)]
    lines: Vec<(Level, String, String)>,
}

impl Report {
    /// One line of the report. Whatever `what` and `detail` quote (an RPC's answer, a file's
    /// name, a card's), it is one line with nothing a terminal would act on ([`printable`]).
    fn say(&mut self, level: Level, what: &str, detail: impl AsRef<str>) {
        self.put(level, printable(what), printable(detail.as_ref()));
    }

    /// [`Self::say`] for a detail of several lines (a TOML parser's excerpt of the config file):
    /// each line as `say` prints one, those after the first indented under it, so none reads as
    /// a verdict of its own.
    fn say_lines(&mut self, level: Level, what: &str, detail: &str) {
        let lines: Vec<String> = detail.lines().map(printable).collect();
        self.put(level, printable(what), lines.join("\n         "));
    }

    fn put(&mut self, level: Level, what: String, detail: String) {
        match level {
            Level::Warn => self.warnings += 1,
            Level::Fail => self.failures += 1,
            _ => {}
        }
        println!("{}", Self::line(level, &what, &detail));
        #[cfg(test)]
        self.lines.push((level, what, detail));
    }

    /// A verdict as printed.
    fn line(level: Level, what: &str, detail: &str) -> String {
        let tag = match level {
            Level::Pass => "  ok  ",
            Level::Info => "  --  ",
            Level::Warn => " WARN ",
            Level::Fail => " FAIL ",
        };
        format!("[{tag}] {what}: {detail}")
    }

    fn section(&self, title: &str) {
        println!("\n{title}");
        println!("{}", "─".repeat(title.chars().count().max(20)));
    }
}

/// The host of an RPC URL, without the path or query (where API keys live).
fn rpc_host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    // Drop any userinfo too.
    host.rsplit_once('@').map_or(host, |(_, h)| h).to_string()
}

/// `text` as a report line shows it: each control character, bidi control and line separator as
/// a space. A line may quote what an RPC answered, name a file another user of this host made, or
/// a card as its driver names it, and the terminal would act on an escape sequence or a line
/// break in it: erase the verdicts above, hide those below, or print a passing line of its own.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || zkminer_chain::programs::is_log_unsafe_format(c) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// An error's text for a report line: its context chain as one bounded line with no control
/// character (an RPC's own error message is part of it, and a body that is not JSON is quoted
/// whole) and any URL reduced to its host: transport errors quote the request URL, and providers
/// put API keys in its path or query.
fn redact(e: &anyhow::Error) -> String {
    crate::logging::clean_line(&format!("{e:#}"))
}

/// Free bytes on the filesystem holding `path`.
fn free_bytes(path: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        extern "system" {
            fn GetDiskFreeSpaceExW(
                dir: *const u16,
                free_to_caller: *mut u64,
                total: *mut u64,
                total_free: *mut u64,
            ) -> i32;
        }
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let (mut free, mut total, mut total_free) = (0u64, 0u64, 0u64);
        // SAFETY: a NUL-terminated path and three out-pointers to locals.
        let ok =
            unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, &mut total_free) };
        (ok != 0).then_some(free)
    }
    #[cfg(not(windows))]
    {
        // POSIX `df -P`: the fourth field of the second line is the free space in 1024-byte blocks.
        let out = std::process::Command::new("df")
            .arg("-Pk")
            .arg(path)
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        // Available is the field before Capacity (`NN%`); counted from there, not from the left,
        // because the filesystem name may contain spaces.
        let fields: Vec<&str> = text.lines().nth(1)?.split_whitespace().collect();
        let cap = fields.iter().rposition(|f| f.ends_with('%'))?;
        let kb: u64 = fields.get(cap.checked_sub(1)?)?.parse().ok()?;
        Some(kb * 1024)
    }
}

const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// The prover's first run downloads RISC Zero's Groth16 artifacts into `~/.risc0` and SP1's circuit
/// artifacts into `~/.sp1`: about 16-20 GB unpacked between them. A Mac proves risc0 only: its
/// Groth16 component's 2.6 GB archive and the 6.5 GB it unpacks to (v0.3.0, risc0 3.2) are on disk
/// together, about 9.2 GB (packaging/macos/README.md).
const FIRST_RUN_DOWNLOAD_BYTES: u64 = if cfg!(target_os = "macos") {
    9_200_000_000
} else {
    20 * 1024 * 1024 * 1024
};

/// [`FIRST_RUN_DOWNLOAD_BYTES`] as the operator reads it.
const FIRST_RUN_DOWNLOAD_TEXT: &str = if cfg!(target_os = "macos") {
    "about 9.2 GB"
} else {
    "about 16-20 GB"
};

fn fmt_eth(wei: u128) -> String {
    format!("{:.5} ETH", wei as f64 / 1e18)
}

/// Windows: the key in a file (`key_source = "file"`, or `<home>/.env` beside an `env` key source,
/// which is only checked for, never read). Windows has no owner-only file a process of the same
/// user cannot read, so any process run as this user can read it; with Low-integrity workers
/// (`low_il`) at least the prover workers cannot.
#[cfg(any(windows, test))]
fn key_on_disk_warning(
    wallet: &zkminer_config::config::WalletConfig,
    home: &Path,
    low_il: bool,
) -> Option<String> {
    let what = match wallet.key_source.as_str() {
        "file" => format!(
            "the key file {}",
            wallet.key_file_path.as_deref().unwrap_or("(unset)")
        ),
        "env" if home.join(".env").exists() => {
            format!("{}, if it holds the key,", home.join(".env").display())
        }
        _ => return None,
    };
    Some(if low_il {
        format!(
            "{what} can be read by any process run as this user; the prover workers cannot (they \
             run at Low integrity)"
        )
    } else {
        format!(
            "{what} can be read by any process run as this user, a prover worker included (and the \
             guest programs it runs, should one break out): ZKMINER_WINDOWS_LOW_IL_WORKERS=0 runs \
             the workers at Medium. Unset it to keep them from it"
        )
    })
}

/// What `doctor` says of a secret whose presence could not be told (`why`): the miner refuses Low
/// workers beside it as beside one it cannot protect.
#[cfg(any(windows, test))]
fn unexaminable_secret_finding(file: &Path, why: &str) -> (Level, String) {
    (
        Level::Fail,
        format!(
            "{} {why}, so it may be there unprotected, and the miner starts no worker while it \
             cannot be examined (PAGE: SECRETS-UNLABELLED)",
            file.display()
        ),
    )
}

/// Windows, Low-integrity workers on: what to say of the state directory, the key file, `.env` and
/// the journal found without a label that keeps the workers from reading them
/// (`windows_sandbox::secrets_unlabelled`), given as (file, whether this account can label it, or
/// why it could not be examined), and whether a miner runs under this home (`running`: a lock
/// probe). One this account can label fails only while a miner runs, whose workers can read it
/// until it labels it again; with none running it is labelled at the next start, before any
/// worker, so it is said (`zkminer init`, a config written by hand, an upgrade, come here).
/// This account as an `icacls` argument names it, by SID, so the line works on a Windows in any
/// language (`windows_sandbox::own_sid_arg`); `*<this account's SID>` elsewhere (tests).
#[cfg(any(windows, test))]
fn own_sid_arg() -> String {
    #[cfg(windows)]
    return zkminer_prover::windows_sandbox::own_sid_arg();
    #[cfg(not(windows))]
    "*<this account's SID>".to_string()
}

#[cfg(any(windows, test))]
fn secret_label_findings(
    unlabelled: &[(PathBuf, Result<bool, String>)],
    running: bool,
) -> Vec<(Level, String)> {
    unlabelled
        .iter()
        .map(|(file, labellable)| match labellable {
            Ok(true) if file.is_dir() => (
                if running { Level::Fail } else { Level::Info },
                format!(
                    "{} itself carries no label closing it to Low-integrity workers: one could hold \
                     it open and keep the miner from saving its journal. {}",
                    file.display(),
                    if running {
                        "The running miner labels it again before its next worker and within 2 \
                         minutes (PAGE: SECRET-WAS-OPEN)"
                    } else {
                        "It is labelled at the miner's next start, before any worker"
                    }
                ),
            ),
            Ok(true) if !running => (
                Level::Info,
                format!(
                    "{} is not labelled closed to Low-integrity workers yet, or carries an older \
                     label: it is labelled at the miner's next start, before any worker",
                    file.display()
                ),
            ),
            // A failure, not a note: a miner running now has workers that can read it until it
            // labels it again (before its next worker, and every 2 minutes).
            Ok(true) => (
                Level::Fail,
                format!(
                    "{} is not labelled closed to Low-integrity workers (never yet, by an older \
                     label, or it was replaced since: an editor's save by renaming, a restore, an \
                     unpack). The running miner's workers can read it until the miner labels it \
                     again, before its next worker and within 2 minutes (PAGE: SECRET-WAS-OPEN). \
                     If it holds the key, consider the key exposed",
                    file.display()
                ),
            ),
            Ok(false) => (
                Level::Fail,
                format!(
                    "{} cannot be labelled unreadable to Low-integrity workers by this account (it \
                     is private to it without the right to change its owner), so the miner starts \
                     no worker (PAGE: SECRETS-UNLABELLED). As an administrator, in cmd or \
                     PowerShell, run `icacls \"{}\" /grant \"{}:(WO)\"`, or make the account its \
                     owner",
                    file.display(),
                    file.display(),
                    own_sid_arg()
                ),
            ),
            Err(why) => unexaminable_secret_finding(file, why),
        })
        .collect()
}

/// Windows: what to say of the miner's config file at `path` that others may open (`exposure`:
/// `wallet::secret_file_exposure`), whatever the workers' integrity: another account of the PC, or
/// an AppContainer (the witness sandboxes), which reads it through the label. A failure, as it is
/// open now, miner or not: the miner makes it private at its start when this account owns it, and
/// otherwise pages it (CONFIG-READABLE) and starts no witness sandbox.
#[cfg(any(windows, test))]
fn config_privacy_finding(
    path: &Path,
    exposure: Result<Option<zkminer_config::wallet::KeyFileExposure>, String>,
) -> Option<(Level, String)> {
    match exposure {
        Ok(None) => None,
        Ok(Some(e)) => Some((
            Level::Fail,
            format!(
                "{} can be opened by others ({}): other accounts of this PC, and AppContainers (the \
                 witness sandboxes among them), which read it whatever its label, could read its \
                 RPC URLs and any provider key in them. The miner makes it this account's alone at \
                 its start if this account owns it; otherwise it pages CONFIG-READABLE and starts \
                 no witness sandbox. As its owner or an administrator, in cmd or PowerShell, run \
                 `{}`, and replace a provider key it held",
                path.display(),
                e.why,
                e.fix
            ),
        )),
        Err(e) => Some((Level::Warn, e)),
    }
}

/// Windows, Low-integrity workers on: what to say of the witness broker's config and key files a
/// Low worker could read (`windows_sandbox::broker_files_exposed`), given as (file, whether this
/// account can change its DACL, or why it could not be examined), and whether a miner runs
/// (`running`): as [`secret_label_findings`], one the miner fixes at its start fails only while one
/// runs.
#[cfg(any(windows, test))]
fn broker_file_findings(
    exposed: &[(PathBuf, Result<bool, String>)],
    running: bool,
) -> Vec<(Level, String)> {
    exposed
        .iter()
        .map(|(file, fixable)| match fixable {
            Ok(true) if !running => (
                Level::Info,
                format!(
                    "{} is readable to Low-integrity workers yet: the miner gives it the DACL that \
                     grants it to itself and the broker only at its next start, before any worker",
                    file.display()
                ),
            ),
            Ok(true) => (
                Level::Fail,
                format!(
                    "{} is readable to Low-integrity workers: a running miner's workers can read it \
                     until the miner gives it back the DACL that grants it to itself and the broker \
                     only (before its next worker, and within 2 minutes: PAGE: SECRET-WAS-OPEN); a \
                     stopped miner gives it that DACL when it starts",
                    file.display()
                ),
            ),
            Ok(false) => (
                Level::Fail,
                format!(
                    "{} is readable to Low-integrity workers, and this account cannot change its \
                     DACL, so the miner starts no worker (PAGE: SECRETS-UNLABELLED). As an \
                     administrator, in cmd or PowerShell, run `icacls \"{}\" /setowner \"{}\"`",
                    file.display(),
                    file.display(),
                    own_sid_arg()
                ),
            ),
            Err(why) => unexaminable_secret_finding(file, why),
        })
        .collect()
}

/// Windows, whatever the key source: what to say of each copy, kept in the registry
/// (`zkminer_config::wallet_win`), of the variable `var`, one the key is or was given as
/// (`wallet::key_env_names` of `wallet`), given as (where, readable by every user of this PC).
/// Both fail: a machine-wide copy is readable by every user, and with either no Low worker starts
/// (`windows_sandbox::other_key_copies`). Each gives the steps
/// that keep the key (`wallet::key_env_copy_steps`): for the variable an `env` key is read from,
/// import, check the address, then delete; for another (the key moved to a key file), check the
/// address, then delete.
#[cfg(any(windows, test))]
fn key_env_copy_findings(
    wallet: &zkminer_config::config::WalletConfig,
    var: &str,
    copies: &[(String, bool)],
) -> Vec<(Level, String)> {
    copies
        .iter()
        .map(|(place, machine_wide)| {
            let steps = zkminer_config::wallet::key_env_copy_steps(wallet, var, place);
            let what = if *machine_wide {
                "every user of this PC can read it there, and so can any process of theirs, \
                 Low-integrity ones included, so no Low worker starts while it exists (PAGE: \
                 SECRETS-UNLABELLED)"
            } else {
                "every process of this user can read it there, Low-integrity workers included, so \
                 no Low worker starts while it exists (PAGE: SECRETS-UNLABELLED)"
            };
            (
                Level::Fail,
                format!("{place} holds a copy of the key's variable: {what}. {steps}"),
            )
        })
        .collect()
}

/// Windows: what to say of a key file other accounts of this PC may open
/// (`wallet::windows_key_file_exposure`): the miner pages it (`KEY-FILE-READABLE`) at every start,
/// and its label keeps out only this user's Low-integrity processes.
#[cfg(any(windows, test))]
fn key_file_readable_finding(
    key_file: &str,
    exposure: &zkminer_config::wallet::KeyFileExposure,
) -> String {
    format!(
        "the key file {key_file} ({}) can be read or changed by other accounts of this PC, whatever \
         its label (`zkminer run` pages KEY-FILE-READABLE). As its owner or an administrator, in \
         cmd or PowerShell, run `{}`; if another account could read it, consider the key exposed \
         and rotate it",
        exposure.why, exposure.fix
    )
}

/// A key file inside a folder a sync client uploads (review 7 HT-1): it has left this PC, and old
/// versions stay in the service's history and recycle bin.
fn cloud_key_file_finding(key_file: &str, folder: Option<String>) -> Option<String> {
    folder.map(|folder| {
        format!(
            "the key file {key_file} is inside {folder}, which a sync client uploads: the key is \
             in that cloud account and its version history, reachable from any device of whoever \
             holds the account. Consider it exposed: rotate it (`zkminer init --generate-key` with \
             a config outside that folder, then unstake, withdraw and move the funds from the old \
             address), and delete the copy and its old versions from the service"
        )
    })
}

async fn chain_checks(report: &mut Report, config: &ZkMinerConfig) {
    report.section("Chain and funds");
    // A fixed price that leaves a fulfil's fee ladder no step (what `run` says at start).
    if let Some(warning) = zkminer_chain::client::fixed_price_flat_ladder(
        config.chain.gas_price_gwei,
        config.chain.fee_ceiling_gwei,
    ) {
        report.say(Level::Warn, "fees", warning);
    }
    // Before the key is loaded: a copy kept in the registry is there whether or not this
    // process was given the variable, under any name the key is or was given as, whatever the key
    // source (a copy outlives a move of the key to a key file).
    #[cfg(windows)]
    for var in zkminer_config::wallet::key_env_names(&config.wallet) {
        let copies: Vec<(String, bool)> =
            zkminer_config::wallet_win::persisted_key_env_copies(&var)
                .into_iter()
                .map(|c| (c.location, c.machine_wide))
                .collect();
        for (level, finding) in key_env_copy_findings(&config.wallet, &var, &copies) {
            report.say(level, "key", finding);
        }
    }
    if config.wallet.key_source == "file" {
        if let Some(key_file) = config.wallet.key_file_path.as_deref() {
            let folder = zkminer_config::wallet::cloud_synced_folder(Path::new(key_file));
            if let Some(finding) = cloud_key_file_finding(key_file, folder) {
                report.say(Level::Fail, "key", finding);
            }
            // Windows: other accounts of this PC that may open it (its DACL), which no label
            // keeps out.
            #[cfg(windows)]
            if let Some(exposure) =
                zkminer_config::wallet::windows_key_file_exposure(Path::new(key_file))
            {
                report.say(
                    Level::Fail,
                    "key",
                    key_file_readable_finding(key_file, &exposure),
                );
            }
        }
    }
    // Linux: the key's files that other users can read or change (review r6 LS1). Before the key
    // is loaded: the unit's environment file is there whether or not this shell has the variable.
    #[cfg(target_os = "linux")]
    for finding in linux_key_file_findings(&config.wallet).await {
        report.say(Level::Fail, "key", finding);
    }
    let signer = match zkminer_config::wallet::load_signer(&config.wallet) {
        Ok(s) => s,
        Err(e) => {
            report.say(Level::Fail, "key", redact(&e));
            return;
        }
    };
    report.say(
        Level::Pass,
        "key",
        format!("{} ({})", signer.address(), config.wallet.key_source),
    );
    #[cfg(windows)]
    if let Some(warning) = key_on_disk_warning(
        &config.wallet,
        &ZkMinerConfig::default_dir(),
        zkminer_prover::windows_sandbox::low_il_workers(),
    ) {
        report.say(Level::Warn, "key", warning);
    }
    // The state directory (or what it links to): this account's alone, or the miner refuses to
    // start (`wallet::ensure_private_state_dir`, which repairs one this account owns).
    // Windows: PowerShell logging on by policy keeps a key typed into PowerShell in an event log
    // others read: said whenever it is on, and as a failure when the key was given as a variable.
    #[cfg(windows)]
    {
        let logging = zkminer_config::wallet_win::powershell_logging();
        match zkminer_config::wallet::powershell_logging_text(&config.wallet, &logging) {
            // A warning: whether the key ever went through PowerShell cannot be told from here.
            Some(text) => report.say(
                Level::Warn,
                "key",
                format!("{text} (PAGE: KEY-IN-POWERSHELL-LOG, once for a key)"),
            ),
            None if !logging.is_empty() => report.say(
                Level::Warn,
                "key",
                format!(
                    "this PC's policy turns on PowerShell {}: never type or paste the key into \
                     PowerShell (it would be kept in an event log every account that signs in \
                     here and this account's Low-integrity workers may read); keep it in a key \
                     file (`zkminer init --generate-key`)",
                    logging.join(", ")
                ),
            ),
            None => {}
        }
    }
    // Windows: a profile Windows deletes or resets at sign-out keeps nothing of the miner's; a
    // roaming one carries the key to a server and every PC the account signs in to.
    #[cfg(windows)]
    if let Some(flags) = zkminer_config::wallet::profile_type() {
        let home = dirs::home_dir().unwrap_or_default();
        match zkminer_config::wallet::profile_verdict(flags, &home) {
            Err(why) => report.say(Level::Fail, "profile", why),
            Ok(Some(warning)) => report.say(Level::Warn, "profile", warning),
            Ok(None) => {}
        }
    }
    #[cfg(windows)]
    {
        let state = ZkMinerConfig::default_dir();
        if state.is_dir() {
            match zkminer_config::wallet::state_dir_exposure(&state) {
                Ok(open) if open.is_empty() => {}
                Ok(open) => report.say(
                    Level::Fail,
                    "state",
                    format!(
                        "{} is open to other accounts of this PC ({}): any of them could leave a stop \
                         request the miner obeys, take its lock or read its files. The miner makes it \
                         this account's alone at its next start where this account owns it, and \
                         refuses to start otherwise",
                        state.display(),
                        open.join("; ")
                    ),
                ),
                Err(e) => report.say(
                    Level::Warn,
                    "state",
                    format!("{}: its owner and ACL could not be read ({e})", state.display()),
                ),
            }
        }
    }
    // Whatever the workers' integrity: the config's DACL (an AppContainer reads through a label).
    #[cfg(windows)]
    if let Some(path) = config.source.as_deref() {
        if let Some((level, finding)) =
            config_privacy_finding(path, zkminer_config::wallet::secret_file_exposure(path))
        {
            report.say(level, "config", finding);
        }
    }
    // With Low-integrity workers, the label that keeps them from the key: there, or settable.
    #[cfg(windows)]
    if zkminer_prover::windows_sandbox::low_il_workers() {
        let key_file = (config.wallet.key_source == "file")
            .then(|| config.wallet.key_file_path.as_deref().map(Path::new))
            .flatten();
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let unlabelled = zkminer_prover::windows_sandbox::secrets_unlabelled(
            key_file,
            &home,
            &crate::journal::JobJournal::default_path(),
            config.source.as_deref(),
        );
        let running = miner_running() == Some(true);
        // A config this account cannot label but whose DACL closes it to every other account and
        // every AppContainer stops no worker (it holds no signing key): said, as the miner pages it.
        let (closed_configs, unlabelled): (Vec<_>, Vec<_>) =
            unlabelled.into_iter().partition(|(path, labellable)| {
                *labellable == Ok(false)
                    && (config.source.as_deref() == Some(path.as_path())
                        || *path == ZkMinerConfig::default_path())
                    && zkminer_prover::windows_sandbox::config_closed_by_dacl(path)
            });
        for (path, _) in &closed_configs {
            report.say(
                Level::Warn,
                "config",
                format!(
                    "{} (PAGE: CONFIG-UNLABELLED)",
                    zkminer_prover::windows_sandbox::config_unlabelled_text(
                        path,
                        "this account may not change its label"
                    )
                ),
            );
        }
        for (level, finding) in secret_label_findings(&unlabelled, running) {
            report.say(level, "key", finding);
        }
        // PowerShell's histories: labelled on this PC; on a network share, read for the key's
        // variables, as the miner does (no label holds there).
        if let Some(appdata) = dirs::config_dir() {
            let histories = zkminer_prover::windows_sandbox::histories_unlabelled(&appdata);
            for (level, finding) in secret_label_findings(&histories, running) {
                report.say(level, "key", finding);
            }
            for (refuses, finding) in
                zkminer_prover::windows_sandbox::remote_history_findings(&config.wallet, &appdata)
            {
                report.say(
                    if refuses { Level::Fail } else { Level::Warn },
                    "key",
                    finding,
                );
            }
        }
        let exposed = zkminer_prover::windows_sandbox::broker_files_exposed(
            &super::run::broker_files(config),
        );
        for (level, finding) in broker_file_findings(&exposed, running) {
            report.say(level, "broker keys", finding);
        }
        // Old unlabelled copies in Volume Shadow Copies: the miner refuses Low workers on an
        // exposure (SECRETS-IN-SNAPSHOT), and only warns of what it could not check.
        let snapshots = zkminer_prover::windows_snapshots::inspect(
            key_file,
            &zkminer_config::wallet::key_env_names(&config.wallet),
            Some(&home),
            dirs::config_dir().as_deref(),
            config.source.as_deref(),
            &super::run::broker_files(config),
        );
        if let Some(refusal) = snapshots.refusal() {
            report.say(
                Level::Fail,
                "key",
                format!("{refusal} (PAGE: SECRETS-IN-SNAPSHOT)"),
            );
        }
        if let Some(warning) = snapshots.warning() {
            report.say(Level::Warn, "key", warning);
        }
        if let Some(warning) = snapshots.provider_warning() {
            report.say(
                Level::Warn,
                "config",
                format!("{warning} (PAGE: PROVIDER-KEYS-IN-SNAPSHOT)"),
            );
        }
    }
    // A proxy that carries an endpoint's requests (a variable, or Windows' own setting); for an
    // endpoint on this machine, who listens there, as the RPC clients check it before each request
    // (Windows).
    for (what, url) in [
        ("[chain] rpc_url", Some(config.chain.rpc_url.as_str())),
        ("[artifacts] rpc_url", config.artifacts.rpc_url.as_deref()),
    ] {
        use zkminer_chain::rpc_path::listener::{doctor_line, DoctorLine};
        let Some(url) = url else { continue };
        match zkminer_chain::rpc_path::proxy::doctor_line(what, url) {
            Ok(t) => report.say(Level::Pass, "proxy", t),
            Err(t) => report.say(Level::Warn, "proxy", t),
        }
        match doctor_line(what, url, &config.chain.rpc_listener_accounts) {
            Some(DoctorLine::Pass(t)) => report.say(Level::Pass, "RPC listener", t),
            Some(DoctorLine::Info(t)) => report.say(Level::Info, "RPC listener", t),
            Some(DoctorLine::Fail(t)) => report.say(Level::Fail, "RPC listener", t),
            None => {}
        }
    }
    let host = rpc_host(&config.chain.rpc_url);
    let client = match tokio::time::timeout(
        Duration::from_secs(60),
        zkminer_chain::client::ChainClient::new(config, signer),
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            report.say(Level::Fail, "RPC", format!("{host}: {}", redact(&e)));
            return;
        }
        Err(_) => {
            report.say(Level::Fail, "RPC", format!("{host}: no answer in 60 s"));
            return;
        }
    };
    match client.get_block_number().await {
        Ok(b) => report.say(
            Level::Pass,
            "RPC",
            format!("{host}, chain {}, block {b}", client.chain_id),
        ),
        Err(e) => report.say(Level::Fail, "RPC", format!("{host}: {}", redact(&e))),
    }
    // Reads the latest header, which also sets the clock comparison below.
    let (_, max_fee) = client.base_fees().await;
    match zkminer_chain::client::chain_clock_skew_secs() {
        Some(skew) if skew.unsigned_abs() > super::run::MAX_CLAIM_CLOCK_SKEW_SECS => report.say(
            Level::Fail,
            "clock",
            format!(
                "this host's clock is {} s {} the chain's; the miner claims nothing past {} s. Sync \
                 it (NTP).",
                skew.unsigned_abs(),
                if skew < 0 { "ahead of" } else { "behind" },
                super::run::MAX_CLAIM_CLOCK_SKEW_SECS
            ),
        ),
        Some(skew) => report.say(
            Level::Pass,
            "clock",
            format!("within {} s of the chain's", skew.unsigned_abs().max(1)),
        ),
        None => report.say(Level::Warn, "clock", "could not read a block header to compare"),
    }
    match client.verify_deployment().await {
        Ok(_) => report.say(Level::Pass, "deployment", "verified"),
        Err(e) => report.say(
            Level::Fail,
            "deployment",
            format!(
                "NOT verified, so `zkminer run` claims nothing and `stake` refuses: {}",
                redact(&e)
            ),
        ),
    }
    // What the miner's own gas gate needs for one claim and its fulfil (its ETH funds gate's figure).
    let need = zkminer_chain::gas::claim_need(client.fulfill_gas_limit, max_fee, 0);
    match client.get_eth_balance().await {
        Ok(b) => {
            let have: u128 = b.try_into().unwrap_or(u128::MAX);
            let addr = client.address;
            if have < need {
                report.say(
                    Level::Fail,
                    "gas",
                    format!(
                        "{} on {addr}; one claim and its fulfil need {} at today's fees (more per \
                         job held at once). Send ETH to {addr}.",
                        fmt_eth(have),
                        fmt_eth(need)
                    ),
                )
            } else {
                report.say(
                    Level::Pass,
                    "gas",
                    format!(
                        "{} (one claim and its fulfil need {} at today's fees; about {} at once)",
                        fmt_eth(have),
                        fmt_eth(need),
                        have / need.max(1)
                    ),
                )
            }
        }
        Err(e) => report.say(
            Level::Warn,
            "gas",
            format!("balance unreadable: {}", redact(&e)),
        ),
    }
    let min_claim = client.get_min_collateral_amount().await.unwrap_or(0);
    match client.get_stake_info(client.address).await {
        Ok(stake) if stake.total_staked == 0 => report.say(
            Level::Fail,
            "stake",
            "nothing staked, so nothing can be claimed: `zkminer stake <HEMI>`",
        ),
        // All of it in locks the miner holds: busy, not short.
        Ok(stake)
            if stake.available_collateral < min_claim.max(1) && stake.locked_collateral > 0 =>
        {
            report.say(
                Level::Warn,
                "stake",
                format!(
                    "{} HEMI staked, all but {} HEMI locked in jobs held: no new claim fits until \
                     one settles. More stake (`zkminer stake <HEMI>`) lets it take more at once.",
                    super::stake::fmt_hemi(stake.total_staked),
                    super::stake::fmt_hemi(stake.available_collateral),
                ),
            )
        }
        Ok(stake) if stake.available_collateral < min_claim.max(1) => report.say(
            Level::Fail,
            "stake",
            format!(
                "{} HEMI staked, {} HEMI free: not enough for even the {} HEMI contract minimum \
                 (a real claim locks more). `zkminer stake <HEMI>`",
                super::stake::fmt_hemi(stake.total_staked),
                super::stake::fmt_hemi(stake.available_collateral),
                super::stake::fmt_hemi(min_claim)
            ),
        ),
        Ok(stake) => report.say(
            Level::Pass,
            "stake",
            format!(
                "{} HEMI staked, {} HEMI free (a claim locks at least {} HEMI, usually much more)",
                super::stake::fmt_hemi(stake.total_staked),
                super::stake::fmt_hemi(stake.available_collateral),
                super::stake::fmt_hemi(min_claim)
            ),
        ),
        Err(e) => report.say(Level::Warn, "stake", format!("unreadable: {}", redact(&e))),
    }
    // The slash latch: tripped, `run` takes no new work until `zkminer resume-claims`.
    let (latched, lines) = super::run::slash_latch::describe(
        client.chain_id,
        client.address,
        config.prover.daily_penalty_budget_fraction,
    );
    let slashed = client
        .get_prover_stats(client.address)
        .await
        .map_or_else(|_| "unreadable".to_string(), |s| s.jobs_slashed.to_string());
    report.say(
        if latched { Level::Fail } else { Level::Pass },
        "slash latch",
        format!("{} (jobsSlashed on chain: {slashed})", lines.join("; ")),
    );
    if let Ok(exit) = client.get_exit_state(client.address).await {
        for line in super::unstake::describe_exit(&exit) {
            // `status` aligns these in columns; here they follow a label.
            let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
            report.say(Level::Info, "exit", line);
        }
    }
}

/// Windows: what to say of the account this runs as (`windows_sandbox::account_risk`), as `run`
/// would treat it: a service account or an administrator's service logon fails (`run` refuses it,
/// unless `allowed`), an administrator's console warns, elevated or not.
#[cfg(windows)]
fn account_finding(
    risk: Option<zkminer_prover::windows_sandbox::AccountRisk>,
    allowed: bool,
) -> (Level, String) {
    use zkminer_prover::windows_sandbox::{AccountRisk, ALLOW_PRIVILEGED_ACCOUNT_ENV};
    let run = if allowed {
        format!("runs ({ALLOW_PRIVILEGED_ACCOUNT_ENV}=1), paged,")
    } else {
        "refuses to run".to_string()
    };
    match risk {
        Some(AccountRisk::ServiceAccount(account)) => (
            Level::Fail,
            format!(
                "{account}: `zkminer run` {run} as it: every prover worker would run as {account} \
                 too, and the miner could keep none of them from its key. Run the miner as a \
                 dedicated standard user (README: Windows service)"
            ),
        ),
        Some(AccountRisk::AdminService) => (
            Level::Fail,
            format!(
                "an administrator under a service logon: `zkminer run` {run} as it: the prover \
                 workers would hold the Administrators group deny-only, but the miner and every \
                 other program it starts would be administrators of this PC. Run the miner as a \
                 dedicated standard user (README: Windows service)"
            ),
        ),
        Some(AccountRisk::Elevated) => (
            Level::Warn,
            format!(
                "an administrator, elevated: the prover workers would hold the Administrators \
                 group deny-only, but the miner and every other program it starts would be \
                 administrators of this PC. {}",
                zkminer_prover::windows_sandbox::elevated_remedy(
                    zkminer_prover::windows_account::always_elevated()
                )
            ),
        ),
        Some(AccountRisk::FilteredAdmin) => (
            Level::Warn,
            "an administrator, not elevated: UAC is not a security boundary, so a requester's \
             guest that broke out of a prover worker could become an administrator of this PC. \
             Run the miner as a dedicated standard user (its workers run at Low integrity \
             either way, unless ZKMINER_WINDOWS_LOW_IL_WORKERS=0 turned that off)"
                .to_string(),
        ),
        None => (
            Level::Pass,
            "a standard account, not an administrator".to_string(),
        ),
    }
}

/// Windows, Low-integrity workers on: what to say of the console host of the terminal this runs in
/// (`windows_sandbox::console_host_status`), which `zkminer run` started there labels closed to
/// them (`windows_sandbox::protect_console_host`). One this account cannot label warns, as `run`
/// does, which starts all the same.
#[cfg(windows)]
fn console_host_finding(host: zkminer_prover::windows_sandbox::ConsoleHost) -> (Level, String) {
    use zkminer_prover::windows_sandbox::ConsoleHost;
    const ONLY_HERE: &str = "this is the terminal doctor runs in; a miner run as a service pages \
                             CONSOLE-HOST-UNPROTECTED if its own console's host cannot be labelled";
    match host {
        ConsoleHost::None => (
            Level::Info,
            "none: this runs without a console, and a miner started so has no terminal to lose"
                .to_string(),
        ),
        ConsoleHost::Labelled(pid) => (
            Level::Pass,
            format!(
                "this terminal's (pid {pid}) is closed to Low-integrity workers: a miner started \
                 here labelled it ({ONLY_HERE})"
            ),
        ),
        ConsoleHost::Unlabelled(pid) => (
            Level::Info,
            format!(
                "this terminal's (pid {pid}) is not labelled yet: `zkminer run` started here labels \
                 it closed to Low-integrity workers, so that none can end it and the terminal with it \
                 ({ONLY_HERE})"
            ),
        ),
        ConsoleHost::OutOfReach(pid) => (
            Level::Pass,
            format!(
                "this terminal's (pid {pid}) is another account's or an elevated one: this account \
                 may not end it, and so no Low-integrity worker of it may ({ONLY_HERE})"
            ),
        ),
        ConsoleHost::Unprotected(pid, why) => (
            Level::Warn,
            format!(
                "this terminal's{} cannot be closed to Low-integrity workers: {why}. A requester's \
                 guest that broke out of a worker could end it, and the terminal with it (a miner \
                 then carries on without its dashboard, paged DASHBOARD-GONE). Start the miner \
                 from a terminal this account opened itself, not elevated",
                pid.map(|pid| format!(" (pid {pid})")).unwrap_or_default()
            ),
        ),
    }
}

/// Windows: what to say of the privileges this account's token holds (`held`), and of a dry run of
/// the strip `run` does at start-up (`strip`: the names it removes, or why it failed).
#[cfg(windows)]
fn privilege_finding(held: &[String], strip: Result<Vec<String>, String>) -> (Level, String) {
    use zkminer_prover::windows_account::{dangerous, KEPT_PRIVILEGES};
    use zkminer_prover::windows_sandbox::ALLOW_PRIVILEGED_ACCOUNT_ENV;
    let dangerous = dangerous(held);
    match strip {
        Err(e) => (
            Level::Fail,
            format!(
                "they could not be removed from a copy of this token ({e}): `zkminer run` refuses \
                 to start (unless {ALLOW_PRIVILEGED_ACCOUNT_ENV}=1), as its workers would keep \
                 them{}",
                if dangerous.is_empty() {
                    String::new()
                } else {
                    format!(", {} among them", dangerous.join(", "))
                }
            ),
        ),
        Ok(_) if !dangerous.is_empty() => (
            Level::Warn,
            format!(
                "held by this account: {}. `zkminer run` removes them from itself and its workers \
                 at start-up; for a service, `sc privs <service> {}` removes them from the service \
                 wrapper too (README: Windows service)",
                dangerous.join(", "),
                KEPT_PRIVILEGES.join("/")
            ),
        ),
        Ok(_) => (
            Level::Pass,
            format!(
                "none that would make a worker an administrator; `zkminer run` keeps only {}",
                KEPT_PRIVILEGES.join(", ")
            ),
        ),
    }
}

/// Windows: what to say of the Low-integrity workers (`windows_sandbox`): whether they are on
/// (`on`; the default, off only with the flag at `0`), the flag's value if it is set to something
/// other than `0` or `1` (`misset`), and the Low directories found to be a file or a link
/// (`tampered`).
#[cfg(any(windows, test))]
fn low_il_findings(on: bool, misset: Option<&str>, tampered: &[String]) -> Vec<(Level, String)> {
    let mut findings = Vec::new();
    if on {
        findings.push((
            Level::Pass,
            "on (the default): the workers run at Low integrity, kept from the key file, .env and \
             the job journal. A worker that cannot start there is not started at Medium instead: \
             its slot proves nothing (PAGE: LOW-IL-WORKER-FAILED) until one starts at Low, tried \
             again with back-off"
                .to_string(),
        ));
        if let Some(value) = misset {
            findings.push((
                Level::Info,
                format!(
                    "ZKMINER_WINDOWS_LOW_IL_WORKERS is {value:?}, which is not 0: the workers run \
                     at Low integrity all the same"
                ),
            ));
        }
    } else {
        findings.push((
            Level::Warn,
            "off (ZKMINER_WINDOWS_LOW_IL_WORKERS=0): the workers run at Medium integrity, able to \
             read every file of this user's, the key file and .env included, should a guest \
             program break out of one (PAGE: MEDIUM-WORKERS at every start). Unset it to run \
             them at Low"
                .to_string(),
        ));
    }
    if on {
        for dir in tampered {
            findings.push((
                Level::Warn,
                format!(
                    "{dir}, not a directory: only a Low-integrity process (a worker) or this \
                     account puts one there. The miner replaces it with a directory before each \
                     Low worker it starts"
                ),
            ));
        }
    }
    findings
}

/// Windows: what to say of who can replace what the miner runs. `checked`: each file or directory
/// (the miner's program, its configuration, its workers, a service wrapper, their directories and
/// every directory above them) with the principals other than SYSTEM, Administrators,
/// TrustedInstaller and this account that own it, can write it or, above, can rename or delete
/// what is in it (`windows_account::replace_report`), or why its ACL could not be read.
/// `service`: the miner runs as a service (one runs this program, or this is a service logon),
/// where any of them fails; on a console they warn. `services`: each service that runs this
/// program, with its wrapper's path, whether that `ImagePath` is unquoted with a space, and
/// whether `sc privs` was set.
#[cfg(windows)]
fn replaceable_findings(
    checked: &[(
        PathBuf,
        Result<zkminer_prover::windows_account::Replacers, String>,
    )],
    service: bool,
    services: &[(String, PathBuf, bool, bool)],
) -> Vec<(Level, String)> {
    use zkminer_prover::windows_account::KEPT_PRIVILEGES;
    let mut findings = Vec::new();
    let level = if service { Level::Fail } else { Level::Warn };
    for (path, found) in checked {
        match found.as_ref().map(|found| found.describe()) {
            // A Low label alone: no other user, but every Low-integrity process of this account
            // (a worker that ran a requester's guest) can change it; `zkminer run` refuses to
            // start a program below one, so this fails on a console too.
            // A folder a sync client keeps in step with an online account: whoever can change that
            // account's files replaces it here (`zkminer run` refuses what is run from there).
            Ok(Some(what)) if found.as_ref().is_ok_and(|found| found.cloud) => {
                let refusal = zkminer_prover::windows_account::Refusal {
                    path: path.clone(),
                    found: found.clone(),
                };
                findings.push((
                    Level::Fail,
                    format!(
                        "{} {what}: what the miner runs or reads from there can be replaced from \
                         that online account. {}",
                        path.display(),
                        refusal.remedy()
                    ),
                ))
            }
            Ok(Some(what))
                if found.as_ref().is_ok_and(|found| {
                    found.owner.is_none() && found.writers.is_empty() && !found.remote
                }) =>
            {
                let refusal = zkminer_prover::windows_account::Refusal {
                    path: path.clone(),
                    found: found.clone(),
                };
                findings.push((
                    Level::Fail,
                    format!(
                        "{} {what}: what the miner runs or loads from there could be changed \
                         from a worker. {}",
                        path.display(),
                        refusal.remedy()
                    ),
                ))
            }
            Ok(Some(what)) => findings.push((
                level,
                format!(
                    "{} {what}: another user of this PC could replace it and run \
                     code as the miner's account, its key included. Keep the miner, its \
                     workers{}, and its configuration in a directory only administrators can \
                     write (C:\\Program Files\\zkminer, README: Windows service). {}",
                    path.display(),
                    if services.is_empty() {
                        ""
                    } else {
                        ", nssm.exe"
                    },
                    zkminer_prover::windows_account::Refusal {
                        path: path.clone(),
                        found: found.clone(),
                    }
                    .remedy()
                ),
            )),
            Ok(None) => {}
            Err(e) => findings.push((
                Level::Info,
                format!("{}: its ACL could not be read ({e})", path.display()),
            )),
        }
    }
    for (name, image, unquoted, privs) in services {
        if *unquoted {
            findings.push((
                Level::Fail,
                format!(
                    "service {name} starts {} from an unquoted path with a space in it: Windows \
                     tries each prefix up to a space first. Quote it (`sc config {name} binPath= \
                     \"\\\"{}\\\"\"`)",
                    image.display(),
                    image.display()
                ),
            ));
        }
        if !privs {
            findings.push((
                Level::Warn,
                format!(
                    "service {name} has no required privileges set: its logon gets \
                     SeImpersonatePrivilege (SERVICE group), which `zkminer run` removes from \
                     itself and its workers but not from {}. `sc privs {name} {}`",
                    image.display(),
                    KEPT_PRIVILEGES.join("/")
                ),
            ));
        }
    }
    if !findings.iter().any(|(level, _)| *level >= Level::Warn) {
        findings.insert(
            0,
            (
                Level::Pass,
                format!(
                    "only SYSTEM, Administrators, TrustedInstaller and this account own or can \
                     write the miner, its workers, its configuration and ~/.sp1/bin, or rename a \
                     directory above them{}",
                    if services.is_empty() {
                        String::new()
                    } else {
                        format!(
                            ", and the service wrapper ({})",
                            services
                                .iter()
                                .map(|(_, image, ..)| image.display().to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    }
                ),
            ),
        );
    }
    findings
}

/// The binaries a witness job runs, which the miner trusts for the cycles and build ids they report:
/// `[witness] builder_binary`, `execute_binary` and `sp1_execute_binary`, each beside the miner
/// unless configured.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn witness_binaries(config: &ZkMinerConfig) -> Vec<PathBuf> {
    use zkminer_witness_host::paths;
    let w = &config.witness;
    [
        (w.builder_binary.as_deref(), paths::BUILDER_BINARY),
        (w.execute_binary.as_deref(), paths::EXECUTE_BINARY),
        (w.sp1_execute_binary.as_deref(), paths::SP1_EXECUTE_BINARY),
    ]
    .into_iter()
    .filter_map(|(configured, name)| paths::binary(configured, name).ok())
    .collect()
}

/// Windows: who besides this account, SYSTEM and Administrators can reach the retention store and
/// the segment directory (`run::store_access`): one others can write fails (the miner takes no
/// new witness job while it is so), one others can only read warns.
#[cfg(windows)]
fn retention_access_checks(report: &mut Report, config: &ZkMinerConfig) {
    let Some(r) = &config.retention else {
        return;
    };
    let found = super::run::store_access::check(&[
        ("retention store", r.dir.as_path()),
        ("segment directory", r.segment_dir.as_path()),
    ]);
    if found.is_empty() && r.dir.exists() {
        report.say(
            Level::Pass,
            "retention",
            "only this account, SYSTEM and Administrators can reach the retention store and the \
             segment directory",
        );
    }
    for f in found {
        match f {
            Ok(e) if e.refuse => report.say(
                Level::Fail,
                "retention",
                format!("{} (PAGE: WITNESS-DISABLED)", e.text),
            ),
            Ok(e) => report.say(
                Level::Warn,
                "retention",
                format!("{} (PAGE: RETENTION-EXPOSED)", e.text),
            ),
            Err(why) => report.say(Level::Info, "retention", why),
        }
    }
}

/// Windows: who can replace what the miner runs ([`replaceable_findings`]): this program, the
/// configuration file `config_file`, the worker binaries configured, those in the directories
/// searched for them and those on PATH, the witness jobs' binaries ([`witness_binaries`]),
/// `~/.sp1/bin` and what is in it, the wrapper of any service that runs this program, each one's
/// directory and every directory above it.
#[cfg(windows)]
fn replaceable_checks(report: &mut Report, config: &ZkMinerConfig, config_file: &Path) {
    use zkminer_prover::windows_account as account;
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let own = match zkminer_config::wallet::current_user_sid() {
        Ok(sid) => sid,
        Err(e) => {
            report.say(
                Level::Info,
                "who can replace the miner",
                format!("this account could not be read ({e})"),
            );
            return;
        }
    };
    let services = account::services_running(&exe);
    let mut paths: Vec<PathBuf> = vec![exe.clone(), config_file.to_path_buf()];
    paths.extend(services.iter().map(|s| s.image.clone()));
    paths.extend(config.prover.worker_binaries.values().map(PathBuf::from));
    let searched = zkminer_prover::discovery::worker_search_dirs(
        &config
            .prover
            .worker_search_paths
            .iter()
            .map(PathBuf::from)
            .collect::<Vec<_>>(),
    );
    for dir in &searched {
        if let Ok(entries) = std::fs::read_dir(dir) {
            paths.extend(entries.flatten().map(|e| e.path()).filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    let n = n.to_ascii_lowercase();
                    n.starts_with("zkminer-prove") && n.ends_with(".exe")
                })
            }));
        }
    }
    // Those on PATH, where discovery looks last (it skips one another user can write).
    paths.extend(zkminer_prover::discovery::workers_on_path());
    paths.extend(witness_binaries(config));
    // The SP1 server the workers run (its `-lib` and DLLs beside it), which `--install-artifacts`
    // runs at Medium (its `--prepare`), and the directory it is installed in.
    if let Some(home) = dirs::home_dir() {
        let sp1_bin = home.join(".sp1").join("bin");
        if let Ok(entries) = std::fs::read_dir(&sp1_bin) {
            paths.extend(entries.flatten().map(|e| e.path()));
        }
        paths.push(sp1_bin);
    }
    paths.extend(searched);
    // The configuration and key files `zkminer run` refuses to start with, in its words.
    if let Some(why) = super::run::config_replace_refusal(Some(config_file), config) {
        report.say(Level::Fail, "who can replace the miner", why);
    }
    // What `zkminer run` will not start, in its own words: every worker binary wherever it was
    // found (with an SP1 worker's server) and the witness binaries, held to the rule at run time
    // (`discovery::worker_refusal`).
    let mut refused = std::collections::BTreeSet::new();
    for program in paths.iter().filter(|p| {
        p.is_file()
            && p.file_name()
                .and_then(|n| n.to_str())
                .map(str::to_ascii_lowercase)
                .is_some_and(|n| n.starts_with("zkminer-") && n.ends_with(".exe"))
            && **p != exe
    }) {
        if let Some(why) = zkminer_prover::discovery::worker_refusal(program) {
            if refused.insert(program.clone()) {
                report.say(
                    Level::Fail,
                    "who can replace the miner",
                    format!("not running {}: {why}", program.display()),
                );
            }
        }
    }
    // Once each, and only what is there: a missing file is said elsewhere.
    let checked = account::replace_report(&paths, &own);
    let service = !services.is_empty() || account::is_service_logon().unwrap_or(false);
    let services: Vec<(String, PathBuf, bool, bool)> = services
        .into_iter()
        .map(|s| {
            (
                s.name,
                s.image,
                s.unquoted_with_spaces,
                s.required_privileges.is_some(),
            )
        })
        .collect();
    for (level, detail) in replaceable_findings(&checked, service, &services) {
        report.say(level, "who can replace the miner", detail);
    }
}

/// Linux: [`super::run::file_access::key_file_findings`], with the installed unit's environment
/// files (`systemctl show`, off the runtime).
#[cfg(target_os = "linux")]
async fn linux_key_file_findings(wallet: &zkminer_config::config::WalletConfig) -> Vec<String> {
    let wallet = wallet.clone();
    tokio::task::spawn_blocking(move || {
        use super::run::file_access as access;
        access::key_file_findings(&wallet, access::installed_service().as_deref())
    })
    .await
    .unwrap_or_default()
}

/// Linux: who can replace what the miner runs (review r6 LS3, `run::file_access`): the Windows
/// check's counterpart. Each finding fails where the miner runs as the installed unit, as a Windows
/// service's do; run by hand, it warns.
#[cfg(target_os = "linux")]
fn linux_replaceable_checks(report: &mut Report, config: &ZkMinerConfig, config_file: &Path) {
    use super::run::file_access as access;
    let service = access::installed_service();
    let targets = access::replace_targets(config, config_file, service.as_deref());
    let problems = access::replace_problems(&targets);
    let level = if service.is_some() || std::env::var_os("INVOCATION_ID").is_some() {
        Level::Fail
    } else {
        Level::Warn
    };
    if problems.is_empty() {
        report.say(
            Level::Pass,
            "who can replace the miner",
            "only root and this user can write the miner, its workers, its configuration and \
             ~/.sp1/bin, and the directories above them",
        );
    }
    for (path, why) in problems {
        report.say(
            level,
            "who can replace the miner",
            format!(
                "{} {why}: another user could replace it and run code as the miner's account, its \
                 key included. Make it root's or this user's, writable by its owner only (`chmod \
                 go-w`)",
                path.display()
            ),
        );
    }
    // A secret of the miner where a worker's confinement lets it read (`run::file_access`).
    let within = access::worker_reach_findings(config, service.as_deref());
    if within.is_empty() {
        report.say(
            Level::Pass,
            "secrets and the workers",
            "the key's files, the config and the broker's keys lie outside what a worker that ran \
             a guest could read",
        );
    }
    for finding in within {
        report.say(Level::Fail, "secrets and the workers", finding);
    }
}

/// Whether a zkminer holds this home's instance lock (a miner, a benchmark, a stake prompt), read by
/// trying it: `None` when the lock file cannot be opened to tell. (Taking the lock to probe it holds
/// it for an instant: a miner started in that instant would be told another one is running.)
fn miner_running() -> Option<bool> {
    let lock = super::run::zkminer_home().join("miner.lock");
    match std::fs::OpenOptions::new().write(true).open(&lock) {
        Ok(f) => match f.try_lock() {
            Ok(()) => Some(false),
            Err(std::fs::TryLockError::WouldBlock) => Some(true),
            Err(std::fs::TryLockError::Error(_)) => None,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn host_checks(report: &mut Report, config: &ZkMinerConfig) {
    report.section("This host");
    let home = super::run::zkminer_home();
    // Read-only probes: whether a miner holds the instance lock, what it left in the journal.
    // (Taking the lock to probe it holds it for an instant: a miner started in that instant would
    // be told another one is running.)
    let lock = home.join("miner.lock");
    let running = miner_running();
    report.say(
        Level::Info,
        "miner",
        match running {
            Some(true) => {
                "a zkminer is running under this home (miner, benchmark, or a stake prompt)".into()
            }
            Some(false) => "none running under this home".to_string(),
            None => format!("unknown: cannot open {} to check", lock.display()),
        },
    );
    let running = running.unwrap_or(false);
    #[cfg(target_os = "linux")]
    {
        let (level, detail) = root_verdict(super::run::privilege::root_run_here());
        report.say(level, "user", detail);
        let (level, detail) = worker_memory_verdict();
        report.say(level, "worker memory", detail);
    }
    #[cfg(windows)]
    {
        use zkminer_prover::windows_sandbox as sandbox;
        let (level, detail) = match sandbox::account_risk() {
            Ok(risk) => account_finding(risk, sandbox::privileged_account_allowed()),
            // `run` refuses to start then (unless overridden): it fails closed.
            Err(e) => (
                Level::Fail,
                format!(
                    "could not be read from this process's token ({e}): `zkminer run` refuses to \
                     start unless {}=1",
                    sandbox::ALLOW_PRIVILEGED_ACCOUNT_ENV
                ),
            ),
        };
        report.say(level, "account", detail);
        let (level, detail) = match zkminer_prover::windows_account::this_process_privileges() {
            Ok(held) => privilege_finding(
                &held,
                zkminer_prover::windows_account::strip_check().map_err(|e| e.to_string()),
            ),
            Err(e) => (
                Level::Warn,
                format!("could not be read from this process's token ({e})"),
            ),
        };
        report.say(level, "privileges", detail);
        let on = sandbox::low_il_workers();
        let tampered = if on {
            sandbox::low_dirs_tampered()
        } else {
            Vec::new()
        };
        for (level, detail) in
            low_il_findings(on, sandbox::low_il_workers_misset().as_deref(), &tampered)
        {
            report.say(level, "Low-integrity workers", detail);
        }
        // The console host of this terminal, which `run` started here labels closed to them (a
        // service's is not this one: its miner pages CONSOLE-HOST-UNPROTECTED itself).
        if on {
            let (level, detail) = console_host_finding(sandbox::console_host_status());
            report.say(level, "console host", detail);
        }
        // The folders the operator names for the workers to write, judged as `zkminer run` judges
        // them at its start (which, with locks on record, then proves none of that backend's).
        for refused in super::run::worker_folders::refusals(config) {
            report.say(Level::Fail, "worker folders", refused.why);
        }
        // Witness jobs: no cgroups to delegate on Windows; the sandbox the miner requires before it
        // serves them is the AppContainer one, checked as the miner checks it.
        let (level, detail) = witness_sandbox_verdict(config);
        report.say(level, "witness sandbox", detail);
        use zkminer_prover_protocol::windows_program as program;
        let findings = windows_paths_findings(
            program::ansi_code_page(),
            program::long_paths_on(),
            super::windows_service::reg_dword(
                r"SYSTEM\CurrentControlSet\Control\FileSystem",
                "LongPathsEnabled",
            ),
            &dirs::home_dir().unwrap_or_default(),
        );
        for ((level, detail), what) in findings.into_iter().zip(["code page", "long paths"]) {
            report.say(level, what, detail);
        }
    }
    if super::run::stop_request_path().exists() {
        report.say(
            Level::Warn,
            "stop request",
            format!(
                "{} is waiting: a miner still starting up acts on it, the next start removes it \
                 unread, and `rm` withdraws it",
                super::run::stop_request_path().display()
            ),
        );
    }
    // Read where a held-locks-only miner writes it when the journal cannot be used; one that
    // cannot be read is said, never taken for none.
    let held = crate::journal::JobJournal::report();
    if let Some(caveat) = held.caveat() {
        report.say(Level::Fail, "journal", caveat);
    }
    // Only locks a start can still finish or release: a breadcrumb past its cutoff is kept until a
    // keeper slashes it, and nothing the operator does changes it. (An entry this build cannot
    // read counts, its cutoff unknown.)
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let live = held.live(now);
    if !live.is_empty() {
        report.say(
            if running { Level::Info } else { Level::Warn },
            "locks",
            format!(
                "{} recorded in the job journal{}",
                live.len(),
                if running {
                    String::new()
                } else {
                    format!(
                        " — start the miner {} so it finishes or releases them",
                        super::run::start_by(live.iter().copied())
                            .map(|t| format!("by {t}"))
                            .unwrap_or_else(|| "soon".into())
                    )
                }
            ),
        );
    }

    // Disk: the first proof downloads the zkVMs' artifacts.
    let user_home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    let fetched = |dir: &str| user_home.join(dir).is_dir();
    // A Mac proves risc0 only (Metal): nothing is fetched into ~/.sp1 there.
    let missing: Vec<&str> = [".risc0", ".sp1"]
        .into_iter()
        .filter(|d| !(cfg!(target_os = "macos") && *d == ".sp1"))
        .filter(|d| !fetched(d))
        .collect();
    match free_bytes(&user_home) {
        // A warning: a host that proves only one zkVM downloads less.
        Some(free) if !missing.is_empty() && free < FIRST_RUN_DOWNLOAD_BYTES => report.say(
            Level::Warn,
            "disk",
            format!(
                "{:.1} GiB free in {}; the first run downloads {FIRST_RUN_DOWNLOAD_TEXT} into {}",
                free as f64 / GIB,
                user_home.display(),
                missing.join(" and ")
            ),
        ),
        Some(free) => report.say(
            Level::Pass,
            "disk",
            format!(
                "{:.1} GiB free in {}{}",
                free as f64 / GIB,
                user_home.display(),
                if missing.is_empty() {
                    String::new()
                } else {
                    format!(
                        " (the first run downloads {FIRST_RUN_DOWNLOAD_TEXT} into {})",
                        missing.join(" and ")
                    )
                }
            ),
        ),
        None => report.say(Level::Info, "disk", "free space unreadable"),
    }

    // Card by card, as `zkminer run` would start them (nothing is started here).
    let explicit = config
        .prover
        .worker_binaries
        .iter()
        .map(|(k, v)| (k.clone(), PathBuf::from(v)))
        .collect();
    let search: Vec<PathBuf> = config
        .prover
        .worker_search_paths
        .iter()
        .map(PathBuf::from)
        .collect();
    let selection = zkminer_prover::discovery::DeviceSelection::from_config(&config.prover);
    let (survey, selection_warnings) =
        zkminer_prover::dispatcher::check_selected_workers(&explicit, &search, &selection);
    for warning in &selection_warnings {
        report.say(Level::Warn, "devices", warning);
    }
    let sizes: super::capability::Risc0Sizes = config
        .prover
        .risc0_job_po2
        .iter()
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    let suite = zkminer_prover::benchmark::load_cached_benchmark();
    let mut rows = super::capability::rows(
        &survey,
        &super::run::served_backends(),
        &sizes,
        suite.as_ref(),
        &selection,
    );
    // The Settings toggles `zkminer run` applies at every start (headless too).
    let toggles_path = zkminer_config::devices::DeviceToggles::default_path();
    match zkminer_config::devices::DeviceToggles::load(&toggles_path) {
        Ok(Some(t)) => mark_turned_off(&mut rows, &t, &toggles_path),
        Ok(None) => {}
        Err(e) => report.say(
            Level::Warn,
            "devices",
            format!("{e:#}: `zkminer run` ignores it, and turns every device and backend on"),
        ),
    }
    for row in &rows {
        let (level, word, why) = match &row.verdict {
            super::capability::Verdict::Ready(w) => (Level::Pass, "proves", w),
            super::capability::Verdict::Risky(w) => (Level::Warn, "proves, at a risk", w),
            super::capability::Verdict::Idle(w) => (Level::Warn, "idle", w),
            super::capability::Verdict::Missing(w) => (Level::Warn, "not available", w),
            super::capability::Verdict::Excluded(w) => (Level::Info, "excluded", w),
        };
        let what = format!("{} · {}", row.card, row.zkvm);
        if why.is_empty() {
            report.say(level, &what, word);
        } else {
            report.say(level, &what, format!("{word} — {why}"));
        }
    }
    if !super::capability::anything_proves(&rows) {
        report.say(
            Level::Fail,
            "proving",
            "nothing on this host can prove a job the miner claims, so it will claim none",
        );
    }
    #[cfg(windows)]
    if survey.gpus.iter().any(|g| g.gpu_tag == "cuda") {
        sysmem_fallback_check(report);
    }
    #[cfg(windows)]
    if let Some(figures) = zkminer_prover::memory::commit_figures() {
        let learned = zkminer_prover::host_peaks::load(&zkminer_prover::host_peaks::default_path());
        let ram = zkminer_prover::memory::mem_total_bytes().unwrap_or(0);
        commit_check(report, figures, ram, |backend| {
            learned
                .values()
                .filter(|c| c.card.split('@').next() == Some(backend))
                .flat_map(|c| c.commit.values().copied())
                .max()
        });
        ram_check(report, ram, |backend| {
            learned
                .values()
                .filter(|c| c.card.split('@').next() == Some(backend))
                .flat_map(|c| c.ram.values().copied())
                .min()
        });
    }
    sp1_shard_caps_check(report, zkminer_prover::sp1_shard_caps::default_path());
    report.say(
        Level::Info,
        "workers",
        "found and matched to the cards above; whether each one's build matches this miner is \
         checked when the miner starts it (rebuild or reinstall them all together)",
    );
    if suite.is_none() {
        report.say(
            Level::Info,
            "benchmark",
            "no saved benchmark for this hardware: `zkminer run` measures the cards first (or run \
             `zkminer benchmark --calibrate` beforehand; a plain `zkminer benchmark` saves \
             nothing)",
        );
    }
    let supported = zkminer_chain::programs::near_hop_supported();
    let can_probe = supported.is_ok();
    if let Some((level, detail)) = near_hop_finding(config.dev.private_network, supported) {
        report.say(level, "network guard", detail);
    }
    // Public mode, and the check can run here: what it finds on this host's real paths (an
    // `[egress]` the miner would refuse is the config's own finding).
    if can_probe && !config.dev.private_network {
        if let Ok(options) = config.egress_facts_options() {
            near_hop_path_checks(
                report,
                options.near_hop_limit,
                &config.chain.rpc_url,
                options.discover_public_addresses,
            );
        }
    }
}

/// Mark the `rows` whose worker proves only on pairs `toggles` (read from `path`, the Settings
/// screen's `devices.toml`) turns off: the miner claims nothing for them, so they do not prove.
fn mark_turned_off(
    rows: &mut [super::capability::Row],
    toggles: &zkminer_config::devices::DeviceToggles,
    path: &Path,
) {
    use super::capability::Verdict;
    for row in rows.iter_mut() {
        let off = !row.pairs.is_empty() && row.pairs.iter().any(|(d, b)| toggles.turns_off(d, b));
        if off && !matches!(row.verdict, Verdict::Missing(_) | Verdict::Excluded(_)) {
            row.verdict = Verdict::Idle(format!(
                "turned off in {} (the dashboard's Settings): the miner claims nothing for it; \
                 turn it on in Settings, or delete the file to turn everything back on",
                path.display()
            ));
        }
    }
}

/// Whether the network guard's near-hop check can work here (public mode only: developer mode
/// does not run it). Where it cannot, every requester connection is refused: ELF, IPFS and
/// Arweave downloads and `artifact publish`.
fn near_hop_finding(
    private_network: bool,
    supported: Result<(), String>,
) -> Option<(Level, String)> {
    match supported {
        Ok(()) => None,
        Err(_) if private_network => None,
        // A reason that already says what is refused: not twice.
        Err(why) if why.contains("refuses every requester connection") => Some((Level::Warn, why)),
        Err(why) => Some((
            Level::Warn,
            format!(
                "public mode refuses every requester connection on this host (ELF, IPFS and \
                 Arweave downloads, artifact publish): {why}"
            ),
        )),
    }
}

/// One destination the near-hop path check asks about: its address, and whether it is one of the
/// two best-known public resolvers (Cloudflare's, Google's), which filtered networks single out (a
/// firewall that resets connections to them reads as near).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathTarget {
    addr: std::net::SocketAddr,
    resolver: bool,
}

impl PathTarget {
    /// How a finding names it.
    fn name(&self) -> String {
        if self.resolver {
            self.addr.ip().to_string()
        } else {
            format!("{} (the [chain] rpc_url endpoint)", self.addr.ip())
        }
    }
}

/// The well-known resolvers on port 443 per family (IPv4, IPv6), asked only while `[egress]
/// discover_public_addresses` is on: the miner then contacts Cloudflare anyway (the
/// public-address reflector).
const PUBLIC_RESOLVERS: [[&str; 2]; 2] = [
    ["1.1.1.1:443", "8.8.8.8:443"],
    ["[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"],
];

/// The public addresses of `[chain] rpc_url`'s host, as the system resolver gives them (the RPC
/// client's own lookup; a local or private node gives none). Blocking.
fn rpc_targets(rpc_url: &str) -> Vec<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let Ok(url) = zkminer_netguard::Url::parse(rpc_url) else {
        return Vec::new();
    };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Vec::new();
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (host, port)
        .to_socket_addrs()
        .map(|a| a.filter(|a| zkminer_netguard::is_global(a.ip())).collect())
        .unwrap_or_default()
}

/// The destinations asked about, per family (IPv4, IPv6), in order: the RPC endpoint's first
/// public address of the family (`rpc`), then the well-known resolvers when `third_parties`.
fn path_targets(rpc: &[std::net::SocketAddr], third_parties: bool) -> [Vec<PathTarget>; 2] {
    [false, true].map(|v6| {
        let mut v: Vec<PathTarget> = rpc
            .iter()
            .find(|a| a.is_ipv6() == v6)
            .map(|&addr| PathTarget {
                addr,
                resolver: false,
            })
            .into_iter()
            .collect();
        if third_parties {
            v.extend(
                PUBLIC_RESOLVERS[usize::from(v6)]
                    .iter()
                    .map(|a| PathTarget {
                        addr: a.parse().expect("a fixed address"),
                        resolver: true,
                    }),
            );
        }
        v
    })
}

/// The network guard's near-hop decision, as it runs before every requester connection, on this
/// host's real path, per family it routes ([`path_targets`]: the RPC endpoint first, the
/// well-known resolvers only with `third_parties`), asking a second destination only when the
/// first looks near, and what it means ([`near_hop_path_finding`]): that the platform can run the
/// probes says nothing of what they find (a virtual machine's NAT adapter answers every one).
/// Blocking: a few seconds, both families at once.
fn near_hop_path_checks(report: &mut Report, hops: u8, rpc_url: &str, third_parties: bool) {
    use zkminer_netguard::nearhop::{decide, TtlProbe, Verdict};
    let targets = path_targets(&rpc_targets(rpc_url), third_parties);
    let found: Vec<(String, (Level, String))> = std::thread::scope(|s| {
        let runs: Vec<_> = targets
            .iter()
            .zip(["IPv4", "IPv6"])
            .map(|(targets, family)| {
                s.spawn(move || {
                    let what = format!("near-hop path ({family})");
                    let Some(&first) = targets.first() else {
                        return Some((
                            what,
                            (
                                Level::Info,
                                format!(
                                    "not asked: [egress] discover_public_addresses is off, so \
                                     doctor sends no probe to a third party, and the [chain] \
                                     rpc_url endpoint has no public {family} address to ask \
                                     instead"
                                ),
                            ),
                        ));
                    };
                    if !routed(first.addr) {
                        return None;
                    }
                    let verdict = decide(&TtlProbe, first.addr, hops);
                    let second = targets.get(1).copied();
                    let then = match (&verdict, second) {
                        (Verdict::Near(_), Some(t)) => Some(decide(&TtlProbe, t.addr, hops)),
                        _ => None,
                    };
                    let finding =
                        near_hop_path_finding(hops, first, &verdict, second, then.as_ref());
                    Some((what, finding))
                })
            })
            .collect();
        runs.into_iter()
            .filter_map(|r| r.join().ok().flatten())
            .collect()
    });
    for (what, (level, detail)) in found {
        report.say(level, &what, detail);
    }
}

/// Whether this host routes `addr`'s family toward it: a UDP socket connected to it (nothing is
/// sent).
fn routed(addr: std::net::SocketAddr) -> bool {
    let any: std::net::SocketAddr = if addr.is_ipv6() {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    };
    std::net::UdpSocket::bind(any)
        .and_then(|s| s.connect(addr))
        .is_ok()
}

/// What the near-hop decision found on the path to `first` (`verdict`), and to `second` (`then`,
/// asked only when `first` looked near), for the operator. Two unlike destinations both near (the
/// RPC endpoint and a resolver) is what a NAT that re-creates each connection from the host gives
/// (a desktop hypervisor's NAT adapter, a proxy VPN): every requester connection is then refused,
/// at any `near_hop_limit`. Two well-known resolvers alone can also be a firewall singling them out,
/// so that is said as a possibility. A path whose routers send no "time exceeded" refuses every
/// destination too. Pure.
fn near_hop_path_finding(
    hops: u8,
    first: PathTarget,
    verdict: &zkminer_netguard::nearhop::Verdict,
    second: Option<PathTarget>,
    then: Option<&zkminer_netguard::nearhop::Verdict>,
) -> (Level, String) {
    use zkminer_netguard::nearhop::{only_silence, Verdict};
    let a = first.name();
    const VM_NAT: &str = "a virtual machine whose network adapter is in NAT mode (VirtualBox, \
                          VMware Workstation or Fusion, Parallels Desktop), a proxy VPN, a \
                          transparent proxy";
    const REMEDY: &str = "give the virtual machine a bridged network adapter, or run the miner on \
                          the host itself; no setting helps (a higher [egress] near_hop_limit \
                          refuses more, not less)";
    match (verdict, second, then) {
        (Verdict::Far(e), _, _) => (
            Level::Pass,
            format!(
                "{a} is farther than {hops} hops (a router at hop {} said a probe ran out of \
                 hops): requester connections pass the near-hop check on this path",
                e.ttl
            ),
        ),
        (Verdict::Near(how), Some(b), Some(Verdict::Near(_)))
            if !(first.resolver && b.resolver) =>
        {
            (
                Level::Warn,
                format!(
                    "every requester connection will be refused as near (ELF, IPFS and Arweave \
                 downloads, artifact publish), so the miner claims no job whose ELF it must \
                 download: {a} and {} both answered a probe limited to {hops} hops ({how}). Every \
                 destination looks that near behind a NAT that re-creates each connection from \
                 the host: {VM_NAT}. To fix it, {REMEDY}",
                    b.name()
                ),
            )
        }
        (Verdict::Near(how), Some(b), Some(Verdict::Near(_))) => (
            Level::Warn,
            format!(
                "{a} and {} both answered a probe limited to {hops} hops ({how}). That may be a \
                 NAT that re-creates each connection from the host ({VM_NAT}), and then every \
                 requester connection is refused; or a firewall that resets connections to these \
                 two well-known resolvers alone, and then other destinations are judged one by \
                 one. If it is the first, {REMEDY}",
                b.name()
            ),
        ),
        (Verdict::Near(how), Some(b), _) => (
            Level::Warn,
            format!(
                "{a} answered a probe limited to {hops} hops ({how}), and {} did not: something \
                 on this network answers for {a}, and requester connections to it are refused; \
                 other destinations are judged one by one",
                b.name()
            ),
        ),
        (Verdict::Near(how), None, _) => (
            Level::Warn,
            format!(
                "{a} answered a probe limited to {hops} hops ({how}). If every destination does \
                 ({VM_NAT}), every requester connection is refused; with [egress] \
                 discover_public_addresses off doctor asks no third party to tell. If so, {REMEDY}"
            ),
        ),
        (Verdict::NoEvidence(why), _, _) if only_silence(why) => (
            Level::Warn,
            format!(
                "no router past {hops} hops on the path to {a} said a probe ran out of hops (an \
                 ICMP \"time exceeded\"), and silence is not taken as far: where that is so \
                 every time, every requester connection is refused (paths whose routers send \
                 none, as cloud servers such as EC2 have, are not supported for now). Run doctor \
                 again to tell a rate-limited router from one that never answers"
            ),
        ),
        (Verdict::NoEvidence(why) | Verdict::Failed(why), _, _) => (
            Level::Warn,
            format!(
                "the near-hop check could not tell how near {a} is ({why}): requester \
                 connections whose path looks the same are refused"
            ),
        ),
    }
}

/// Windows: the services that run this miner, as a service logon will find them (review 6 OJ-1):
/// their account's password; and whether NSSM stops when the miner does and waits for a drain
/// (OJ-2). See `windows_service`.
#[cfg(windows)]
fn service_checks(report: &mut Report) {
    use super::windows_service as service;
    let mut findings = service::service_password_findings();
    findings.extend(service::service_nssm_findings());
    findings.extend(service::service_logon_right_findings());
    if findings.is_empty() {
        return;
    }
    report.section("Windows service");
    for (finding, what, text) in findings {
        let level = match finding {
            service::Finding::Pass => Level::Pass,
            service::Finding::Info => Level::Info,
            service::Finding::Warn => Level::Warn,
            service::Finding::Fail => Level::Fail,
        };
        report.say(level, &what, text);
    }
}

/// Linux: what running as this user means for the workers (review r4 LD2). Root on a bare host is
/// a warning: the workers drop every capability, but as uid 0 they can still read root's files
/// (`run::privilege`).
#[cfg(target_os = "linux")]
fn root_verdict(run: super::run::privilege::RootRun) -> (Level, String) {
    use super::run::privilege::RootRun;
    match run {
        RootRun::NotRoot => (Level::Pass, "not root".to_string()),
        RootRun::Container => (
            Level::Info,
            "root in a container: the workers drop every capability; `--user` or `--cap-drop=ALL \
             --security-opt no-new-privileges` narrows it further"
                .to_string(),
        ),
        RootRun::BareHost => (
            Level::Warn,
            "root on this host: the workers drop every capability, but as uid 0 they could still \
             read root's files (/etc/shadow, SSH host keys, a service's environment file) after an \
             executor escape. Run the miner as an unprivileged user in the render and video groups \
             (contrib/zkminer.service); only the dashboard's GPU tuning needs root"
                .to_string(),
        ),
    }
}

/// Windows: the witness sandbox self-test (`zkminer_witness_host::sandbox_check`: the probe in the
/// builder runner's, the execute worker's and the broker's AppContainer and job object, refused
/// `config`'s secret files), which the miner requires before it serves witness jobs, in place of
/// Linux's cgroup delegation. A failure fails only when `[witness] enabled` asks for serving.
#[cfg(windows)]
fn witness_sandbox_verdict(config: &ZkMinerConfig) -> (Level, String) {
    use zkminer_witness_host::{paths, sandbox_check};
    let enabled = config.witness.enabled;
    let failed = if enabled { Level::Fail } else { Level::Warn };
    // Nothing to test: only a problem when witness jobs are to be served.
    let absent = if enabled { Level::Fail } else { Level::Info };
    let probe = match paths::binary(None, paths::PROBE_BINARY) {
        Ok(p) if p.is_file() => p,
        Ok(p) => {
            return (
                absent,
                format!(
                    "{} is missing (it ships beside zkminer): the self-test cannot run",
                    p.display()
                ),
            )
        }
        Err(e) => return (absent, format!("locating the probe: {e}")),
    };
    let secrets = sandbox_check::secrets_of(config, None);
    // With Low-integrity workers `zkminer run` gives the broker's files an access list of their own
    // before its self-test (`windows_sandbox::protect_broker_files`), which no other sandbox can
    // read: one that a sandbox reads now is not a reason to fail here.
    let run_locks = zkminer_prover::windows_sandbox::low_il_workers();
    let broker_file = |c: &zkminer_witness_winsandbox::Check| {
        run_locks
            && c.name == "secret_unreadable"
            && secrets
                .broker
                .iter()
                .any(|f| c.observed.starts_with(&format!("{}: ", f.display())))
    };
    match sandbox_check::self_test_excusing(&probe, &secrets, broker_file) {
        Ok((p, locked_by_run)) => (
            if locked_by_run.is_empty() {
                Level::Pass
            } else {
                Level::Warn
            },
            format!(
                "AppContainer self-test passed ({} checks in {} roles: no network, no user file nor \
                 secret of the miner's, no child process, the memory cap){}{}",
                p.checks,
                p.roles,
                if locked_by_run.is_empty() {
                    String::new()
                } else {
                    let files: Vec<&str> = locked_by_run
                        .iter()
                        .filter_map(|o| o.split_once(": ").map(|x| x.0))
                        .collect();
                    format!(
                        "; a sandbox can read {} now, and zkminer run will lock it down (it gives \
                         the broker's files an access list of their own before it serves)",
                        files.join(", ")
                    )
                },
                if enabled { "" } else { "; [witness] enabled is off" }
            ),
        ),
        Err(e) => (
            failed,
            format!(
                "AppContainer self-test failed: {e}{}",
                if enabled {
                    ": the miner serves no witness job"
                } else {
                    ""
                }
            ),
        ),
    }
}

/// Windows: how this process takes paths, from its code page (`code_page`, 65001 for UTF-8), whether
/// long paths are on in it (`long_paths`, `None` before Windows 10 version 1607), the
/// `LongPathsEnabled` policy (`policy`, `None` when unset) and the profile directory (`profile`).
/// Every program of the miner asks for UTF-8 and long paths in its manifest
/// (`zkminer_prover_protocol::windows_manifest`); Windows grants the first from version 1903, and
/// the second only where the policy is on.
#[cfg(any(windows, test))]
fn windows_paths_findings(
    code_page: u32,
    long_paths: Option<bool>,
    policy: Option<u32>,
    profile: &Path,
) -> Vec<(Level, String)> {
    use zkminer_prover_protocol::windows_program::UTF8_CODE_PAGE;
    let ascii = profile.as_os_str().as_encoded_bytes().is_ascii();
    let code_page = match (code_page == UTF8_CODE_PAGE, ascii) {
        (true, _) => (
            Level::Pass,
            "UTF-8: the GPU runtimes and the zkVMs' native code read every path as it is written"
                .to_string(),
        ),
        (false, true) => (
            Level::Info,
            format!(
                "{code_page}, not UTF-8 (this Windows predates version 1903, which honours the \
                 miner's request for UTF-8): fine while the paths the miner uses are ASCII, as \
                 the profile {} is",
                profile.display()
            ),
        ),
        (false, false) => (
            Level::Warn,
            format!(
                "{code_page}, not UTF-8 (this Windows predates version 1903, which honours the \
                 miner's request for UTF-8), and the profile {} has letters outside ASCII: the \
                 RISC Zero Groth16 prover cannot open its files there, so risc0 declines its \
                 warm-up and claims nothing. Update Windows, or run the miner under an account \
                 whose profile path is ASCII",
                profile.display()
            ),
        ),
    };
    let turn_on = "an administrator turns it on with the DWORD LongPathsEnabled = 1 under \
                   HKLM\\SYSTEM\\CurrentControlSet\\Control\\FileSystem (then restart Windows)";
    let long = match (long_paths, policy) {
        (Some(true), _) => (
            Level::Pass,
            "on (LongPathsEnabled = 1): configured paths of 260 characters or more work"
                .to_string(),
        ),
        (Some(false), Some(1)) => (
            Level::Warn,
            "LongPathsEnabled is 1 but this zkminer is not long-path aware: its manifest is \
             missing, so it was not built from this release's sources; reinstall it"
                .to_string(),
        ),
        (Some(false), _) => (
            Level::Info,
            format!(
                "off (Windows' LongPathsEnabled policy is not 1): a configured path of 260 \
                 characters or more (a [retention] segment_dir, a store root) fails in the \
                 miner's own Windows calls; keep them shorter, or {turn_on}"
            ),
        ),
        (None, _) => (
            Level::Info,
            "not available (Windows before version 1607): keep configured paths under 260 \
             characters"
                .to_string(),
        ),
    };
    vec![code_page, long]
}

/// The systemd unit the miner is documented to run as (`contrib/zkminer.service`).
#[cfg(target_os = "linux")]
const SERVICE: &str = "zkminer.service";

/// Linux: whether workers get a memory ceiling and a cgroup of their own (review r4 LD1). When
/// [`SERVICE`] is installed, its settings answer (doctor itself runs from a shell, not in it): it
/// needs `Delegate=` with `cpu memory pids`, and `OOMPolicy=continue`, or a worker's OOM kill stops
/// the whole miner. Otherwise, as run from here: a delegated cgroup, else the user's systemd
/// manager, which caps each worker in a scope of its own.
#[cfg(target_os = "linux")]
fn worker_memory_verdict() -> (Level, String) {
    let mut cmd = std::process::Command::new("systemctl");
    cmd.args([
        "show",
        "--property=LoadState,Delegate,DelegateControllers,OOMPolicy",
        "--",
        SERVICE,
    ])
    .stdin(std::process::Stdio::null());
    let (outcome, props) = zkminer_prover_protocol::proc::output_with_timeout_capturing_stdout(
        &mut cmd,
        Duration::from_secs(5),
        16 * 1024,
    );
    let ran = matches!(
        outcome,
        zkminer_prover_protocol::proc::Outcome::Ran { success: true, .. }
    );
    if ran && unit_property(&props, "LoadState") == Some("loaded") {
        return unit_verdict(SERVICE, &props);
    }
    match zkminer_witness_sandbox::delegation_status() {
        Ok(dir) => (
            Level::Pass,
            format!(
                "this cgroup is delegated ({}): each worker gets a cgroup of its own, with a \
                 memory ceiling",
                dir.display()
            ),
        ),
        Err(why) if zkminer_prover::containment::user_bus_reachable() => (
            Level::Info,
            format!(
                "not in a delegated cgroup ({why}); run from here, each worker is capped in a \
                 scope of your systemd user manager"
            ),
        ),
        Err(why) => (
            Level::Warn,
            format!(
                "not in a delegated cgroup ({why}), and no systemd user manager: run from here, \
                 workers would have no memory ceiling. Run it as contrib/zkminer.service \
                 (Delegate=cpu memory pids, OOMPolicy=continue) or under `systemd-run --user \
                 --scope -p Delegate=yes`"
            ),
        ),
    }
}

/// The value of `key` in `systemctl show` output (`Key=Value` lines).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unit_property<'a>(props: &'a str, key: &str) -> Option<&'a str> {
    props
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
        .map(str::trim)
}

/// What a loaded unit's `Delegate`, `DelegateControllers` and `OOMPolicy` mean for its workers.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn unit_verdict(unit: &str, props: &str) -> (Level, String) {
    let mut problems = Vec::new();
    if unit_property(props, "Delegate") != Some("yes") {
        problems.push(
            "no Delegate=, so workers get no memory ceiling and no cgroup of their own".to_string(),
        );
    } else if let Some(given) =
        unit_property(props, "DelegateControllers").filter(|c| !c.is_empty())
    {
        let missing: Vec<&str> = ["cpu", "memory", "pids"]
            .into_iter()
            .filter(|c| !given.split_whitespace().any(|g| g == *c))
            .collect();
        if !missing.is_empty() {
            problems.push(format!(
                "Delegate= leaves out {}, without which the miner uses no delegation",
                missing.join(" ")
            ));
        }
    }
    // systemd before 243 has neither the property nor the stop.
    if unit_property(props, "OOMPolicy") == Some("stop") {
        problems.push(
            "OOMPolicy=stop, so a worker's OOM kill stops the whole miner (a drain, then a \
             restart)"
                .to_string(),
        );
    }
    if problems.is_empty() {
        (
            Level::Pass,
            format!(
                "{unit} delegates its cgroup (each worker gets one of its own, with a memory \
                 ceiling) and keeps running when one is OOM-killed"
            ),
        )
    } else {
        (
            Level::Warn,
            format!(
                "{unit}: {}. Add Delegate=cpu memory pids and OOMPolicy=continue to it \
                 (contrib/zkminer.service has both), then `systemctl daemon-reload` and restart it",
                problems.join("; ")
            ),
        )
    }
}

/// Windows: whether this host can commit what a proof of each zkVM commits (`memory::CommitFigures`):
/// the most its proofs here took (`learned`, raw, with an eighth added as the miner charges it), else
/// the default. `run` claims none of that zkVM's jobs on a host that cannot (`PAGE:
/// HOST-COMMIT-TOO-SMALL`); this says so before it starts, with the page file that would do, sized
/// beside what the PC commits now and its `ram`: on a ~100 GB commit limit an SP1 proof (63 GB at
/// once on a 5090) fits only with most of it free, so the page file decides.
#[cfg_attr(not(windows), allow(dead_code))]
fn commit_check(
    report: &mut Report,
    figures: zkminer_prover::memory::CommitFigures,
    ram: u64,
    learned: impl Fn(&str) -> Option<u64>,
) {
    const GIB: f64 = (1u64 << 30) as f64;
    let gib = |b: u64| b as f64 / GIB;
    let reserve = zkminer_prover::memory::DEFAULT_HOST_RESERVE_BYTES;
    report.say(
        Level::Info,
        "commit",
        format!(
            "limit {:.0} GiB now, at most {:.0} GiB as the page files grow; {:.0} GiB free now",
            gib(figures.limit),
            gib(figures.total),
            gib(figures.free_now),
        ),
    );
    for (backend, name) in [("sp1", "SP1"), ("risc0", "RISC Zero")] {
        let need = learned(backend)
            .map(|peak| peak / 8 * 9)
            .unwrap_or_else(|| zkminer_prover::memory::unmeasured_commit_for(backend));
        if zkminer_prover::memory::commit_never_admitted(need, figures.total) {
            let page_file = zkminer_prover::memory::page_file_to_hold(
                need,
                figures.limit.saturating_sub(figures.free_now),
                ram,
            );
            report.say(
                Level::Warn,
                "commit",
                format!(
                    "a {name} proof commits about {:.0} GiB, more than this host can ever \
                     commit ({:.0} GiB with {:.0} GiB kept for Windows): `zkminer run` claims none \
                     of its jobs here. A page file of at least {:.0} GB lets it run beside what \
                     this PC commits now (System Properties -> Advanced -> Performance -> Virtual \
                     memory)",
                    gib(need),
                    gib(figures.total),
                    gib(reserve),
                    (page_file as f64 / 1e9).ceil(),
                ),
            );
        } else if need.saturating_add(reserve) > figures.available {
            report.say(
                Level::Info,
                "commit",
                format!(
                    "a {name} proof commits about {:.0} GiB, more than is free now ({:.0} GiB \
                     with page-file growth): its jobs wait until programs give memory back",
                    gib(need),
                    gib(figures.available),
                ),
            );
        }
    }
}

/// Windows: whether this PC can give one proof of each zkVM the RAM it takes (`learned`: the least
/// any card's proofs here took, raw, else the default): `run` claims none of a zkVM's jobs whose
/// proofs take more than three quarters of RAM less 3 GiB (`memory::ram_never_admitted`), as on
/// Windows nothing would stop such a proof and the PC would page instead.
#[cfg_attr(not(windows), allow(dead_code))]
fn ram_check(report: &mut Report, ram: u64, learned: impl Fn(&str) -> Option<u64>) {
    const GIB: f64 = (1u64 << 30) as f64;
    let gib = |b: u64| b as f64 / GIB;
    for (backend, name) in [("sp1", "SP1"), ("risc0", "RISC Zero")] {
        let need = learned(backend)
            .map(|peak| peak / 8 * 9)
            .unwrap_or_else(|| zkminer_prover::memory::unmeasured_peak_for(backend));
        if ram > 0 && zkminer_prover::memory::ram_never_admitted(need, ram) {
            report.say(
                Level::Warn,
                "RAM",
                format!(
                    "a {name} proof takes about {:.0} GiB of RAM, more than this {:.0} GiB PC can \
                     give one proof beside Windows ({:.0} GiB): it would page the whole PC, so \
                     `zkminer run` claims none of its jobs here. Mine another zkVM, or add RAM",
                    gib(need),
                    gib(ram),
                    gib(zkminer_prover::memory::max_admissible_budget(ram)),
                ),
            );
        }
    }
}

/// The cards whose SP1 shard size is capped because a proof there ran out of GPU memory
/// (`zkminer_prover::sp1_shard_caps`), each on a line of its own. Nothing when there are none.
fn sp1_shard_caps_check(report: &mut Report, path: std::path::PathBuf) {
    let store = match zkminer_prover::sp1_shard_caps::Store::load_checked(path.clone()) {
        Ok(store) => store,
        Err(e) => {
            report.say(
                Level::Warn,
                "SP1 shard size",
                format!("{e}: no card's cap is applied, and none is recorded until it is fixed or removed"),
            );
            return;
        }
    };
    for card in store.cards() {
        report.say(
            Level::Info,
            "SP1 shard size",
            format!(
                "{} ({}), if it is still this card, is capped at {} elements: an SP1 job ran \
                 out of GPU memory at a larger size there and proved at this one, so every run \
                 since sizes it no larger. To lift it, stop the miner and remove the card's entry \
                 from {} (or the file)",
                card.gpu_name,
                card.pci_bus_id,
                card.max_element_threshold,
                path.display(),
            ),
        );
    }
}

/// What happens, under Windows, when an SP1 proof on an NVIDIA card runs short of video memory, and
/// what NVIDIA's CUDA - Sysmem Fallback Policy changes. Measured on an RTX 4070 (driver 621.24): at
/// the default, an SP1 server that outgrew the card spilled into system memory (408 s instead of
/// 33); with "Prefer No Sysmem Fallback" it ran out at once and the proof was retried one shard
/// size smaller. Memory another program took mid-proof slowed it either way (336 s), as Windows
/// pages between the two. The setting's value is hidden from NVAPI's reads (only the driver's own
/// export shows it), so doctor states what it does rather than a value it cannot see.
#[cfg(windows)]
fn sysmem_fallback_check(report: &mut Report) {
    report.say(Level::Info, "CUDA sysmem fallback", SYSMEM_BEHAVIOUR);
}

#[cfg(windows)]
const SYSMEM_BEHAVIOUR: &str = "not readable here (the NVIDIA driver hides its CUDA - Sysmem \
     Fallback Policy). At the default, a proof that outgrows its card moves into system memory and \
     runs many times slower, which can cost a lock. The SP1 server refuses that memory itself, so \
     an SP1 proof fails at once and is retried one shard size smaller whatever the setting; for \
     RISC Zero, \"Prefer No Sysmem Fallback\" (NVIDIA Control Panel → Manage 3D settings, globally \
     or for zkminer-prove-risc0-cuda.exe) does that. Memory another program takes while a proof \
     runs is paged by Windows either way: the miner sees it, shows it on the dashboard, and runs \
     the proof again where it fits";

/// Each dangerous override set in the environment (`zkminer_config::env::DANGEROUS_OVERRIDES`), as
/// a warning naming what it turns off; one passing line when none is.
fn dangerous_overrides_check(report: &mut Report, get: impl Fn(&str) -> Option<String>) {
    let active = zkminer_config::env::active_dangerous_overrides_with(&get);
    let lifted = zkminer_config::env::active_lifted_limits_with(&get);
    if active.is_empty()
        && lifted.is_empty()
        && get(super::run::collateral::FRACTION_ENV)
            .is_none_or(|raw| super::run::collateral::parse_fraction(Some(&raw)).is_ok())
    {
        report.say(
            Level::Pass,
            "overrides",
            "no dangerous override is set and no limit is lifted (README: Dangerous overrides)",
        );
    }
    for o in active {
        report.say(
            Level::Warn,
            "override",
            format!("{} is set: {} is OFF", o.name, o.disables),
        );
    }
    let fraction_env = super::run::collateral::FRACTION_ENV;
    let fraction_refused = get(fraction_env)
        .filter(|raw| super::run::collateral::parse_fraction(Some(raw)).is_err());
    if let Some(raw) = &fraction_refused {
        report.say(
            Level::Fail,
            "override",
            super::run::collateral::refused_fraction_text(raw),
        );
    }
    for (l, value) in lifted {
        report.say(
            Level::Warn,
            "override",
            format!("{}={value:?} is set: {} is LIFTED", l.name, l.limit),
        );
    }
}

pub async fn run(config_path: Option<&Path>) -> Result<()> {
    let mut report = Report::default();
    println!("zkminer doctor — signs and sends nothing, starts no worker");
    report.section("Config");
    let config = match ZkMinerConfig::load(config_path) {
        Ok(c) => {
            let path = config_path
                .map(Path::to_path_buf)
                .unwrap_or_else(|| ZkMinerConfig::default_dir().join("config.toml"));
            // A missing file loads as defaults here, but `run`, `stake` and `status` refuse it:
            // often the wrong user or home (a service's config lives in the service account's
            // home).
            let level = if path.exists() {
                Level::Pass
            } else {
                Level::Fail
            };
            if !path.exists() {
                report.say(
                    Level::Fail,
                    "config",
                    format!(
                        "no config at {}; run `zkminer init`. Running as the right user (a \
                         service's config is in its own home)?",
                        path.display()
                    ),
                );
            }
            for issue in c.key_issues() {
                let level = if issue.retired.is_some() {
                    Level::Warn
                } else {
                    Level::Fail
                };
                let what = if issue.retired.is_some() {
                    issue.to_string()
                } else {
                    format!(
                        "{issue}: ignored, and `zkminer run` refuses the file until it is fixed"
                    )
                };
                report.say(level, "config key", what);
            }
            report.say(
                level,
                "config",
                format!(
                    "{} (chain {}, {})",
                    path.display(),
                    c.chain.chain_id,
                    match zkminer_chain::deployment::known_deployment(c.chain.chain_id) {
                        Some(_) if c.chain.chain_id == zkminer_chain::staking::TESTNET_CHAIN_ID =>
                            "Hemi testnet",
                        Some(_) => "a known deployment",
                        None => "no known deployment",
                    }
                ),
            );
            Some(c)
        }
        Err(e) => {
            // A file that does not parse: where (line, column, table, key), never the line's text,
            // which may hold a pasted key (`zkminer_config::config` says so), cleaned and with any
            // URL cut to its host as the rest.
            report.say_lines(
                Level::Fail,
                "config",
                &zkminer_chain::programs::clean_error_lines(&format!("{e:#}")),
            );
            None
        }
    };
    // Before its probes start anything: no copy of the key in what they inherit (an `env` key's
    // value is kept for the key check below).
    super::run::take_key_env(&config.clone().unwrap_or_default());
    // A witness broker key file that is one of the miner's own secrets: the broker would send it to
    // its endpoint, so the miner starts no broker (`broker_proc::check_key_files`).
    if let Some((c, broker)) = config
        .as_ref()
        .and_then(|c| c.broker.as_ref().map(|b| (c, b)))
    {
        if let Ok(keys) = zkminer_witness_host::broker_proc::broker_key_files(&broker.config) {
            if let Some(why) = zkminer_witness_host::broker_proc::miner_secret_named(&keys, c) {
                report.say(
                    Level::Fail,
                    "broker keys",
                    format!(
                        "the broker config {}: {why}; until then the miner serves no witness job",
                        broker.config.display()
                    ),
                );
            }
        }
    }
    dangerous_overrides_check(&mut report, |name| std::env::var(name).ok());
    if let Some(c) = &config {
        match c.validate_for_chain() {
            Ok(()) => chain_checks(&mut report, c).await,
            Err(e) => report.say(Level::Fail, "config", redact(&e)),
        }
    }
    let host_config = config.clone().unwrap_or_default();
    #[cfg(any(windows, target_os = "linux"))]
    let config_file = config_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| ZkMinerConfig::default_dir().join("config.toml"));
    // Blocking probes (nvidia-smi, sysfs, the disk), off the runtime.
    let mut host_report = Report::default();
    let host_report = tokio::task::spawn_blocking(move || {
        host_checks(&mut host_report, &host_config);
        #[cfg(windows)]
        replaceable_checks(&mut host_report, &host_config, &config_file);
        #[cfg(windows)]
        retention_access_checks(&mut host_report, &host_config);
        #[cfg(target_os = "linux")]
        linux_replaceable_checks(&mut host_report, &host_config, &config_file);
        #[cfg(windows)]
        service_checks(&mut host_report);
        host_report
    })
    .await?;
    report.warnings += host_report.warnings;
    report.failures += host_report.failures;

    println!();
    match (report.failures, report.warnings) {
        (0, 0) => println!("All checks passed."),
        (0, w) => println!("{w} warning(s), nothing blocking."),
        (f, w) => println!("{f} problem(s) that stop the miner, {w} warning(s)."),
    }
    if report.failures > 0 {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// doctor warns of each dangerous override set on, and only those.
    #[test]
    fn doctor_names_each_dangerous_override_set() {
        let mut report = Report::default();
        dangerous_overrides_check(&mut report, |n| {
            (n == "ZKMINER_SKIP_CODE_PINS" || n == "ZKMINER_ALLOW_BROKEN_GPU")
                .then(|| if n.contains("CODE") { "1" } else { "0" }.to_string())
        });
        assert_eq!(report.warnings, 1);
        assert!(
            report.lines[0].2.contains("ZKMINER_SKIP_CODE_PINS"),
            "{:?}",
            report.lines
        );
        let mut report = Report::default();
        dangerous_overrides_check(&mut report, |_| None);
        assert_eq!((report.warnings, report.lines[0].0), (0, Level::Pass));
        // A variable that lifts a limit at its lifting value is named too; a value that keeps
        // the limit is not.
        let mut report = Report::default();
        dangerous_overrides_check(&mut report, |n| match n {
            "ZKMINER_MIN_AVAILABLE_VRAM_MB" => Some("0".to_string()),
            "ZKMINER_CRASH_DUMP" => Some("1".to_string()),
            "ZKMINER_ELF_CACHE_MAX_BYTES" => Some("1000".to_string()),
            _ => None,
        });
        assert_eq!(report.warnings, 2, "{:?}", report.lines);
        assert!(report.lines.iter().any(
            |l| l.2.contains("ZKMINER_MIN_AVAILABLE_VRAM_MB=\"0\"") && l.2.contains("spilling")
        ));
        assert!(report
            .lines
            .iter()
            .any(|l| l.2.contains("ZKMINER_CRASH_DUMP") && l.2.contains("signing key")));
        // A collateral share written as a percent fails doctor and names the share used.
        let mut report = Report::default();
        dangerous_overrides_check(&mut report, |n| {
            (n == "ZKMINER_MAX_JOB_COLLATERAL_FRACTION").then(|| "5".to_string())
        });
        assert_eq!(report.failures, 1, "{:?}", report.lines);
        assert!(report.lines.iter().any(|l| l.2.contains("at most 5%")));
    }

    /// The workers' copy of the flag rules and of their overrides' table (they do not depend on
    /// zkminer-config) agrees with zkminer-config's.
    #[test]
    fn the_workers_flag_rules_and_overrides_match_the_miners() {
        use zkminer_config::env as cfg;
        use zkminer_prover_protocol::env_flag as worker;
        for v in [
            "1", "0", "true", "FALSE", " yes", "no ", "on", "off", "", "2", "y", "enable",
        ] {
            assert_eq!(cfg::parse_flag(v), worker::parse_flag(v), "{v:?}");
        }
        let in_worker: Vec<(&str, &str)> = cfg::DANGEROUS_OVERRIDES
            .iter()
            .filter(|o| o.in_worker)
            .map(|o| (o.name, o.disables))
            .collect();
        assert_eq!(in_worker, worker::WORKER_OVERRIDES);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn doctor_warns_of_root_on_a_bare_host_only() {
        use super::super::run::privilege::RootRun;
        assert_eq!(root_verdict(RootRun::NotRoot).0, Level::Pass);
        assert_eq!(root_verdict(RootRun::Container).0, Level::Info);
        let (level, detail) = root_verdict(RootRun::BareHost);
        assert_eq!(level, Level::Warn);
        assert!(detail.contains("unprivileged user"), "{detail}");
        assert!(!detail.contains("  "), "{detail}");
    }

    /// Review r4 LD1: a unit without delegation, or with `OOMPolicy=stop`, is a warning naming the
    /// fix; the shipped unit's settings pass.
    #[test]
    fn doctor_checks_the_units_delegation_and_oom_policy() {
        let shipped = "LoadState=loaded\nDelegate=yes\nDelegateControllers=cpu memory pids\n\
                       OOMPolicy=continue\n";
        assert_eq!(unit_verdict("zkminer.service", shipped).0, Level::Pass);
        // Delegate=yes alone delegates every controller.
        let all = "LoadState=loaded\nDelegate=yes\nDelegateControllers=cpu cpuacct cpuset io \
                   blkio memory devices pids bpf-firewall bpf-devices\nOOMPolicy=continue\n";
        assert_eq!(unit_verdict("zkminer.service", all).0, Level::Pass);
        // The unit as it was: no delegation, systemd's default OOMPolicy.
        let old = "LoadState=loaded\nDelegate=no\nDelegateControllers=\nOOMPolicy=stop\n";
        let (level, detail) = unit_verdict("zkminer.service", old);
        assert_eq!(level, Level::Warn);
        assert!(detail.contains("no Delegate="), "{detail}");
        assert!(detail.contains("OOMPolicy=stop"), "{detail}");
        assert!(
            detail.contains("Delegate=cpu memory pids and OOMPolicy=continue"),
            "{detail}"
        );
        let partial = "Delegate=yes\nDelegateControllers=memory\nOOMPolicy=continue\n";
        let (level, detail) = unit_verdict("zkminer.service", partial);
        assert_eq!(level, Level::Warn);
        assert!(detail.contains("leaves out cpu pids"), "{detail}");
        let only_oom = "Delegate=yes\nDelegateControllers=cpu memory pids\nOOMPolicy=stop\n";
        assert_eq!(unit_verdict("zkminer.service", only_oom).0, Level::Warn);
        // systemd before 243: no OOMPolicy at all, and nothing to warn about there.
        assert_eq!(
            unit_verdict("zkminer.service", "Delegate=yes\nDelegateControllers=\n").0,
            Level::Pass
        );
        for (_, d) in [unit_verdict("u", old), unit_verdict("u", shipped)] {
            assert!(!d.contains("  "), "{d}");
        }
        assert_eq!(unit_property("DelegateControllers=cpu\n", "Delegate"), None);
        assert_eq!(
            unit_property(" \nLoadState=loaded\n", "LoadState"),
            Some("loaded")
        );
    }

    /// The shipped unit keeps what the miner relies on: a delegated cgroup with the controllers the
    /// worker cgroups need, OOM kills of workers not stopping the unit, and a stop that drains.
    #[test]
    fn the_shipped_systemd_unit_delegates_and_drains() {
        let unit = include_str!("../../../../contrib/zkminer.service");
        let service: Vec<(&str, &str)> = unit
            .lines()
            .skip_while(|l| l.trim() != "[Service]")
            .take_while(|l| l.trim() != "[Install]")
            .filter(|l| !l.trim_start().starts_with('#'))
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.trim(), v.trim()))
            .collect();
        let value = |key: &str| {
            service
                .iter()
                .filter(|(k, _)| *k == key)
                .map(|(_, v)| *v)
                .next_back()
        };
        let delegate = value("Delegate").expect("Delegate= in [Service]");
        for c in ["cpu", "memory", "pids"] {
            assert!(
                delegate == "yes" || delegate.split_whitespace().any(|d| d == c),
                "Delegate={delegate} leaves out {c}"
            );
        }
        assert_eq!(value("OOMPolicy"), Some("continue"));
        assert_eq!(value("KillMode"), Some("mixed"));
        assert_eq!(value("KillSignal"), Some("SIGINT"));
        // A private /tmp would hide the Docker Groth16 helper's work directory from the daemon.
        assert_ne!(value("PrivateTmp"), Some("yes"));
        // Each of these would put the GPU nodes or the delegated cgroup out of reach.
        for key in ["PrivateDevices", "ProtectControlGroups", "DevicePolicy"] {
            assert_eq!(value(key), None, "{key}");
        }
    }

    /// The RPC URL is shown by host only: providers put API keys in the path or query.
    #[test]
    fn doctor_says_when_public_mode_refuses_every_requester_connection() {
        assert!(near_hop_finding(false, Ok(())).is_none());
        assert!(near_hop_finding(true, Err("no".into())).is_none());
        let (level, detail) = near_hop_finding(false, Err("why".into())).unwrap();
        assert!(matches!(level, Level::Warn));
        assert!(
            detail.contains("refuses every requester connection"),
            "{detail}"
        );
        assert!(detail.ends_with(": why"), "{detail}");
        // A reason that already says it is said once.
        let (_, detail) = near_hop_finding(
            false,
            Err("finds nothing far: public mode refuses every requester connection".into()),
        )
        .unwrap();
        assert_eq!(
            detail.matches("refuses every requester connection").count(),
            1,
            "{detail}"
        );
        // This host's own answer: Linux, macOS and Windows run public mode.
        let here = near_hop_finding(false, zkminer_chain::programs::near_hop_supported());
        assert!(here.is_none(), "{here:?}");
    }

    /// What doctor says of the near-hop decision on a real path. Far passes. The RPC endpoint and a
    /// resolver both near (a virtual machine's NAT adapter answers every probe itself) says every
    /// requester connection is refused and what to change; two well-known resolvers alone say it
    /// may be that or a firewall singling them out; one near address alone is that address's;
    /// the RPC endpoint alone (discovery off) says what could not be told; silence and a failure
    /// say what they mean.
    #[test]
    fn doctor_says_what_the_near_hop_check_finds_on_a_real_path() {
        use zkminer_netguard::nearhop::{rule, FarEvidence, Obs, ProbeOutcome, Verdict};
        let t = |a: &str, resolver: bool| PathTarget {
            addr: a.parse().unwrap(),
            resolver,
        };
        let (rpc, cf, google) = (
            t("203.0.113.7:443", false),
            t("1.1.1.1:443", true),
            t("8.8.8.8:443", true),
        );
        let far = Verdict::Far(FarEvidence {
            ttl: 3,
            from: "100.64.0.1".parse().unwrap(),
            local: None,
        });
        let near = Verdict::Near("accepted a connection");
        let (level, text) = near_hop_path_finding(2, rpc, &far, Some(cf), None);
        assert_eq!(level, Level::Pass, "{text}");
        let (level, text) = near_hop_path_finding(2, rpc, &near, Some(cf), Some(&near));
        assert_eq!(level, Level::Warn);
        for part in [
            "every requester connection will be refused",
            "203.0.113.7 (the [chain] rpc_url endpoint) and 1.1.1.1 both answered",
            "VirtualBox",
            "bridged network adapter",
            "near_hop_limit refuses more",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        // Two well-known resolvers alone: a possibility, not a diagnosis.
        let (level, text) = near_hop_path_finding(2, cf, &near, Some(google), Some(&near));
        assert_eq!(level, Level::Warn);
        assert!(
            text.contains("may be") && text.contains("firewall"),
            "{text}"
        );
        assert!(
            !text.contains("every requester connection will be refused"),
            "{text}"
        );
        let (_, text) = near_hop_path_finding(2, rpc, &near, Some(cf), Some(&far));
        assert!(!text.contains("every requester connection"), "{text}");
        assert!(text.contains("answers for 203.0.113.7"), "{text}");
        let (level, text) = near_hop_path_finding(2, rpc, &near, None, None);
        assert_eq!(level, Level::Warn);
        assert!(text.contains("discover_public_addresses off"), "{text}");
        // Silence, worded as the rule words it.
        let silent: Vec<Obs> = (2..=4)
            .map(|ttl| Obs {
                ttl,
                outcome: ProbeOutcome::TimedOut,
                local: None,
            })
            .collect();
        let v = rule(cf.addr.ip(), 2, &silent);
        let (level, text) = near_hop_path_finding(2, cf, &v, Some(google), None);
        assert_eq!(level, Level::Warn);
        assert!(
            text.contains("time exceeded") && text.contains("EC2"),
            "{text}"
        );
        let failed = Verdict::Failed("a probe failed: no buffer".into());
        let (_, text) = near_hop_path_finding(2, cf, &failed, Some(google), None);
        assert!(text.contains("could not tell how near 1.1.1.1"), "{text}");
    }

    /// The RPC endpoint's public address comes first, per family; the well-known resolvers only
    /// with public-address discovery on (the miner contacts no third party otherwise); a private
    /// or local RPC endpoint is not asked.
    #[test]
    fn doctor_asks_the_rpc_endpoint_first_and_third_parties_only_with_discovery() {
        let rpc: Vec<std::net::SocketAddr> = vec![
            "203.0.113.7:8545".parse().unwrap(),
            "[2001:db8::7]:8545".parse().unwrap(),
        ];
        let [v4, v6] = path_targets(&rpc, true);
        assert_eq!(v4.len(), 3);
        assert_eq!((v4[0].addr, v4[0].resolver), (rpc[0], false));
        assert!(v4[1..].iter().all(|t| t.resolver && t.addr.is_ipv4()));
        assert_eq!(v6[0].addr, rpc[1]);
        let [v4, v6] = path_targets(&rpc, false);
        assert_eq!((v4.len(), v6.len()), (1, 1));
        let [v4, v6] = path_targets(&[], false);
        assert!(v4.is_empty() && v6.is_empty());
        assert!(rpc_targets("http://127.0.0.1:8545").is_empty());
        assert!(rpc_targets("http://192.168.1.10:8545").is_empty());
        assert_eq!(
            rpc_targets("https://1.1.1.1/rpc"),
            vec!["1.1.1.1:443".parse::<std::net::SocketAddr>().unwrap()]
        );
        // A documentation address is not public either.
        assert!(rpc_targets("https://203.0.113.7/rpc").is_empty());
        assert!(rpc_targets("not a url").is_empty());
    }

    /// This host's real paths (sends the near-hop probes to Cloudflare's and Google's resolvers,
    /// as the miner does before a requester connection; run by hand): one line per family it
    /// routes, whatever the path is like.
    /// `cargo test -p zkminer-cli --bins -- --ignored doctor_asks_the_near_hop_check`
    #[test]
    #[ignore = "sends probes to public addresses"]
    fn doctor_asks_the_near_hop_check_about_this_hosts_paths() {
        let mut report = Report::default();
        near_hop_path_checks(&mut report, 2, "https://1.1.1.1/", true);
        for line in &report.lines {
            eprintln!("{line:?}");
        }
        let routed_families = PUBLIC_RESOLVERS
            .iter()
            .filter(|[first, _]| routed(first.parse().unwrap()))
            .count();
        assert_eq!(report.lines.len(), routed_families, "{:?}", report.lines);
        assert!(report
            .lines
            .iter()
            .all(|l| l.1.starts_with("near-hop path (")));
    }

    /// A report line prints nothing a terminal would act on, whatever its source: an RPC's error
    /// (an escape sequence that rewrites the lines above, megabytes of body, the request URL with
    /// its key) or a file name another user chose (a forged passing line after a line break).
    #[test]
    fn a_report_line_prints_no_terminal_escapes() {
        let rpc = anyhow::anyhow!(
            "server returned an error response: error code 1: \u{1b}[1A\u{1b}[2K[  ok  ] deployment: \
             verified\u{1b}[8m\u{1b}]52;c;QUJD\u{7}\r\n{}",
            "x".repeat(100_000)
        )
        .context("error sending request for url (https://rpc.example.org/v2/SECRETKEY)");
        let text = redact(&rpc);
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(
            text.contains("(https://rpc.example.org/…)") && !text.contains("SECRETKEY"),
            "{}",
            text.chars().take(300).collect::<String>()
        );
        assert!(text.chars().count() <= 4096, "{}", text.chars().count());

        let mut report = Report::default();
        let forged = "/home/z/.zkminer/provers/zkminer-prove\u{1b}[1A\u{1b}[2K\n[  ok  ] who can \
                      replace the miner: only root and this user\u{1b}[8m\u{202e}";
        report.say(
            Level::Fail,
            "who can replace\tthe miner",
            format!("{forged} is writable by every user (mode 0777)"),
        );
        let (level, what, detail) = &report.lines[0];
        let printed = Report::line(*level, what, detail);
        assert!(
            !printed
                .chars()
                .any(|c| c.is_control() || zkminer_chain::programs::is_log_unsafe_format(c)),
            "{printed:?}"
        );
        // One line, the finding's own: the forged verdict is inside it, after the real tag.
        assert!(
            printed.starts_with("[ FAIL ] who can replace the miner: /home/z/")
                && printed.contains("zkminer-prove [1A [2K [  ok  ] who can")
                && printed.ends_with("is writable by every user (mode 0777)"),
            "{printed}"
        );
        assert_eq!(report.failures, 1);

        // A config that does not parse keeps the parser's excerpt on its own lines, indented
        // under the verdict, with no control character and no URL's key.
        let parse: anyhow::Error = toml::from_str::<ZkMinerConfig>(
            "[chain]\nrpc_url = \"https://rpc.example.org/v2/SECRETKEY\" \u{1b}[2J oops\n",
        )
        .map(|_| ())
        .unwrap_err()
        .into();
        let mut report = Report::default();
        report.say_lines(
            Level::Fail,
            "config",
            &zkminer_chain::programs::clean_error_lines(&format!(
                "{:#}",
                parse.context("Failed to parse config from /etc/zkminer/config.toml")
            )),
        );
        let (level, what, detail) = &report.lines[0];
        let printed = Report::line(*level, what, detail);
        let lines: Vec<&str> = printed.lines().collect();
        assert!(lines.len() > 2, "{printed}");
        assert!(lines[0].starts_with("[ FAIL ] config: Failed to parse config from"));
        assert!(
            lines[1..].iter().all(|l| l.starts_with("         ")),
            "{printed}"
        );
        assert!(
            !printed.contains("SECRETKEY") && !printed.chars().any(|c| c.is_control() && c != '\n'),
            "{printed:?}"
        );
    }

    #[test]
    fn rpc_urls_lose_their_secrets() {
        assert_eq!(
            rpc_host("https://rpc.example.com/v2/SECRETKEY"),
            "rpc.example.com"
        );
        assert_eq!(
            rpc_host("https://rpc.example.com?apikey=SECRET"),
            "rpc.example.com"
        );
        assert_eq!(
            rpc_host("https://user:pass@rpc.example.com:8545/x"),
            "rpc.example.com:8545"
        );
        assert_eq!(rpc_host("http://127.0.0.1:8546"), "127.0.0.1:8546");
    }

    /// Windows' warning on a key in a file: a key file always, `.env` only if there is one, and
    /// a plain `env` source never.
    #[test]
    fn doctor_warns_of_a_key_any_process_of_the_user_can_read() {
        let home = TempDir::new("key-on-disk");
        let mut wallet = zkminer_config::config::WalletConfig {
            key_source: "file".into(),
            key_file_path: Some(r"C:\keys\miner.key".into()),
            ..Default::default()
        };
        let w = key_on_disk_warning(&wallet, &home.0, false).unwrap();
        assert!(
            w.contains("miner.key") && w.contains("ZKMINER_WINDOWS_LOW_IL_WORKERS=0"),
            "{w}"
        );
        let w = key_on_disk_warning(&wallet, &home.0, true).unwrap();
        assert!(w.contains("workers cannot"), "{w}");
        wallet.key_source = "env".into();
        assert_eq!(key_on_disk_warning(&wallet, &home.0, false), None);
        std::fs::write(home.0.join(".env"), "").unwrap();
        let w = key_on_disk_warning(&wallet, &home.0, false).unwrap();
        assert!(w.contains(".env, if it holds the key,"), "{w}");
    }

    /// Windows, Low-integrity workers: an unlabelled secret the miner cannot label fails (with the
    /// icacls remedy naming the file); one it can fails while a miner runs (its workers read it
    /// until it labels it again) and is only said with none running (labelled at the next start: a
    /// fresh `zkminer init` comes here).
    #[test]
    fn doctor_fails_a_secret_the_miner_cannot_label() {
        assert!(secret_label_findings(&[], true).is_empty());
        let unlabelled = [
            (PathBuf::from(r"C:\keys\miner.key"), Ok(false)),
            (PathBuf::from(r"C:\Users\z\.zkminer\.env"), Ok(true)),
            (
                PathBuf::from(r"C:\keys\other.key"),
                Err("it could not be examined: denied".into()),
            ),
        ];
        let idle = secret_label_findings(&unlabelled, false);
        assert_eq!(idle[1].0, Level::Info);
        assert!(idle[1].1.contains("next start"), "{}", idle[1].1);
        assert_eq!((idle[0].0, idle[2].0), (Level::Fail, Level::Fail));
        let found = secret_label_findings(&unlabelled, true);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].0, Level::Fail);
        // The account by SID, quoted: a name fails on a Windows in another language.
        assert!(
            found[0].1.contains(&format!(
                r#"icacls "C:\keys\miner.key" /grant "{}:(WO)""#,
                own_sid_arg()
            )),
            "{}",
            found[0].1
        );
        #[cfg(windows)]
        assert!(own_sid_arg().starts_with("*S-1-5-"), "{}", own_sid_arg());
        // Labellable but unlabelled: a failure too (a running miner's workers read it meanwhile).
        assert_eq!(found[1].0, Level::Fail);
        assert!(
            found[1].1.contains("labels it again") && found[1].1.contains("SECRET-WAS-OPEN"),
            "{}",
            found[1].1
        );
        // One whose presence could not be told is no missing file: a failure.
        assert_eq!(found[2].0, Level::Fail);
        assert!(
            found[2]
                .1
                .contains("other.key it could not be examined: denied"),
            "{}",
            found[2].1
        );
    }

    /// Windows: a key file other accounts may open is named with who and the remedy, and says that
    /// the run pages it.
    #[test]
    fn doctor_names_a_key_file_other_accounts_can_open() {
        let exposure = zkminer_config::wallet::KeyFileExposure {
            why: "an entry (A;;FR;;;WD) for S-1-1-0 (Everyone)".into(),
            fix: r#"icacls "C:\k" /inheritance:r /grant:r "*S-1-5-21-1:F" "*S-1-5-18:F""#.into(),
        };
        let text = key_file_readable_finding(r"C:\k", &exposure);
        assert!(
            text.contains("Everyone")
                && text.contains("KEY-FILE-READABLE")
                && text.contains(r#"/grant:r "*S-1-5-21-1:F""#)
                && text.contains("whatever its label"),
            "{text}"
        );
    }

    /// Windows: a config others may open fails, naming who and the remedy, miner or not; one that
    /// is private says nothing; one whose ACL cannot be read is warned of.
    #[test]
    fn doctor_fails_a_config_others_can_open() {
        let path = Path::new(r"C:\Program Files\zkminer\config.toml");
        assert!(config_privacy_finding(path, Ok(None)).is_none());
        let exposure = zkminer_config::wallet::KeyFileExposure {
            why: "an entry (allowed, rights 0x1200a9) for S-1-15-2-1 (ALL APPLICATION PACKAGES: \
                  every AppContainer)"
                .into(),
            fix: r#"icacls "C:\Program Files\zkminer\config.toml" /inheritance:r /grant:r "*S-1-5-21-1:F" "*S-1-5-18:F""#
                .into(),
        };
        let (level, text) = config_privacy_finding(path, Ok(Some(exposure))).unwrap();
        assert_eq!(level, Level::Fail);
        assert!(
            text.contains("ALL APPLICATION PACKAGES")
                && text.contains("CONFIG-READABLE")
                && text.contains(r#"run `icacls "C:\Program Files\zkminer\config.toml""#),
            "{text}"
        );
        let (level, _) = config_privacy_finding(path, Err("unreadable".into())).unwrap();
        assert_eq!(level, Level::Warn);
    }

    /// Windows, Low-integrity workers: a broker file a Low worker could read fails while a miner
    /// runs whether the miner can close it (at start and while it runs) or not (with the remedy
    /// naming the file); with none running the first is only said.
    #[test]
    fn doctor_fails_a_broker_file_the_miner_cannot_close() {
        assert!(broker_file_findings(&[], true).is_empty());
        let exposed = [
            (PathBuf::from(r"C:\broker\rpc.key"), Ok(false)),
            (PathBuf::from(r"C:\Users\z\.zkminer\broker.toml"), Ok(true)),
            (
                PathBuf::from(r"C:\broker\x.key"),
                Err("it could not be examined: x".into()),
            ),
        ];
        assert_eq!(broker_file_findings(&exposed, false)[1].0, Level::Info);
        let found = broker_file_findings(&exposed, true);
        assert_eq!(found.len(), 3);
        assert_eq!(found[2].0, Level::Fail);
        assert_eq!(found[0].0, Level::Fail);
        assert!(
            found[0].1.contains(&format!(
                r#"icacls "C:\broker\rpc.key" /setowner "{}""#,
                own_sid_arg()
            )),
            "{}",
            found[0].1
        );
        assert_eq!(found[1].0, Level::Fail);
        assert!(found[1].1.contains("when it starts"), "{}", found[1].1);
    }

    /// Windows, an `env` key: a copy in the machine's or a service's environment fails (every user
    /// reads it), and so does one in the user's own environment (no Low worker starts beside it,
    /// review 7 VWI-1); each names where it is and gives the steps that keep the key, import
    /// before delete.
    #[test]
    fn doctor_flags_a_key_kept_in_a_readable_environment() {
        let env_key = zkminer_config::config::WalletConfig::default();
        assert!(key_env_copy_findings(&env_key, "ZKMINER_PRIVATE_KEY", &[]).is_empty());
        let found = key_env_copy_findings(
            &env_key,
            "ZKMINER_PRIVATE_KEY",
            &[
                (
                    r"HKLM\SYSTEM\CurrentControlSet\Services\zkminer\Parameters (AppEnvironmentExtra)"
                        .into(),
                    true,
                ),
                (r"HKCU\Environment (ZKMINER_PRIVATE_KEY)".into(), false),
            ],
        );
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].0, Level::Fail);
        assert!(
            found[0].1.contains("AppEnvironmentExtra")
                && found[0].1.contains("every user of this PC")
                && found[0].1.contains("key file"),
            "{}",
            found[0].1
        );
        assert_eq!(found[1].0, Level::Fail);
        assert!(
            found[1].1.contains(r"HKCU\Environment")
                && found[1].1.contains("Low-integrity")
                && found[1]
                    .1
                    .contains("SetEnvironmentVariable('ZKMINER_PRIVATE_KEY', $null, 'User')"),
            "{}",
            found[1].1
        );
        for (_, text) in &found {
            let import = text.find("--import-env-key").expect("names the import");
            let delete = text.find("only then delete").expect("names the delete");
            assert!(import < delete, "{text}");
            assert!(!text.contains("--generate-key"), "{text}");
        }
        // The key moved to a key file (`init --import-env-key`): a copy left behind fails too, and
        // the remedy is to delete it once the address is checked, not to import it again.
        let file_key = zkminer_config::config::WalletConfig {
            key_source: "file".into(),
            key_file_path: Some(r"C:\k".into()),
            imported_key_env_var: Some("MINER_KEY".into()),
            ..Default::default()
        };
        let found = key_env_copy_findings(
            &file_key,
            "MINER_KEY",
            &[(r"HKCU\Environment (MINER_KEY)".into(), false)],
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, Level::Fail);
        assert!(
            found[0].1.contains(r"the key file C:\k")
                && found[0]
                    .1
                    .contains("SetEnvironmentVariable('MINER_KEY', $null, 'User')")
                && !found[0].1.contains("--import-env-key"),
            "{}",
            found[0].1
        );
    }

    /// HT-1: a key file in a cloud-synced folder fails, naming the folder; elsewhere nothing.
    #[test]
    fn doctor_fails_a_key_file_in_a_cloud_synced_folder() {
        assert!(cloud_key_file_finding("/k", None).is_none());
        let f = cloud_key_file_finding(
            r"C:\Users\me\OneDrive\key",
            Some(r"OneDrive (C:\Users\me\OneDrive)".into()),
        )
        .unwrap();
        assert!(f.contains("OneDrive (") && f.contains("exposed"), "{f}");
    }

    /// Windows: a service account fails (refused, or run paged with the override), an elevated
    /// token warns, a standard one passes. An administrator under a service logon fails; an
    /// administrator's console warns, elevated or not.
    #[cfg(windows)]
    #[test]
    fn doctor_reports_a_privileged_account() {
        use zkminer_prover::windows_sandbox::{AccountRisk, ALLOW_PRIVILEGED_ACCOUNT_ENV};
        let (level, text) =
            account_finding(Some(AccountRisk::ServiceAccount("LocalSystem")), false);
        assert_eq!(level, Level::Fail);
        assert!(
            text.contains("LocalSystem")
                && text.contains("refuses")
                && text.contains("standard user"),
            "{text}"
        );
        let (level, text) =
            account_finding(Some(AccountRisk::ServiceAccount("NetworkService")), true);
        assert_eq!(level, Level::Fail);
        assert!(text.contains(ALLOW_PRIVILEGED_ACCOUNT_ENV), "{text}");
        let (level, text) = account_finding(Some(AccountRisk::AdminService), false);
        assert_eq!(level, Level::Fail);
        assert!(
            text.contains("administrator under a service logon") && text.contains("refuses"),
            "{text}"
        );
        let (level, text) = account_finding(Some(AccountRisk::Elevated), false);
        assert_eq!(level, Level::Warn);
        assert!(text.contains("administrator, elevated"), "{text}");
        // An administrator's console that is not elevated is said to be one, not a standard account.
        let (level, text) = account_finding(Some(AccountRisk::FilteredAdmin), false);
        assert_eq!(level, Level::Warn);
        assert!(
            text.contains("administrator, not elevated") && !text.contains("standard account,"),
            "{text}"
        );
        let (level, text) = account_finding(None, false);
        assert_eq!(level, Level::Pass);
        assert!(text.contains("not an administrator"), "{text}");
    }

    /// Windows: a console host a miner labelled passes, one it can label is said to be labelled at
    /// the next start, one it cannot warns with why and what to do; no console is only noted.
    #[cfg(windows)]
    #[test]
    fn doctor_reports_the_console_host() {
        use zkminer_prover::windows_sandbox::ConsoleHost;
        let (level, text) = console_host_finding(ConsoleHost::Labelled(1234));
        assert_eq!(level, Level::Pass);
        assert!(
            text.contains("pid 1234") && text.contains("closed"),
            "{text}"
        );
        let (level, text) = console_host_finding(ConsoleHost::Unlabelled(1234));
        assert_eq!(level, Level::Info);
        assert!(
            text.contains("`zkminer run`") && text.contains("labels"),
            "{text}"
        );
        let (level, text) = console_host_finding(ConsoleHost::Unprotected(
            Some(1234),
            "this account may not change its label (Access is denied.)".into(),
        ));
        assert_eq!(level, Level::Warn);
        assert!(
            text.contains("pid 1234")
                && text.contains("Access is denied")
                && text.contains("Start"),
            "{text}"
        );
        let (level, text) = console_host_finding(ConsoleHost::Unprotected(
            None,
            "it could not be found".into(),
        ));
        assert_eq!(level, Level::Warn);
        assert!(!text.contains("pid"), "{text}");
        assert_eq!(console_host_finding(ConsoleHost::None).0, Level::Info);
        let (level, text) = console_host_finding(ConsoleHost::OutOfReach(1234));
        assert_eq!(level, Level::Pass);
        assert!(text.contains("may not end it"), "{text}");
    }

    /// Windows: SeImpersonate (a service logon's) warns, naming `sc privs`; a strip that fails
    /// fails; a token with none of the dangerous privileges passes.
    #[cfg(windows)]
    #[test]
    fn doctor_reports_dangerous_privileges() {
        let held: Vec<String> = ["SeChangeNotifyPrivilege", "SeImpersonatePrivilege"]
            .map(String::from)
            .to_vec();
        let (level, text) = privilege_finding(&held, Ok(vec!["SeImpersonatePrivilege".into()]));
        assert_eq!(level, Level::Warn);
        assert!(
            text.contains("SeImpersonatePrivilege") && text.contains("sc privs"),
            "{text}"
        );
        let (level, text) = privilege_finding(&held, Err("denied".into()));
        assert_eq!(level, Level::Fail);
        assert!(
            text.contains("refuses") && text.contains("SeImpersonate"),
            "{text}"
        );
        let (level, text) = privilege_finding(&held[..1], Ok(Vec::new()));
        assert_eq!(level, Level::Pass);
        assert!(text.contains("SeChangeNotifyPrivilege"), "{text}");
    }

    /// Windows: a file another user can write fails under a service and warns on a console; a
    /// service's unquoted path fails and a missing `sc privs` warns; nothing found passes.
    /// A folder a sync client keeps in step with an online account (OneDrive) fails, on a
    /// console too, with where to unzip the release instead.
    #[cfg(windows)]
    #[test]
    fn doctor_fails_a_synced_folder() {
        use zkminer_prover::windows_account::Replacers;
        let found = replaceable_findings(
            &[(
                PathBuf::from(r"C:\Users\me\OneDrive\Desktop\zkminer"),
                Ok(Replacers {
                    cloud: true,
                    ..Replacers::default()
                }),
            )],
            false,
            &[],
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].0, Level::Fail);
        assert!(
            found[0].1.contains("online account")
                && found[0].1.contains(r"%LOCALAPPDATA%\Programs\zkminer"),
            "{}",
            found[0].1
        );
    }

    #[cfg(windows)]
    #[test]
    fn doctor_reports_who_can_replace_the_miner() {
        let nssm = PathBuf::from(r"C:\tools\nssm.exe");
        use zkminer_prover::windows_account::Replacers;
        let writable = vec![
            (
                nssm.clone(),
                Ok(Replacers {
                    writers: vec!["S-1-5-11".to_string()],
                    ..Replacers::default()
                }),
            ),
            (
                PathBuf::from(r"C:\Program Files\zkminer"),
                Ok(Replacers::default()),
            ),
            (PathBuf::from(r"C:\gone"), Err("denied".to_string())),
            (
                PathBuf::from(r"C:\tools"),
                Ok(Replacers {
                    owner: Some("S-1-5-21-1-2-3-1002".to_string()),
                    above: true,
                    ..Replacers::default()
                }),
            ),
        ];
        let service = vec![("zkminer".to_string(), nssm.clone(), false, true)];
        let found = replaceable_findings(&writable, true, &service);
        assert_eq!(found.len(), 3, "{found:?}");
        assert_eq!(found[0].0, Level::Fail);
        assert!(
            found[0]
                .1
                .contains(r"C:\tools\nssm.exe can be written by Authenticated Users")
                && found[0].1.contains("nssm.exe, and its configuration"),
            "{}",
            found[0].1
        );
        assert_eq!(found[1].0, Level::Info);
        // A directory above that another account owns fails like a file one can write.
        assert_eq!(found[2].0, Level::Fail);
        assert!(
            found[2]
                .1
                .contains(r"C:\tools is owned by S-1-5-21-1-2-3-1002: another user"),
            "{}",
            found[2].1
        );
        // On a console, with no service, the same file only warns.
        let found = replaceable_findings(&writable[..1], false, &[]);
        assert_eq!(found[0].0, Level::Warn);
        let clean = vec![(
            PathBuf::from(r"C:\Program Files\zkminer"),
            Ok(Replacers::default()),
        )];
        let unquoted = vec![(
            "zkminer".to_string(),
            PathBuf::from(r"C:\Program Files\zkminer\nssm.exe"),
            true,
            false,
        )];
        let found = replaceable_findings(&clean, true, &unquoted);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].0, Level::Fail);
        assert!(found[0].1.contains("unquoted"), "{}", found[0].1);
        assert_eq!(found[1].0, Level::Warn);
        assert!(found[1].1.contains("sc privs zkminer"), "{}", found[1].1);
        let found = replaceable_findings(&clean, true, &service);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, Level::Pass);
        assert!(found[0].1.contains("service wrapper"), "{}", found[0].1);
    }

    /// The witness jobs' binaries the replace checks cover: each one configured, else the default
    /// beside the miner.
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn the_witness_binaries_are_checked_where_configured_or_beside_the_miner() {
        let mut config = ZkMinerConfig::default();
        let beside = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let exe = |n: &str| beside.join(format!("{n}{}", std::env::consts::EXE_SUFFIX));
        assert_eq!(
            witness_binaries(&config),
            [
                exe("zkminer-witness-builder"),
                exe("zkminer-prove-risc0-cpu"),
                exe("zkminer-prove-sp1")
            ]
        );
        config.witness.builder_binary = Some(PathBuf::from("/opt/zk/builder"));
        config.witness.sp1_execute_binary = Some(PathBuf::from("/opt/zk/sp1"));
        assert_eq!(
            witness_binaries(&config),
            [
                PathBuf::from("/opt/zk/builder"),
                exe("zkminer-prove-risc0-cpu"),
                PathBuf::from("/opt/zk/sp1")
            ]
        );
    }

    /// Windows, live: this test binary and its directory are read, no service runs it, and the
    /// check says something.
    #[cfg(windows)]
    #[test]
    fn doctor_reads_who_can_replace_this_binary() {
        let mut report = Report::default();
        let config_file = std::env::temp_dir().join("zkminer-doctor-no-config.toml");
        replaceable_checks(&mut report, &ZkMinerConfig::default(), &config_file);
        assert!(!report.lines.is_empty());
        assert!(
            report
                .lines
                .iter()
                .all(|(_, what, _)| what == "who can replace the miner"),
            "{:?}",
            report.lines
        );
        // Not under a service (a CI runner may be one): a writable directory only warns.
        if !zkminer_prover::windows_account::is_service_logon().unwrap_or(true) {
            assert_eq!(report.failures, 0, "{:?}", report.lines);
        }
    }

    /// Windows' Low-integrity workers as doctor reports them: on by default (failing closed), the
    /// opt-out (a warning), a flag set to something other than 0 or 1 (still on), and a Low
    /// directory that was tampered with.
    #[test]
    fn doctor_reports_the_low_integrity_workers_as_they_are() {
        let on = low_il_findings(true, None, &[]);
        assert_eq!(on.len(), 1);
        assert_eq!(on[0].0, Level::Pass);
        assert!(
            on[0].1.contains("not started at Medium") && on[0].1.contains("LOW-IL-WORKER-FAILED"),
            "{}",
            on[0].1
        );
        let off = low_il_findings(false, None, &["ignored".into()]);
        assert_eq!(off.len(), 1, "{off:?}");
        assert_eq!(off[0].0, Level::Warn);
        assert!(
            off[0].1.contains("Medium") && off[0].1.contains("MEDIUM-WORKERS"),
            "{}",
            off[0].1
        );
        let misset = low_il_findings(true, Some("true"), &[]);
        assert_eq!(misset[0].0, Level::Pass);
        assert_eq!(misset[1].0, Level::Info);
        assert!(misset[1].1.contains("\"true\""), "{}", misset[1].1);
        let tampered = low_il_findings(true, None, &[r"C:\x\worker\neo is a file".into()]);
        assert_eq!(tampered.len(), 2);
        assert_eq!(tampered[1].0, Level::Warn);
        assert!(tampered[1].1.contains("neo is a file"), "{}", tampered[1].1);
    }

    /// Windows paths as doctor reports them: UTF-8 passes; a legacy code page is only worth a warning
    /// with a profile outside ASCII, which it names; long paths pass when on, are a warning when the
    /// policy is on and this program does not take them (no manifest), and otherwise say how to turn
    /// them on.
    #[test]
    fn doctor_reports_how_windows_takes_paths() {
        let ascii = Path::new(r"C:\Users\miner");
        let accented = Path::new(r"C:\Users\José");
        let utf8 = windows_paths_findings(65001, Some(true), Some(1), accented);
        assert_eq!(utf8[0].0, Level::Pass, "{}", utf8[0].1);
        assert_eq!(utf8[1].0, Level::Pass, "{}", utf8[1].1);
        let legacy = windows_paths_findings(1252, Some(false), None, ascii);
        assert_eq!(legacy[0].0, Level::Info, "{}", legacy[0].1);
        assert!(legacy[0].1.contains("1252"), "{}", legacy[0].1);
        assert_eq!(legacy[1].0, Level::Info, "{}", legacy[1].1);
        assert!(
            legacy[1].1.contains("LongPathsEnabled = 1"),
            "{}",
            legacy[1].1
        );
        let named = windows_paths_findings(1252, Some(false), Some(0), accented);
        assert_eq!(named[0].0, Level::Warn, "{}", named[0].1);
        assert!(
            named[0].1.contains("José") && named[0].1.contains("risc0 declines its warm-up"),
            "{}",
            named[0].1
        );
        let unaware = windows_paths_findings(65001, Some(false), Some(1), ascii);
        assert_eq!(unaware[1].0, Level::Warn, "{}", unaware[1].1);
        assert!(unaware[1].1.contains("manifest"), "{}", unaware[1].1);
        let old = windows_paths_findings(1252, None, None, ascii);
        assert_eq!(old[1].0, Level::Info, "{}", old[1].1);
    }

    /// This test program, linked by the crate's build script as `zkminer.exe` is, embeds the
    /// manifest and runs with UTF-8 as its code page.
    #[cfg(windows)]
    #[test]
    fn zkminer_embeds_the_windows_manifest() {
        zkminer_prover_protocol::windows_program::this_program_runs_as_built().unwrap();
    }

    #[test]
    fn free_space_is_readable_here() {
        let here = std::env::temp_dir();
        assert!(free_bytes(&here).is_some_and(|b| b > 0));
    }

    /// A temporary directory, removed when dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("zkminer-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// doctor lists each capped card, qualified as "if it is still this card", says nothing when
    /// there is no record, and warns on a record that cannot be read (no cap applies then).
    #[test]
    fn doctor_lists_each_capped_card_and_warns_on_an_unreadable_record() {
        let dir = TempDir::new("doctor-caps");
        let path = dir.0.join(zkminer_prover::sp1_shard_caps::FILE_NAME);
        let said = |path: &Path| {
            let mut report = Report::default();
            sp1_shard_caps_check(&mut report, path.to_path_buf());
            report
        };
        let none = said(&path);
        assert!(none.lines.is_empty());
        assert_eq!(none.warnings, 0);

        let mut store = zkminer_prover::sp1_shard_caps::Store::load(path.clone());
        store
            .lower(
                "0000:03:00.0",
                "NVIDIA GeForce RTX 4070",
                12_282 << 20,
                134_217_728,
                1,
            )
            .unwrap();
        store
            .lower(
                "0000:04:00.0",
                "NVIDIA GeForce RTX 4070",
                12_282 << 20,
                134_217_728,
                2,
            )
            .unwrap();
        let capped = said(&path);
        assert_eq!(capped.lines.len(), 2);
        for (level, what, detail) in &capped.lines {
            assert_eq!(*level, Level::Info);
            assert_eq!(what, "SP1 shard size");
            assert!(detail.contains("if it is still this card"), "{detail}");
            assert!(detail.contains("capped at 134217728 elements"), "{detail}");
            assert!(detail.contains("stop the miner"), "{detail}");
        }
        assert!(capped.lines[0].2.contains("0000:03:00.0"));

        std::fs::write(&path, "not a record").unwrap();
        let unreadable = said(&path);
        assert_eq!(unreadable.warnings, 1);
        assert_eq!(unreadable.lines.len(), 1);
        assert!(unreadable.lines[0].2.contains("no card's cap is applied"));
    }

    /// A host that can never commit what a zkVM's proof commits is told so, with the page file to set.
    #[test]
    fn doctor_says_when_a_proof_cannot_ever_be_committed() {
        const G: u64 = 1 << 30;
        let figures = zkminer_prover::memory::CommitFigures {
            available: 90 * G,
            total: 100 * G,
            free_now: 60 * G,
            limit: 100 * G,
        };
        // A learned SP1 peak of 96 GiB is charged 108: past the 100 GiB limit.
        let mut report = Report::default();
        commit_check(&mut report, figures, 64 * G, |b| {
            (b == "sp1").then_some(96 * G)
        });
        let warned: Vec<&String> = report
            .lines
            .iter()
            .filter(|(l, w, _)| *l == Level::Warn && w == "commit")
            .map(|(_, _, d)| d)
            .collect();
        assert_eq!(warned.len(), 1);
        assert!(warned[0].contains("SP1 proof commits about 108 GiB"));
        assert!(warned[0].contains("claims none of its jobs here"));
        // 108 GiB beside the 40 GiB committed now, with the 3 GiB reserve, past 64 GiB of RAM.
        assert!(warned[0].contains("at least 94 GB"), "{}", warned[0]);
        // RISC Zero's 30 GiB default fits.
        assert!(!report.lines.iter().any(|(_, _, d)| d.contains("RISC Zero")));
    }

    /// A PC that cannot give one proof the RAM it takes is told so; one that can is not.
    #[test]
    fn doctor_says_when_a_proof_cannot_have_its_ram() {
        let warned = |ram: u64, learned: Option<u64>| {
            let mut report = Report::default();
            ram_check(
                &mut report,
                ram,
                |b| if b == "sp1" { learned } else { None },
            );
            report
                .lines
                .iter()
                .filter(|(l, w, _)| *l == Level::Warn && w == "RAM")
                .map(|(_, _, d)| d.clone())
                .collect::<Vec<_>>()
        };
        let need = zkminer_prover::memory::unmeasured_peak_for("sp1");
        // Below the RAM SP1's figure needs: told, for SP1 alone.
        let small = warned(need, None);
        assert_eq!(small.len(), 1, "{small:?}");
        assert!(small[0].contains("a SP1 proof") && small[0].contains("claims none"));
        // Plenty of RAM: nothing.
        assert!(warned(4 * need, None).is_empty());
        // A card that learned less than the RAM can give: nothing.
        assert!(warned(need, Some(need / 4)).is_empty());
    }

    /// What doctor says of GPU memory under Windows: the measured behaviour, not a driver setting
    /// it cannot read.
    #[cfg(windows)]
    #[test]
    fn doctor_says_how_windows_handles_a_proof_short_of_gpu_memory() {
        assert!(SYSMEM_BEHAVIOUR.starts_with("not readable here"));
        assert!(SYSMEM_BEHAVIOUR.contains("system memory"));
        assert!(SYSMEM_BEHAVIOUR.contains("\"Prefer No Sysmem Fallback\""));
        assert!(SYSMEM_BEHAVIOUR.contains("retried one shard size smaller"));
        assert!(SYSMEM_BEHAVIOUR.contains("another program"));
        assert!(!SYSMEM_BEHAVIOUR.contains("  "), "{SYSMEM_BEHAVIOUR}");
    }

    /// A pair devices.toml turns off is reported as not proving (naming the file), and counts so
    /// for "nothing on this host can prove"; a row it does not touch keeps its verdict.
    #[test]
    fn devices_toml_turns_rows_off() {
        use super::super::capability::{anything_proves, Row, Verdict};
        let row = |device: &str, backend: &str| Row {
            card: format!("{device} card"),
            zkvm: "RISC Zero",
            verdict: Verdict::Ready("segment size 2^20".into()),
            pairs: vec![(device.to_string(), backend.to_string())],
        };
        let mut rows = vec![
            row("gpu0", "risc0"),
            row("gpu1", "risc0"),
            row("gpu1", "sp1"),
        ];
        let mut generic = row("cpu", "sp1");
        generic.pairs.push(("gpu0".into(), "sp1".into()));
        rows.push(generic);
        let mut t = zkminer_config::devices::DeviceToggles::default();
        t.disabled_devices.insert("gpu1".into());
        t.disabled_pairs.insert(("gpu0".into(), "risc0".into()));
        let path = Path::new("devices.toml");
        mark_turned_off(&mut rows, &t, path);
        let idle = |r: &Row| matches!(&r.verdict, Verdict::Idle(w) if w.contains("devices.toml"));
        assert!(idle(&rows[0]) && idle(&rows[1]) && idle(&rows[2]));
        assert!(rows[3].verdict.is_ready(), "{:?}", rows[3]);
        assert!(anything_proves(&rows[3..]));
        assert!(!anything_proves(&rows[..3]));
        // The generic SP1 worker lands on gpu0: turning gpu0 off turns it off too.
        t.disabled_devices.insert("gpu0".into());
        mark_turned_off(&mut rows, &t, path);
        assert!(idle(&rows[3]));
        assert!(!anything_proves(&rows));
    }
}
