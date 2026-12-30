use anyhow::{Context, Result};
use std::path::Path;
use zkminer_chain::client::ChainClient;
use zkminer_config::wallet::load_signer;
use zkminer_config::ZkMinerConfig;

/// What `status` says when the configured key cannot be read: it only needs an address.
const NO_KEY_HINT: &str = "`zkminer status` reads the chain as the configured key's address, and \
     that key could not be read; to check any prover without it, name the address: `zkminer \
     status --address 0x…`";

/// What this home's own files say, read before (and without) the chain: the locks the journal
/// holds, and whether a miner is running to drive them.
pub(crate) struct Local {
    pub lines: Vec<String>,
    /// Locks held with no miner running to drive them: each is slashed unless one starts in time.
    pub harmful: bool,
    /// The journal's locks before their cutoff, and past it.
    pub live: usize,
    pub past: usize,
    /// Whether a miner runs in this home (`None`: unknown).
    pub running: Option<bool>,
    /// Why the journal could not be read.
    pub journal_error: Option<String>,
}

/// [`Local`] for `journal` (the default path's, or why it could not be read) at `now` (unix
/// seconds), with a miner `running` here or not (`None`: unknown).
pub(crate) fn held_locks(
    journal: &std::result::Result<crate::journal::JobJournal, String>,
    now: u64,
    running: Option<bool>,
) -> Local {
    let journal = match journal {
        Ok(j) => j,
        Err(e) => {
            return Local {
                lines: vec![format!(
                    "Held locks:     unknown: the job journal could not be read ({e}); locks may \
                     be held"
                )],
                harmful: false,
                live: 0,
                past: 0,
                running,
                journal_error: Some(e.clone()),
            }
        }
    };
    // An entry this build cannot read counts as held, its cutoff unknown.
    let live: Vec<u64> = journal
        .iter()
        .filter(|e| e.lock_deadline == 0 || e.lock_deadline > now)
        .map(|e| e.lock_deadline)
        .chain(std::iter::repeat_n(0, journal.unparsed.len()))
        .collect();
    let past = journal.iter().count() + journal.unparsed.len() - live.len();
    let mut lines = Vec::new();
    if live.is_empty() && past == 0 {
        lines.push("Held locks:     none".to_string());
        return Local {
            lines,
            harmful: false,
            live: 0,
            past: 0,
            running,
            journal_error: None,
        };
    }
    let by = super::run::start_by(live.iter().copied())
        .map(|t| format!(", start a miner by {t}"))
        .unwrap_or_default();
    lines.push(format!(
        "Held locks:     {} in the job journal{}",
        live.len(),
        if past > 0 {
            format!(" (and {past} past its cutoff, for the next start to clear up)")
        } else {
            String::new()
        }
    ));
    // Past its cutoff with no miner here, a lock is being slashed unless it was settled first: as
    // much a reason to look as one still ahead (the alert must not go quiet exactly then).
    let harmful = running == Some(false) && (!live.is_empty() || past > 0);
    match running {
        Some(true) => lines.push("Miner:          running here, driving them".to_string()),
        Some(false) if live.is_empty() && past == 0 => {
            lines.push("Miner:          not running here".to_string())
        }
        Some(false) if live.is_empty() => lines.push(format!(
            "Miner:          [!] NOT running here, and {past} lock(s) passed their cutoff with none \
             running: each is slashed unless it was fulfilled or released in time. Start the \
             miner to settle them (it clears what was settled), and check `zkminer status \
             --locks`"
        )),
        Some(false) => lines.push(format!(
            "Miner:          [!] NOT running here: nothing drives them{by}, or they are slashed"
        )),
        None => lines.push("Miner:          unknown (miner.lock could not be checked)".to_string()),
    }
    Local {
        lines,
        harmful,
        live: live.len(),
        past,
        running,
        journal_error: None,
    }
}

/// `status --locks`: every lock in the job journal, one line each (job id, lock deadline, state),
/// soonest deadline first, at `now` (unix seconds).
pub(crate) fn lock_lines(
    journal: &std::result::Result<crate::journal::JobJournal, String>,
    now: u64,
) -> Vec<String> {
    let Ok(journal) = journal else {
        // `held_locks` says why already.
        return Vec::new();
    };
    let mut entries: Vec<_> = journal.iter().collect();
    if entries.is_empty() {
        return Vec::new();
    }
    entries.sort_by_key(|e| (e.lock_deadline == 0, e.lock_deadline));
    let mut lines = vec![
        "  Job id                                                              \
                          Lock deadline (UTC)            State"
            .to_string(),
    ];
    for e in entries {
        let deadline = if e.lock_deadline == 0 {
            "not read yet".to_string()
        } else {
            let at = chrono::DateTime::<chrono::Utc>::from_timestamp(e.lock_deadline as i64, 0)
                .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| e.lock_deadline.to_string());
            if e.lock_deadline > now {
                format!("{at} (in {})", short_duration(e.lock_deadline - now))
            } else {
                format!("{at} (past)")
            }
        };
        lines.push(format!("  {:#x}  {deadline:<29}  {:?}", e.job_id, e.state));
    }
    lines
}

/// `status --locks --json`: the journal's locks, soonest deadline first (as [`lock_lines`]).
fn lock_list(
    journal: &std::result::Result<crate::journal::JobJournal, String>,
) -> Vec<serde_json::Value> {
    let Ok(journal) = journal else {
        return Vec::new();
    };
    let mut entries: Vec<_> = journal.iter().collect();
    entries.sort_by_key(|e| (e.lock_deadline == 0, e.lock_deadline));
    entries
        .into_iter()
        .map(|e| {
            serde_json::json!({
                "job_id": format!("{:#x}", e.job_id),
                // 0: not read yet.
                "lock_deadline": (e.lock_deadline != 0).then_some(e.lock_deadline),
                "state": format!("{:?}", e.state),
            })
        })
        .collect()
}

/// `secs` as `3d 4h`, `2h 5m` or `12m`.
fn short_duration(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3_600, secs % 3_600 / 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

/// The saved benchmark's age in whole days at `now` (`None`: none saved, or an unreadable time).
fn benchmark_age_days(saved: Option<&str>, now: chrono::DateTime<chrono::Utc>) -> Option<i64> {
    let at = chrono::DateTime::parse_from_rfc3339(saved?).ok()?;
    Some((now - at.with_timezone(&chrono::Utc)).num_days().max(0))
}

/// The line about the saved benchmark's age (`timestamp` in `benchmarks.json`, RFC 3339) at `now`.
pub(crate) fn benchmark_age_line(
    saved: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> String {
    let Some(text) = saved else {
        return "Benchmark:      none saved (the miner benchmarks at its first start)".to_string();
    };
    match chrono::DateTime::parse_from_rfc3339(text) {
        Ok(at) => {
            let days = (now - at.with_timezone(&chrono::Utc)).num_days().max(0);
            let age = match days {
                0 => "less than a day old".to_string(),
                1 => "1 day old".to_string(),
                n => format!("{n} days old"),
            };
            format!(
                "Benchmark:      {age} (re-run `zkminer benchmark` after driver or hardware \
                 changes)"
            )
        }
        Err(_) => format!("Benchmark:      saved, at an unreadable time ({text:?})"),
    }
}

/// The saved benchmark's `timestamp`, read without checking it against this host.
fn saved_benchmark_timestamp() -> Option<String> {
    let text = std::fs::read_to_string(zkminer_prover::benchmark::benchmark_cache_path()).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    v.get("timestamp")?.as_str().map(str::to_string)
}

/// The journal a report counts (`report`): the default file, or the side file a held-locks-only run
/// writes when that cannot be used; `Err` with why when neither can be read.
fn journal_of(
    report: &crate::journal::HeldReport,
) -> std::result::Result<crate::journal::JobJournal, String> {
    match (&report.unusable, &report.side_file) {
        (Some(why), None) => Err(why.clone()),
        _ => Ok(report.journal.clone()),
    }
}

/// [`Local`] for this home now.
pub(crate) fn local() -> Local {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    local_of(
        &crate::journal::JobJournal::report(),
        now,
        super::stop::instance_running().ok(),
    )
}

/// [`Local`] for `report` (see [`held_locks`]), saying when it comes from a side file.
fn local_of(report: &crate::journal::HeldReport, now: u64, running: Option<bool>) -> Local {
    let mut local = held_locks(&journal_of(report), now, running);
    if let Some(note) = report.journal.deployments_note(now) {
        local.lines.push(format!("                {note}"));
    }
    if let (Some(why), Some(side)) = (&report.unusable, &report.side_file) {
        local.lines.insert(
            1.min(local.lines.len()),
            format!(
                "                from the side file {} of a miner that drives held locks only: the \
                 job journal cannot be used ({why})",
                side.display()
            ),
        );
        local.journal_error = Some(why.clone());
    }
    local
}

/// The recent pages (`pages.log`, review 6 D1), and how many are unacknowledged.
pub(crate) struct Pages {
    pub lines: Vec<String>,
    pub unacked: usize,
    /// Every page in the file, and the ones shown (the last [`PAGES_SHOWN`]): (unix time, line,
    /// unacknowledged).
    pub total: usize,
    pub shown: Vec<(i64, String, bool)>,
    pub path: std::path::PathBuf,
}

/// How many of the pages shown at most.
const PAGES_SHOWN: usize = 10;

/// How far `zkminer status --ack` acknowledges `pages` at `now` (unix seconds), with `acked` the
/// acknowledgement on file: to the latest of them, but never past `now`, or past `acked + 1`
/// when the acknowledgement is itself ahead of now (a clock that ran ahead when it was written,
/// since corrected). Pages are stamped after the acknowledgement (`logging::page_time`), so
/// those logged since are stamped `acked + 1` and can still be acknowledged.
fn ack_upto(pages: &[(i64, String)], now: i64, acked: i64) -> i64 {
    pages
        .iter()
        .map(|(at, _)| *at)
        .max()
        .unwrap_or(0)
        .min(now.max(acked.saturating_add(1)))
}

/// [`Pages`] from the logs directory `dir`; `ack` acknowledges them first.
pub(crate) fn pages_report(dir: &Path, ack: bool) -> Pages {
    pages_report_at(dir, ack, chrono::Utc::now().timestamp())
}

/// [`pages_report`] at `now` (unix seconds).
fn pages_report_at(dir: &Path, ack: bool, now: i64) -> Pages {
    use crate::logging;
    // Cleaned as the miner writes them (`clean_line`): the file is the operator's, a line in it
    // may not have come from the miner.
    let pages: Vec<(i64, String)> = logging::read_pages(dir)
        .into_iter()
        .map(|(at, line)| (at, logging::clean_line(&line)))
        .collect();
    let mut acked = logging::read_ack(dir);
    // What was new before this command acknowledged anything: the marks say what the operator
    // had not seen.
    let was_acked = acked;
    let mut lines = Vec::new();
    // Up to the latest page read (and shown), as the dashboard's `[A]` does, not to now: a page
    // logged after the read is not acknowledged unseen (unless stamped the very second of the
    // latest shown: page times are whole seconds). Never past now either: a page stamped in the
    // future (a clock set ahead when it was logged) would take the acknowledgement with it and
    // hide every real page logged before its time; it stays unacknowledged until then. Never
    // back: the dashboard may have acknowledged later ones.
    let latest = ack_upto(&pages, now, acked);
    if acked > now.saturating_add(300) {
        lines.push(format!(
            "Pages:          the acknowledgement on file is {} min ahead of this clock (a clock that \
             ran ahead): pages logged since are stamped just after it, and can be acknowledged",
            (acked - now) / 60
        ));
    }
    if ack && latest > acked {
        match logging::write_ack(dir, latest) {
            Ok(()) => acked = latest,
            Err(e) => lines.push(format!("Pages:          could not acknowledge them: {e}")),
        }
    }
    let unacked = pages.iter().filter(|(at, _)| *at > acked).count();
    let path = logging::pages_path(dir);
    if pages.is_empty() {
        lines.push("Pages:          none".to_string());
        return Pages {
            lines,
            unacked,
            total: 0,
            shown: Vec::new(),
            path,
        };
    }
    lines.push(format!(
        "Pages:          {} in {}{}",
        pages.len(),
        logging::pages_path(dir).display(),
        match unacked {
            0 => ", all acknowledged".to_string(),
            n => format!(
                "; [!] {n} unacknowledged (`zkminer status --ack` once they are dealt with)"
            ),
        }
    ));
    let first = pages.len().saturating_sub(PAGES_SHOWN);
    // `--ack` acknowledges every page up to the latest, so the unacknowledged ones before the last
    // ten are shown too, the latest of each code with how many more of it there were: none is
    // acknowledged unseen (a SLASHED page behind ten CHAIN-UNREACHABLE ones).
    let mut shown: Vec<(i64, String, bool)> = Vec::new();
    if ack {
        let mut earlier: Vec<(&str, i64, &str, usize)> = Vec::new();
        for (at, line) in pages[..first].iter().filter(|(at, _)| *at > was_acked) {
            let code = logging::page_code(line.split_once(' ').map_or(line.as_str(), |(_, l)| l));
            match earlier.iter_mut().find(|(c, ..)| *c == code) {
                Some(e) => *e = (code, *at, line.as_str(), e.3 + 1),
                None => earlier.push((code, *at, line.as_str(), 0)),
            }
        }
        if !earlier.is_empty() {
            lines
                .push("  Before these, unacknowledged until now (the latest of each code):".into());
        }
        earlier.sort_by_key(|(_, at, ..)| *at);
        for (code, at, line, more) in earlier {
            let more = match more {
                0 => String::new(),
                n => format!(" (and {n} earlier {code} page(s))"),
            };
            lines.push(format!("  [new] {line}{more}"));
            shown.push((at, line.to_string(), true));
        }
    }
    for (at, line) in &pages[first..] {
        lines.push(format!(
            "  {} {line}",
            if *at > was_acked { "[new]" } else { "     " }
        ));
        shown.push((*at, line.clone(), *at > was_acked));
    }
    Pages {
        lines,
        unacked,
        total: pages.len(),
        shown,
        path,
    }
}

/// `zkminer status`'s exit code: 2 while a page is unacknowledged or locks are held with nothing
/// to drive them, else 0 (a status that could not be read is an error, 1).
pub(crate) fn exit_code(local: &Local, pages: &Pages) -> i32 {
    if local.harmful || pages.unacked > 0 {
        2
    } else {
        0
    }
}

pub async fn run(
    config_path: Option<&Path>,
    ack: bool,
    locks: bool,
    address: Option<alloy_primitives::Address>,
    json: bool,
) -> Result<()> {
    let say = |line: &str| {
        if !json {
            println!("{line}");
        }
    };
    say("zkminer status");
    say("══════════════════════════════════════════════════");
    // This home's own state first: it needs no chain, and an operator moving a service checks it.
    let local = local();
    for line in &local.lines {
        say(line);
    }
    let journal = locks.then(|| journal_of(&crate::journal::JobJournal::report()));
    if let Some(journal) = &journal {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        for line in lock_lines(journal, now) {
            say(&line);
        }
    }
    let saved = saved_benchmark_timestamp();
    say(&benchmark_age_line(saved.as_deref(), chrono::Utc::now()));
    let pages = pages_report(&crate::logging::logs_dir(), ack);
    for line in &pages.lines {
        say(line);
    }
    let chain = chain_status(config_path, address).await;
    if let (Ok(c), false) = (&chain, json) {
        for line in c.text() {
            println!("{line}");
        }
    }
    let code = match &chain {
        Ok(c) if c.latched => 2,
        Ok(_) => exit_code(&local, &pages),
        Err(_) => match exit_code(&local, &pages) {
            0 => 1,
            code => code,
        },
    };
    if json {
        let report = status_json(
            &local,
            journal.as_ref().map(lock_list),
            saved.as_deref(),
            &pages,
            &chain,
            code,
        );
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    match (chain, code) {
        // An error with nothing else wrong is the command's error (exit 1), cleaned as below: it
        // carries the RPC's own error text, which may hold terminal escapes.
        (Err(e), 1) => Err(cleaned_error(&e)),
        (Ok(_), 0) => Ok(()),
        (chain, code) => {
            if let Err(e) = &chain {
                eprintln!(
                    "Error: {}",
                    zkminer_chain::programs::clean_error_text(&format!("{e:#}"))
                );
            }
            use std::io::Write;
            let _ = std::io::stdout().flush();
            std::process::exit(code)
        }
    }
}

/// `e` as one line with control characters stripped and URLs cut to the host
/// (`clean_error_text`): main prints a command's error as it is.
fn cleaned_error(e: &anyhow::Error) -> anyhow::Error {
    anyhow::anyhow!(zkminer_chain::programs::clean_error_text(&format!("{e:#}")))
}

/// `status --json`: what the text shows, as one document. Amounts are decimal strings of wei (they
/// do not fit a JSON number); `exit_code` is the code the command exits with.
fn status_json(
    local: &Local,
    lock_list: Option<Vec<serde_json::Value>>,
    benchmark_saved: Option<&str>,
    pages: &Pages,
    chain: &Result<ChainReport>,
    exit_code: i32,
) -> serde_json::Value {
    let mut v = serde_json::json!({
        "locks": {
            "held": local.live,
            "past_cutoff": local.past,
            "journal_error": local.journal_error,
            "miner_running": local.running,
            "unattended": local.harmful,
        },
        "benchmark": {
            "saved_at": benchmark_saved,
            "age_days": benchmark_age_days(benchmark_saved, chrono::Utc::now()),
        },
        "pages": {
            "file": pages.path.display().to_string(),
            "total": pages.total,
            "unacknowledged": pages.unacked,
            "recent": pages.shown.iter().map(|(at, line, new)| serde_json::json!({
                "at": at,
                "line": line,
                "unacknowledged": new,
            })).collect::<Vec<_>>(),
        },
        "chain": chain.as_ref().ok().map(ChainReport::json),
        "chain_error": chain.as_ref().err().map(|e| {
            zkminer_chain::programs::clean_error_text(&format!("{e:#}"))
        }),
        "exit_code": exit_code,
    });
    if let Some(list) = lock_list {
        v["locks"]["list"] = serde_json::Value::Array(list);
    }
    v
}

/// What the chain says about the prover: read once, then printed ([`ChainReport::text`]) or
/// reported as JSON ([`ChainReport::json`]). An unreadable value keeps its error's text.
pub(crate) struct ChainReport {
    address: alloy_primitives::Address,
    chain_id: u64,
    dev_banner: Option<&'static str>,
    guard: Vec<String>,
    hemi_code_host: Option<String>,
    /// `Err`: why `zkminer run` and `stake` refuse it.
    deployment: std::result::Result<(), String>,
    eth: std::result::Result<alloy_primitives::U256, String>,
    gas_need: u128,
    gas_per_lock: u128,
    hemi: std::result::Result<alloy_primitives::U256, String>,
    /// The deployment's per-claim floor (0 when it could not be read).
    per_claim: u128,
    stake_fraction: f64,
    stake: std::result::Result<zkminer_chain::staking::StakeInfo, String>,
    exit: std::result::Result<zkminer_chain::exit::ExitState, String>,
    stats: std::result::Result<zkminer_chain::staking::ProverStatistics, String>,
    latched: bool,
    latch_lines: Vec<String>,
    block: std::result::Result<u64, String>,
}

impl ChainReport {
    fn network(&self) -> &'static str {
        match zkminer_chain::deployment::known_deployment(self.chain_id) {
            Some(_) if self.chain_id == zkminer_chain::staking::TESTNET_CHAIN_ID => "Hemi testnet",
            Some(_) => "a known deployment",
            None => "no known deployment",
        }
    }

    /// The lock cap: what every lock held at once may come to (`[prover]
    /// max_locked_stake_fraction`).
    fn lock_cap(&self, total_staked: u128) -> Option<u128> {
        super::run::collateral::CapPolicy {
            fraction: self.stake_fraction,
            floor: self.per_claim,
        }
        .cap(total_staked)
    }

    /// The text `zkminer status` prints for the chain.
    fn text(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut say = |line: String| out.push(line);
        if let Some(banner) = self.dev_banner {
            say(format!("!! {banner} !!"));
            say("══════════════════════════════════════════════════".to_string());
        }
        for line in &self.guard {
            say(format!("!! {line}"));
        }
        if !self.guard.is_empty() {
            say("══════════════════════════════════════════════════".to_string());
        }
        say(format!("Prover Address: {}", self.address));
        say(format!(
            "Network:        {} (chain {})",
            self.network(),
            self.chain_id
        ));
        match &self.hemi_code_host {
            Some(host) => say(format!("hemi-code ELFs: read through {host}")),
            None => say("hemi-code ELFs: skipped ([artifacts] rpc_url is not set)".to_string()),
        }
        // The check `zkminer run` makes before it claims, and `stake` before it sends.
        match &self.deployment {
            Ok(()) => say("Deployment:     verified".to_string()),
            Err(e) => say(format!(
                "Deployment:     NOT verified, so `zkminer run` and `stake` refuse it: {e}"
            )),
        }
        // ETH balance, and what it has to cover (the miner's claim gate's figure, `gas::claim_need`).
        match &self.eth {
            Ok(balance) => say(format!("ETH Balance:    {} ETH", format_wei(*balance))),
            Err(e) => say(format!("ETH Balance:    Error: {e}")),
        }
        for line in gas_lines(
            self.eth
                .as_ref()
                .ok()
                .map(|b| u128::try_from(*b).unwrap_or(u128::MAX)),
            self.gas_need,
            self.gas_per_lock,
            self.address,
        ) {
            say(line);
        }
        match &self.hemi {
            Ok(balance) => say(format!(
                "HEMI Balance:   {} HEMI",
                format_u256_token(*balance)
            )),
            Err(e) => say(format!("HEMI Balance:   Error: {e}")),
        }
        match &self.stake {
            Ok(stake) => {
                say(String::new());
                say("Staking".to_string());
                say("──────────────────────────────────────────────────".to_string());
                say(format!(
                    "Total Staked:       {} HEMI",
                    format_token(stake.total_staked)
                ));
                say(format!(
                    "Locked Collateral:  {} HEMI",
                    format_token(stake.locked_collateral)
                ));
                say(format!(
                    "Available:          {} HEMI",
                    format_token(stake.available_collateral)
                ));
                if let Some(cap) = self.lock_cap(stake.total_staked) {
                    say(format!(
                        "Lock cap:           {} HEMI held at once ({:.0}% of the stake, \
                         [prover] max_locked_stake_fraction)",
                        format_token(cap),
                        self.stake_fraction * 100.0
                    ));
                }
                // How many jobs the stake lets the miner hold at once, by the caps it applies (H21):
                // at the floor, which is what a claim locks while `ceil(max_price x bps / 10,000)` is
                // under it (most testnet jobs). From two jobs on the stake must be twice what they
                // lock.
                for line in super::stake::stake_guidance(
                    stake.total_staked,
                    self.per_claim,
                    self.stake_fraction,
                ) {
                    say(line);
                }
                // Reported as ADDITIONAL slots: from chain alone a live lock is indistinguishable
                // from a stranded one, so `locked / per_claim` would print a healthy "2 of 2" on a
                // starving wallet. `per_claim` is the floor, a lower bound on what a claim locks (a
                // claim reserves at the auction's max_price, under the job's own rate), so this is a
                // ceiling: say so.
                if let Some(extra) = stake.available_collateral.checked_div(self.per_claim) {
                    say(format!(
                        "Free now:           <= {} more claim(s) at the {} HEMI floor (free stake only)",
                        extra,
                        format_token(self.per_claim)
                    ));
                    if extra == 0 {
                        say(
                            "                    [!] cannot fund even a minimum claim — stake more"
                                .to_string(),
                        );
                    }
                }
                if stake.deposit_block > 0 {
                    // Contract stores the deposit block number (not a timestamp).
                    say(format!("Deposit Block:      {}", stake.deposit_block));
                }
            }
            Err(e) => say(format!("\nStaking info:   Error: {e}")),
        }
        // The way out: a pending unstake and payouts the router holds (the stake lines are above).
        match &self.exit {
            Ok(exit) => {
                for line in super::unstake::describe_exit(exit) {
                    say(line);
                }
            }
            Err(e) => say(format!("Unstake/payouts:    Error: {e}")),
        }
        match &self.stats {
            Ok(stats) => {
                say(String::new());
                say("Statistics".to_string());
                say("──────────────────────────────────────────────────".to_string());
                say(format!("Jobs Fulfilled:     {}", stats.jobs_fulfilled));
                say(format!("Jobs Slashed:       {}", stats.jobs_slashed));
                say(format!("Jobs Released:      {}", stats.jobs_released));
                say(format!(
                    "Total Earned:       {} HEMI",
                    format_token(stats.total_earned)
                ));
            }
            Err(e) => say(format!("\nProver stats:   Error: {e}")),
        }
        // The slash latch: while it is tripped `run` claims nothing new, and status exits 2 so a
        // cron or monitoring check can alert on it.
        say(String::new());
        for (i, line) in self.latch_lines.iter().enumerate() {
            let label = if i == 0 { "Slash latch:" } else { "" };
            say(format!("{label:<20}{line}"));
        }
        match &self.block {
            Ok(block) => say(format!("\nCurrent Block:      {block}")),
            Err(e) => say(format!("\nBlock number:   Error: {e}")),
        }
        out
    }

    /// The JSON form of [`Self::text`].
    fn json(&self) -> serde_json::Value {
        use serde_json::json;
        let wei = |v: u128| v.to_string();
        let err = |r: &std::result::Result<(), String>| r.as_ref().err().cloned();
        let stake = self.stake.as_ref().ok().map(|s| {
            let g =
                super::stake::guidance_figures(s.total_staked, self.per_claim, self.stake_fraction);
            json!({
                "total_staked_wei": wei(s.total_staked),
                "locked_wei": wei(s.locked_collateral),
                "available_wei": wei(s.available_collateral),
                "lock_cap_wei": self.lock_cap(s.total_staked).map(wei),
                "max_locked_stake_fraction": self.stake_fraction,
                "jobs_at_once": g.map(|g| g.jobs_at_once),
                "stake_for_gpus_wei": g.map(|g| g.stake_for_gpus.map(wei)),
                "stake_for_one_more_job_wei": g.map(|g| wei(g.more_for_one_more)),
                // A string like the amounts: a tiny floor (a dev deployment, a lying RPC) can make
                // it pass u64, which serde_json cannot hold as a number.
                "free_claims_at_floor": s
                    .available_collateral
                    .checked_div(self.per_claim)
                    .map(|n| n.to_string()),
                "deposit_block": (s.deposit_block > 0).then_some(s.deposit_block),
            })
        });
        let exit = self.exit.as_ref().ok().map(|e| {
            json!({
                "pending_unstake_wei": wei(e.pending_unstake),
                "unstake_withdrawable_at": e.unstake_ready_at(),
                "payouts_held_wei": e.withdrawable_payouts.map(|p| p.to_string()),
                "chain_time": e.chain_time,
            })
        });
        let stats = self.stats.as_ref().ok().map(|s| {
            json!({
                "jobs_fulfilled": s.jobs_fulfilled,
                "jobs_slashed": s.jobs_slashed,
                "jobs_released": s.jobs_released,
                "total_earned_wei": wei(s.total_earned),
            })
        });
        let eth = self.eth.as_ref().ok().map(|b| b.to_string());
        let short = self
            .eth
            .as_ref()
            .ok()
            .map(|b| u128::try_from(*b).unwrap_or(u128::MAX) < self.gas_need);
        json!({
            "address": self.address.to_string(),
            "chain_id": self.chain_id,
            "network": self.network(),
            "dev_mode_banner": self.dev_banner,
            "guard_warnings": self.guard,
            "hemi_code_host": self.hemi_code_host,
            "deployment": {
                "verified": self.deployment.is_ok(),
                "error": err(&self.deployment),
            },
            "eth_balance_wei": eth,
            "eth_balance_error": self.eth.as_ref().err(),
            "gas": {
                "claim_need_wei": wei(self.gas_need),
                "reserve_per_lock_wei": wei(self.gas_per_lock),
                "short": short,
            },
            "hemi_balance_wei": self.hemi.as_ref().ok().map(|b| b.to_string()),
            "hemi_balance_error": self.hemi.as_ref().err(),
            "min_collateral_wei": (self.per_claim > 0).then(|| wei(self.per_claim)),
            "stake": stake,
            "stake_error": self.stake.as_ref().err(),
            "unstake_and_payouts": exit,
            "unstake_and_payouts_error": self.exit.as_ref().err(),
            "stats": stats,
            "stats_error": self.stats.as_ref().err(),
            "slash_latch": {
                "tripped": self.latched,
                "lines": self.latch_lines,
            },
            "block": self.block.as_ref().ok(),
            "block_error": self.block.as_ref().err(),
        })
    }
}

/// A chain read's error as [`ChainReport`] keeps it (its whole context chain when `chain`, else
/// its outer message), control characters stripped and every URL cut to its scheme and host: an
/// RPC client's error embeds the request URL, which carries the provider's API key, and the RPC's
/// own error message, and the report is printed and served as JSON.
fn read_error(e: &anyhow::Error, chain: bool) -> String {
    let text = if chain {
        format!("{e:#}")
    } else {
        e.to_string()
    };
    // An RPC's error text: no control characters (an RPC that lies could send terminal escapes
    // to the operator's shell) and no URL past its host (the provider's key).
    zkminer_chain::programs::clean_error_text(&text)
}

/// The chain's half of `zkminer status`: as `address` when given (a watch-only client: no key is
/// read and nothing can be sent), else as the configured key's address.
async fn chain_status(
    config_path: Option<&Path>,
    address: Option<alloy_primitives::Address>,
) -> Result<ChainReport> {
    let config = ZkMinerConfig::load_for(config_path, zkminer_config::ConfigUse::Chain)?;
    config.validate_for_chain()?;
    let client = match address {
        Some(address) => ChainClient::new_watch_only(&config, address).await?,
        None => {
            ChainClient::new(&config, load_signer(&config.wallet).context(NO_KEY_HINT)?).await?
        }
    };
    let deployment = client
        .verify_deployment()
        .await
        .map(|_| ())
        .map_err(|e| read_error(&e, true));
    let eth = client
        .get_eth_balance()
        .await
        .map_err(|e| read_error(&e, false));
    let gas_need = client.claim_gas_need(0).await;
    let gas_per_lock =
        zkminer_chain::gas::reserve_per_lock(client.fulfill_gas_limit, client.fee_ceiling);
    let hemi = client
        .get_hemi_balance(client.address)
        .await
        .map_err(|e| read_error(&e, false));
    // Floor on what a claim locks. The contract minimum is a LOWER bound (a real claim
    // reserves at the auction's max_price, so it locks more), which keeps the derived
    // "slots fundable" optimistic rather than alarmist — the right bias for a status line.
    let per_claim = client.get_min_collateral_amount().await.unwrap_or(0);
    let stake = client
        .get_stake_info(client.address)
        .await
        .map_err(|e| read_error(&e, false));
    let exit = client
        .get_exit_state(client.address)
        .await
        .map_err(|e| read_error(&e, true));
    let stats = client
        .get_prover_stats(client.address)
        .await
        .map_err(|e| read_error(&e, false));
    let (latched, latch_lines) = super::run::slash_latch::describe(
        client.chain_id,
        client.address,
        config.prover.daily_penalty_budget_fraction,
    );
    let block = client
        .get_block_number()
        .await
        .map_err(|e| read_error(&e, false));
    Ok(ChainReport {
        address: client.address,
        chain_id: client.chain_id,
        dev_banner: config.dev_mode_banner(),
        guard: client.elf_fetcher().guard_warnings(),
        hemi_code_host: client
            .elf_fetcher()
            .hemi_code()
            .map(|r| r.host().to_string()),
        deployment,
        eth,
        gas_need,
        gas_per_lock,
        hemi,
        per_claim,
        stake_fraction: config.prover.max_locked_stake_fraction,
        stake,
        exit,
        stats,
        latched,
        latch_lines,
        block,
    })
}

/// `status`'s gas lines: what one claim and its fulfil need at today's fees (`need`) against the
/// balance (`have`, `None` when unreadable), and what to keep per lock held at once (`per_lock`, at
/// the fee ceiling the fulfil ladder may climb to).
fn gas_lines(
    have: Option<u128>,
    need: u128,
    per_lock: u128,
    address: alloy_primitives::Address,
) -> Vec<String> {
    use zkminer_chain::gas::{fmt_eth, fmt_eth_cents_up};
    let mut lines = vec![format!(
        "Gas:            one claim and its fulfil need {} at today's fees{}",
        fmt_eth(need, true),
        match have {
            Some(have) if have < need =>
                format!("; [!] short: the miner claims nothing until {address} has it"),
            _ => String::new(),
        }
    )];
    lines.push(format!(
        "                keep ~{} per lock held at once (the fulfil gas limit at the fee \
         ceiling); with look-ahead (queue_horizon_secs) up to 3 locks per GPU",
        fmt_eth_cents_up(per_lock)
    ));
    lines
}

fn format_wei(value: alloy_primitives::U256) -> String {
    let divisor = alloy_primitives::U256::from(1_000_000_000_000_000_000u128);
    let whole = value / divisor;
    let frac = value % divisor;
    let frac_num = frac.to::<u128>();
    let decimals = frac_num / 1_000_000_000_000_000; // 3 decimal places
    format!("{}.{:03}", whole, decimals)
}

fn format_u256_token(value: alloy_primitives::U256) -> String {
    format_wei(value)
}

fn format_token(value: u128) -> String {
    let whole = value / 1_000_000_000_000_000_000;
    let frac = (value % 1_000_000_000_000_000_000) / 1_000_000_000_000_000;
    format!("{}.{:03}", whole, frac)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::JobJournal;
    use alloy_primitives::B256;

    /// The held-locks lines: none, held with a miner running, held with none (harmful), and a
    /// journal that could not be read.
    #[test]
    fn held_locks_are_reported_from_the_journal() {
        let now = 1_900_000_000;
        let empty = held_locks(&Ok(JobJournal::default()), now, Some(false));
        assert_eq!(empty.lines, ["Held locks:     none"]);
        assert!(!empty.harmful);
        let mut j = JobJournal::default();
        j.record_claim_intent(B256::repeat_byte(1), now + 7_200, None);
        j.record_claim_intent(B256::repeat_byte(2), now - 10, None);
        let held = Ok(j);
        let running = held_locks(&held, now, Some(true));
        assert!(
            running.lines[0].contains("1 in the job journal")
                && running.lines[0].contains("1 past")
        );
        assert!(!running.harmful);
        let stopped = held_locks(&held, now, Some(false));
        assert!(stopped.harmful);
        assert!(
            stopped.lines[1].contains("NOT running"),
            "{:?}",
            stopped.lines
        );
        let unread = held_locks(&Err("denied".into()), now, Some(false));
        assert!(unread.lines[0].contains("unknown") && !unread.harmful);
        // Every lock past its cutoff and no miner: still harmful (they are being slashed unless
        // they were settled), not "none" and exit 0.
        let mut j = JobJournal::default();
        j.record_claim_intent(B256::repeat_byte(3), now - 600, None);
        let past = held_locks(&Ok(j), now, Some(false));
        assert!(past.harmful, "{:?}", past.lines);
        assert!(
            past.lines[1].contains("1 lock(s) passed their cutoff")
                && past.lines[1].contains("Start the"),
            "{:?}",
            past.lines
        );
        assert_eq!(
            exit_code(
                &past,
                &pages_report(&std::env::temp_dir().join("zkminer-sl1-none"), false)
            ),
            2
        );
        // With a miner running, it settles them: not harmful.
        let mut j = JobJournal::default();
        j.record_claim_intent(B256::repeat_byte(3), now - 600, None);
        assert!(!held_locks(&Ok(j), now, Some(true)).harmful);
    }

    /// W6-XS-3: `status` reads the side file a held-locks-only miner writes and says so, counts
    /// the entries this build cannot read, and says locks may be held when nothing can be read.
    #[test]
    fn status_reads_the_side_file_of_a_held_locks_only_miner() {
        let now = 1_900_000_000;
        let mut j = JobJournal::default();
        j.record_claim_intent(B256::repeat_byte(1), now + 7_200, None);
        j.unparsed.insert("x".into(), serde_json::Value::Null);
        let report = crate::journal::HeldReport {
            path: "job_journal.json".into(),
            journal: j,
            side_file: Some("job_journal.json.aside-1".into()),
            unusable: Some("denied".into()),
        };
        let local = local_of(&report, now, Some(true));
        assert!(
            local.lines[0].contains("2 in the job journal"),
            "{:?}",
            local.lines
        );
        assert!(
            local.lines[1].contains("job_journal.json.aside-1")
                && local.lines[1].contains("denied"),
            "{:?}",
            local.lines
        );
        assert_eq!(local.journal_error.as_deref(), Some("denied"));
        let unread = crate::journal::HeldReport {
            unusable: Some("denied".into()),
            ..Default::default()
        };
        assert!(local_of(&unread, now, Some(false)).lines[0].contains("may be held"));
    }

    /// `status --locks`: one line per journal lock, soonest deadline first, with its state; nothing
    /// for an empty or unreadable journal.
    #[test]
    fn locks_are_listed_soonest_first() {
        let now = 1_900_000_000;
        assert!(lock_lines(&Ok(JobJournal::default()), now).is_empty());
        assert!(lock_lines(&Err("denied".into()), now).is_empty());
        let mut j = JobJournal::default();
        j.record_claim_intent(B256::repeat_byte(1), now + 7_500, None);
        j.record_claim_intent(B256::repeat_byte(2), now - 10, None);
        let lines = lock_lines(&Ok(j), now);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(
            lines[1].contains(&format!("{:#x}", B256::repeat_byte(2))),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("(past)") && lines[1].contains("Claiming"),
            "{lines:?}"
        );
        assert!(lines[2].contains("(in 2h 5m)"), "{lines:?}");
        assert_eq!(short_duration(3 * 86_400 + 4 * 3_600), "3d 4h");
        assert_eq!(short_duration(720), "12m");
    }

    /// The benchmark line: none saved, its age in days, an unreadable time.
    #[test]
    fn the_benchmark_line_says_how_old_it_is() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-21T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert!(benchmark_age_line(None, now).contains("none saved"));
        let l = benchmark_age_line(Some("2026-12-09T08:00:00+00:00"), now);
        assert!(l.contains("12 days old") && l.contains("driver"), "{l}");
        assert!(benchmark_age_line(Some("2026-12-21T01:00:00Z"), now).contains("less than a day"));
        assert!(benchmark_age_line(Some("2026-12-20T11:00:00Z"), now).contains("1 day old"));
        assert!(benchmark_age_line(Some("now"), now).contains("unreadable"));
    }

    /// H22: the gas line names the need and, when short, the address to fund; the reserve per held
    /// lock comes from the shared helper (~0.05 ETH at the 10M default and the 4 gwei ceiling).
    #[test]
    fn the_gas_lines_say_what_to_keep() {
        const GWEI: u128 = 1_000_000_000;
        let address = alloy_primitives::Address::repeat_byte(0xab);
        let need = zkminer_chain::gas::claim_need(10_000_000, GWEI / 10, 0);
        let per_lock = zkminer_chain::gas::reserve_per_lock(10_000_000, 4 * GWEI);
        let ok = gas_lines(Some(need), need, per_lock, address);
        assert!(
            ok[0].contains("0.001030 ETH") && !ok[0].contains("short"),
            "{ok:?}"
        );
        assert!(
            ok[1].contains("keep ~0.05 ETH per lock held at once"),
            "{ok:?}"
        );
        assert!(ok[1].contains("up to 3 locks per GPU"), "{ok:?}");
        let short = gas_lines(Some(0), need, per_lock, address);
        assert!(
            short[0].contains("[!] short") && short[0].contains(&format!("{address}")),
            "{short:?}"
        );
        // Unreadable: no verdict.
        assert!(!gas_lines(None, need, per_lock, address)[0].contains("short"));
    }

    /// `--ack` never acknowledges past now: a page stamped in the future (a clock set ahead) stays
    /// unacknowledged, and so does a real page logged after the acknowledgement, before its time.
    #[test]
    fn a_page_stamped_in_the_future_does_not_move_the_ack_ahead() {
        let dir = std::env::temp_dir().join(format!("zkminer-status-ahead-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let at = |s: &str| chrono::DateTime::parse_from_rfc3339(s).unwrap().timestamp();
        let now = at("2026-11-21T10:30:00Z");
        let mut log = String::from(
            "2026-11-21T10:00:00Z PAGE: LOCK-LATE — job 1\n\
             2027-03-01T00:00:00Z PAGE: LOCK-LATE — stamped ahead\n",
        );
        std::fs::write(dir.join("pages.log"), &log).unwrap();
        let acked = pages_report_at(&dir, true, now);
        assert_eq!(crate::logging::read_ack(&dir), now);
        assert_eq!(acked.unacked, 1, "the page ahead stays unacknowledged");
        // A real page logged after the acknowledgement is not hidden by the one ahead.
        log.push_str("2026-11-21T10:31:00Z PAGE: SLASHED — job 2\n");
        std::fs::write(dir.join("pages.log"), &log).unwrap();
        assert_eq!(pages_report_at(&dir, false, now + 120).unacked, 2);
        assert_eq!(ack_upto(&[(5, String::new()), (9, String::new())], 7, 0), 7);
        assert_eq!(ack_upto(&[(5, String::new())], 7, 0), 5);
        assert_eq!(ack_upto(&[], 7, 0), 0);
        // An acknowledgement ahead of now: a page stamped just after it can be acknowledged.
        assert_eq!(ack_upto(&[(101, String::new())], 7, 100), 101);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--ack` shows every page it acknowledges: an unacknowledged page before the last ten (a
    /// SLASHED page behind a run of CHAIN-UNREACHABLE ones) is printed, the latest of each code
    /// with a count of the others, and the marks say what was new before the acknowledgement.
    #[test]
    fn ack_shows_every_page_it_acknowledges() {
        let dir =
            std::env::temp_dir().join(format!("zkminer-status-ackall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut log = String::from(
            "2026-11-21T09:00:00Z PAGE: SLASHED — job 0x01 was slashed\n\
             2026-11-21T09:01:00Z PAGE: FUNDS-SHORT — first\n\
             2026-11-21T09:02:00Z PAGE: FUNDS-SHORT — second\n",
        );
        for n in 0..12 {
            log.push_str(&format!(
                "2026-11-21T10:{n:02}:00Z PAGE: CHAIN-UNREACHABLE — {n}\n"
            ));
        }
        std::fs::write(dir.join("pages.log"), &log).unwrap();
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-21T11:00:00Z")
            .unwrap()
            .timestamp();
        // Without --ack: the last ten, as before.
        assert_eq!(pages_report_at(&dir, false, now).shown.len(), PAGES_SHOWN);
        let acked = pages_report_at(&dir, true, now);
        let text = acked.lines.join("\n");
        assert!(
            text.contains("[new] 2026-11-21T09:00:00Z PAGE: SLASHED"),
            "{text}"
        );
        assert!(
            text.contains("FUNDS-SHORT — second (and 1 earlier FUNDS-SHORT page(s))")
                && !text.contains("FUNDS-SHORT — first"),
            "{text}"
        );
        // Two CHAIN-UNREACHABLE pages before the last ten: one line for them.
        assert!(
            text.contains("— 1 (and 1 earlier CHAIN-UNREACHABLE page(s))"),
            "{text}"
        );
        assert_eq!(acked.unacked, 0);
        assert!(
            acked.shown.iter().all(|(_, _, new)| *new),
            "{:?}",
            acked.shown
        );
        // Once acknowledged, nothing older is shown again.
        assert_eq!(pages_report_at(&dir, true, now).shown.len(), PAGES_SHOWN);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A clock that ran ahead and was corrected: the acknowledgement on file is ahead of now, the
    /// pages logged since are stamped just after it, and `--ack` still acknowledges them (it used
    /// to write nothing, so `status` exited 2 until real time caught up).
    #[test]
    fn pages_after_a_corrected_clock_can_be_acknowledged() {
        let dir =
            std::env::temp_dir().join(format!("zkminer-status-ahead-ack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = 1_900_000_000i64;
        let ahead = now + 30 * 86_400;
        crate::logging::write_ack(&dir, ahead).unwrap();
        let stamp = crate::logging::page_stamp(&dir, now);
        crate::logging::append_page(
            &dir,
            &format!("{stamp} PAGE: LOCK-AT-RISK 0x1 — x"),
            1 << 20,
        )
        .unwrap();
        let before = pages_report_at(&dir, false, now);
        assert_eq!(before.unacked, 1);
        assert!(
            before
                .lines
                .iter()
                .any(|l| l.contains("ahead of this clock")),
            "{:?}",
            before.lines
        );
        let acked = pages_report_at(&dir, true, now);
        assert_eq!(acked.unacked, 0, "{:?}", acked.lines);
        assert_eq!(crate::logging::read_ack(&dir), ahead + 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review 6 D1: the pages section from a fixture `pages.log`, acknowledgement, and the exit
    /// code (2 for an unacknowledged page or locks held with no miner, else 0).
    #[test]
    fn pages_and_the_exit_code() {
        let dir = std::env::temp_dir().join(format!("zkminer-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let quiet = local_with(false);
        let none = pages_report(&dir, false);
        assert_eq!(none.lines, ["Pages:          none"]);
        assert_eq!(exit_code(&quiet, &none), 0);
        std::fs::create_dir_all(&dir).unwrap();
        let mut log = String::new();
        for n in 0..12 {
            log.push_str(&format!(
                "2026-11-21T10:{n:02}:00Z PAGE: LOCK-LATE — job {n}\n"
            ));
        }
        std::fs::write(dir.join("pages.log"), &log).unwrap();
        let fresh = pages_report(&dir, false);
        assert_eq!(fresh.unacked, 12);
        // A header and the last ten.
        assert_eq!(fresh.lines.len(), 1 + PAGES_SHOWN);
        assert!(
            fresh.lines[0].contains("12 unacknowledged"),
            "{:?}",
            fresh.lines
        );
        assert!(fresh.lines[1].contains("[new]") && fresh.lines[1].contains("job 2"));
        assert_eq!(exit_code(&quiet, &fresh), 2);
        let acked = pages_report(&dir, true);
        assert_eq!(acked.unacked, 0);
        assert_eq!(exit_code(&quiet, &acked), 0);
        assert_eq!(pages_report(&dir, false).unacked, 0);
        // Acknowledged up to the latest page shown, not to now: one logged after the read is
        // still unacknowledged (one stamped the same second as the latest shown is covered: page
        // times are whole seconds).
        let last = chrono::DateTime::parse_from_rfc3339("2026-11-21T10:11:00Z")
            .unwrap()
            .timestamp();
        assert_eq!(crate::logging::read_ack(&dir), last);
        log.push_str("2026-11-21T10:11:00Z PAGE: LOCK-LATE — same second\n");
        log.push_str("2026-11-21T10:11:01Z PAGE: LOCK-LATE — after\n");
        std::fs::write(dir.join("pages.log"), &log).unwrap();
        assert_eq!(pages_report(&dir, false).unacked, 1);
        // Never back: an acknowledgement past every page stays.
        crate::logging::write_ack(&dir, last + 100).unwrap();
        pages_report(&dir, true);
        assert_eq!(crate::logging::read_ack(&dir), last + 100);
        // Locks held with nothing to drive them: 2 even with every page acknowledged.
        let stranded = local_with(true);
        assert_eq!(exit_code(&stranded, &acked), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A line put into `pages.log` by anything but the miner is shown cleaned as the miner writes
    /// its own: no escape sequence, no bidi override, no URL path.
    #[test]
    fn page_lines_are_shown_cleaned() {
        let dir = std::env::temp_dir().join(format!("zkminer-status-clean-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("pages.log"),
            "2026-11-21T10:00:00Z PAGE: X \u{1b}]52;c;QUJD\u{7}\u{1b}[2J\u{202e}gnp \
             https://rpc.example.org/v2/KEY\n",
        )
        .unwrap();
        let pages = pages_report(&dir, false);
        let shown = pages.lines.join("\n") + &pages.shown[0].1;
        assert!(
            !shown.chars().any(|c| (c.is_control() && c != '\n')
                || zkminer_chain::programs::is_log_unsafe_format(c)),
            "{shown:?}"
        );
        assert!(!shown.contains("KEY"), "{shown}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn local_with(harmful: bool) -> Local {
        Local {
            lines: Vec::new(),
            harmful,
            live: usize::from(harmful),
            past: 0,
            running: Some(!harmful),
            journal_error: None,
        }
    }

    const HEMI: u128 = 1_000_000_000_000_000_000;

    fn chain_fixture() -> ChainReport {
        ChainReport {
            address: alloy_primitives::Address::repeat_byte(0xab),
            chain_id: 743111,
            dev_banner: None,
            guard: Vec::new(),
            hemi_code_host: None,
            deployment: Ok(()),
            eth: Ok(alloy_primitives::U256::from(50_000_000_000_000_000u128)),
            gas_need: 1_030_000_000_000_000,
            gas_per_lock: 41_200_000_000_000_000,
            hemi: Err("rpc down".into()),
            per_claim: 100 * HEMI,
            stake_fraction: 0.5,
            stake: Ok(zkminer_chain::staking::StakeInfo {
                total_staked: 400 * HEMI,
                locked_collateral: 100 * HEMI,
                available_collateral: 300 * HEMI,
                unstake_amount: 0,
                unstake_request_time: 0,
                deposit_block: 7_300_000,
                read_block: None,
            }),
            exit: Ok(zkminer_chain::exit::ExitState {
                total_staked: 400 * HEMI,
                locked_collateral: 100 * HEMI,
                available_collateral: 300 * HEMI,
                pending_unstake: 0,
                unstake_requested_at: 0,
                last_activity_at: 0,
                withdrawable_payouts: Some(alloy_primitives::U256::from(5 * HEMI)),
                chain_time: 1_900_000_000,
            }),
            stats: Ok(zkminer_chain::staking::ProverStatistics {
                jobs_fulfilled: 7,
                jobs_slashed: 0,
                jobs_released: 1,
                total_earned: 140 * HEMI,
                first_fulfillment_at: 0,
                last_fulfillment_at: 0,
            }),
            latched: false,
            latch_lines: vec!["clear".into()],
            block: Ok(7_400_000),
        }
    }

    /// The chain's text: the lines `status` has always printed, from the report.
    #[test]
    fn the_chain_text_is_the_status_text() {
        let c = chain_fixture();
        let text = c.text().join("\n");
        let address = format!("Prover Address: {}", c.address);
        for want in [
            address.as_str(),
            "Network:        Hemi testnet (chain 743111)",
            "Deployment:     verified",
            "ETH Balance:    0.050 ETH",
            "HEMI Balance:   Error: rpc down",
            "Total Staked:       400.000 HEMI",
            "Lock cap:           200.000 HEMI held at once (50% of the stake",
            "Jobs at once:       2 at the 100.000 HEMI floor",
            "Free now:           <= 3 more claim(s) at the 100.000 HEMI floor",
            "Deposit Block:      7300000",
            "Payouts held:       5.000 HEMI",
            "Jobs Fulfilled:     7",
            "Slash latch:        clear",
            "\nCurrent Block:      7400000",
        ] {
            assert!(text.contains(want), "{want:?} missing:\n{text}");
        }
    }

    /// `status --json`: one document with every section, wei as decimal strings, the exit code.
    #[test]
    fn the_json_shape() {
        let dir = std::env::temp_dir().join(format!("zkminer-status-json-{}", std::process::id()));
        let pages = pages_report(&dir, false);
        let chain: Result<ChainReport> = Ok(chain_fixture());
        let v = status_json(
            &local_with(false),
            Some(Vec::new()),
            Some("2026-12-09T08:00:00+00:00"),
            &pages,
            &chain,
            0,
        );
        for key in [
            "locks",
            "benchmark",
            "pages",
            "chain",
            "chain_error",
            "exit_code",
        ] {
            assert!(v.get(key).is_some(), "{key}: {v}");
        }
        assert_eq!(v["locks"]["miner_running"], true);
        assert!(v["locks"]["list"].is_array());
        assert!(v["benchmark"]["age_days"].as_i64().unwrap() >= 12);
        assert_eq!(v["pages"]["unacknowledged"], 0);
        let c = &v["chain"];
        assert_eq!(c["chain_id"], 743111);
        assert_eq!(c["deployment"]["verified"], true);
        assert_eq!(c["eth_balance_wei"], "50000000000000000");
        assert_eq!(c["gas"]["short"], false);
        assert_eq!(c["hemi_balance_error"], "rpc down");
        assert_eq!(c["stake"]["total_staked_wei"], (400 * HEMI).to_string());
        assert_eq!(c["stake"]["lock_cap_wei"], (200 * HEMI).to_string());
        assert_eq!(c["stake"]["jobs_at_once"], 2);
        assert_eq!(
            c["stake"]["stake_for_gpus_wei"][0],
            (100 * HEMI).to_string()
        );
        assert_eq!(c["stake"]["free_claims_at_floor"], "3");
        assert_eq!(
            c["unstake_and_payouts"]["payouts_held_wei"],
            (5 * HEMI).to_string()
        );
        assert_eq!(c["stats"]["jobs_fulfilled"], 7);
        assert_eq!(c["slash_latch"]["tripped"], false);
        assert_eq!(c["block"], 7_400_000);
        assert_eq!(v["exit_code"], 0);
        // A chain that could not be read: its error, no chain section.
        let failed: Result<ChainReport> = Err(anyhow::anyhow!(
            "connect https://rpc.example.com/v2/SECRETKEY failed"
        ));
        let v = status_json(&local_with(true), None, None, &pages, &failed, 2);
        assert!(v["chain"].is_null());
        let e = v["chain_error"].as_str().unwrap();
        assert!(
            e.contains("rpc.example.com") && !e.contains("SECRETKEY"),
            "{e}"
        );
        assert_eq!(v["locks"]["unattended"], true);
        assert!(v["locks"].get("list").is_none());
        assert_eq!(v["exit_code"], 2);
    }

    /// A floor of 1 wei under 20 HEMI free gives a count past u64: `status --json` still prints it
    /// (as a string) instead of panicking.
    #[test]
    fn a_tiny_floor_does_not_break_the_json() {
        let mut c = chain_fixture();
        c.per_claim = 1;
        if let Ok(s) = c.stake.as_mut() {
            s.available_collateral = 20 * HEMI;
        }
        let v = c.json();
        assert_eq!(v["stake"]["free_claims_at_floor"], (20 * HEMI).to_string());
    }

    /// A chain read's error keeps its text but no URL's path, query or userinfo (where RPC
    /// providers put the API key), in the context chain too, so neither the text nor the JSON
    /// report carries the key.
    #[test]
    fn read_errors_keep_no_rpc_key() {
        let e =
            anyhow::anyhow!("error sending request for url (https://u:pw@h.example/v2/KEY?k=KEY2)")
                .context("Failed to get prover stake");
        for chain in [false, true] {
            let text = read_error(&e, chain);
            assert!(!text.contains("KEY") && !text.contains("u:pw"), "{text}");
        }
        let full = read_error(&e, true);
        assert!(
            full.contains("Failed to get prover stake") && full.contains("https://h.example"),
            "{full}"
        );
        let mut c = chain_fixture();
        c.deployment = Err(read_error(&e, true));
        c.exit = Err(read_error(&e, true));
        let v = c.json().to_string();
        assert!(!v.contains("KEY"), "{v}");
    }

    /// A lying RPC's error message reaches the text report with no terminal escapes.
    #[test]
    fn read_errors_carry_no_terminal_escapes() {
        let e = anyhow::anyhow!("execution reverted: \u{1b}]52;c;QUFB\u{7}\u{1b}[2J")
            .context("Failed to get ETH balance");
        for chain in [false, true] {
            let text = read_error(&e, chain);
            assert!(!text.chars().any(char::is_control), "{text:?}");
        }
        assert!(read_error(&e, true).contains("]52;c;QUFB"));
    }

    /// A chain error returned to main carries no terminal escapes from the RPC's own text, nor its
    /// URL's key.
    #[test]
    fn a_chain_error_is_returned_cleaned() {
        let e = anyhow::anyhow!("rpc said \u{1b}]52;c;QUJD\u{7}\u{1b}[2J boom")
            .context("Failed to query RPC chain_id at startup at https://rpc.example/key123");
        let shown = format!("{:?}", cleaned_error(&e));
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\u{7}'),
            "{shown:?}"
        );
        assert!(
            shown.contains("boom") && !shown.contains("key123"),
            "{shown}"
        );
    }
}
