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
                    "Held locks:     unknown: the job journal could not be read ({e})"
                )],
                harmful: false,
            }
        }
    };
    let live: Vec<u64> = journal
        .iter()
        .filter(|e| e.lock_deadline == 0 || e.lock_deadline > now)
        .map(|e| e.lock_deadline)
        .collect();
    let past = journal.iter().count() - live.len();
    let mut lines = Vec::new();
    if live.is_empty() && past == 0 {
        lines.push("Held locks:     none".to_string());
        return Local {
            lines,
            harmful: false,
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
    let harmful = running == Some(false) && !live.is_empty();
    match running {
        Some(true) => lines.push("Miner:          running here, driving them".to_string()),
        Some(false) if live.is_empty() => {
            lines.push("Miner:          not running here".to_string())
        }
        Some(false) => lines.push(format!(
            "Miner:          [!] NOT running here: nothing drives them{by}, or they are slashed"
        )),
        None => lines.push("Miner:          unknown (miner.lock could not be checked)".to_string()),
    }
    Local { lines, harmful }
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

/// [`Local`] for this home now.
pub(crate) fn local() -> Local {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    held_locks(
        &crate::journal::JobJournal::peek_checked(),
        now,
        super::stop::instance_running().ok(),
    )
}

/// The recent pages (`pages.log`, review 6 D1), and how many are unacknowledged.
pub(crate) struct Pages {
    pub lines: Vec<String>,
    pub unacked: usize,
}

/// How many of the pages shown at most.
const PAGES_SHOWN: usize = 10;

/// [`Pages`] from the logs directory `dir` at `now` (unix seconds); `ack` acknowledges them first.
pub(crate) fn pages_report(dir: &Path, ack: bool, now: i64) -> Pages {
    use crate::logging;
    let pages = logging::read_pages(dir);
    let mut acked = logging::read_ack(dir);
    let mut lines = Vec::new();
    if ack {
        match logging::write_ack(dir, now) {
            Ok(()) => acked = now,
            Err(e) => lines.push(format!("Pages:          could not acknowledge them: {e}")),
        }
    }
    let unacked = pages.iter().filter(|(at, _)| *at > acked).count();
    if pages.is_empty() {
        lines.push("Pages:          none".to_string());
        return Pages { lines, unacked };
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
    for (at, line) in &pages[first..] {
        lines.push(format!(
            "  {} {line}",
            if *at > acked { "[new]" } else { "     " }
        ));
    }
    Pages { lines, unacked }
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
) -> Result<()> {
    println!("zkminer status");
    println!("══════════════════════════════════════════════════");
    // This home's own state first: it needs no chain, and an operator moving a service checks it.
    let local = local();
    for line in &local.lines {
        println!("{line}");
    }
    if locks {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        for line in lock_lines(&crate::journal::JobJournal::peek_checked(), now) {
            println!("{line}");
        }
    }
    println!(
        "{}",
        benchmark_age_line(saved_benchmark_timestamp().as_deref(), chrono::Utc::now())
    );
    let pages = pages_report(
        &crate::logging::logs_dir(),
        ack,
        chrono::Utc::now().timestamp(),
    );
    for line in &pages.lines {
        println!("{line}");
    }
    let chain = chain_status(config_path, address).await;
    match exit_code(&local, &pages) {
        0 => chain,
        code => {
            if let Err(e) = &chain {
                eprintln!("Error: {}", super::simulate::redact_urls(&format!("{e:#}")));
            }
            use std::io::Write;
            let _ = std::io::stdout().flush();
            std::process::exit(code)
        }
    }
}

/// The chain's half of `zkminer status`: as `address` when given (a watch-only client: no key is
/// read and nothing can be sent), else as the configured key's address.
async fn chain_status(
    config_path: Option<&Path>,
    address: Option<alloy_primitives::Address>,
) -> Result<()> {
    let config = ZkMinerConfig::load_for(config_path, zkminer_config::ConfigUse::Chain)?;
    config.validate_for_chain()?;
    let client = match address {
        Some(address) => ChainClient::new_watch_only(&config, address).await?,
        None => {
            ChainClient::new(&config, load_signer(&config.wallet).context(NO_KEY_HINT)?).await?
        }
    };
    if let Some(banner) = config.dev_mode_banner() {
        println!("!! {banner} !!");
        println!("══════════════════════════════════════════════════");
    }
    let guard = client.elf_fetcher().guard_warnings();
    for line in &guard {
        println!("!! {line}");
    }
    if !guard.is_empty() {
        println!("══════════════════════════════════════════════════");
    }
    println!("Prover Address: {}", client.address);
    println!(
        "Network:        {} (chain {})",
        match zkminer_chain::deployment::known_deployment(client.chain_id) {
            Some(_) if client.chain_id == zkminer_chain::staking::TESTNET_CHAIN_ID =>
                "Hemi testnet",
            Some(_) => "a known deployment",
            None => "no known deployment",
        },
        client.chain_id
    );
    match client.elf_fetcher().hemi_code() {
        Some(r) => println!("hemi-code ELFs: read through {}", r.host()),
        None => println!("hemi-code ELFs: skipped ([artifacts] rpc_url is not set)"),
    }
    // The check `zkminer run` makes before it claims, and `stake` before it sends.
    match client.verify_deployment().await {
        Ok(_) => println!("Deployment:     verified"),
        Err(e) => {
            println!("Deployment:     NOT verified, so `zkminer run` and `stake` refuse it: {e:#}")
        }
    }

    // ETH balance, and what it has to cover (the miner's claim gate's figure, `gas::claim_need`).
    let eth = client.get_eth_balance().await;
    match &eth {
        Ok(balance) => {
            let eth = format_wei(*balance);
            println!("ETH Balance:    {} ETH", eth);
        }
        Err(e) => println!("ETH Balance:    Error: {}", e),
    }
    let need = client.claim_gas_need(0).await;
    let per_lock =
        zkminer_chain::gas::reserve_per_lock(client.fulfill_gas_limit, client.fee_ceiling);
    for line in gas_lines(
        eth.ok().map(|b| u128::try_from(b).unwrap_or(u128::MAX)),
        need,
        per_lock,
        client.address,
    ) {
        println!("{line}");
    }

    // HEMI balance
    match client.get_hemi_balance(client.address).await {
        Ok(balance) => {
            let hemi = format_u256_token(balance);
            println!("HEMI Balance:   {} HEMI", hemi);
        }
        Err(e) => println!("HEMI Balance:   Error: {}", e),
    }

    // Floor on what a claim locks. The contract minimum is a LOWER bound (a real claim
    // reserves at the auction's max_price, so it locks more), which keeps the derived
    // "slots fundable" optimistic rather than alarmist — the right bias for a status line.
    let per_claim = client.get_min_collateral_amount().await.unwrap_or(0);

    // Stake info
    match client.get_stake_info(client.address).await {
        Ok(stake) => {
            println!();
            println!("Staking");
            println!("──────────────────────────────────────────────────");
            println!(
                "Total Staked:       {} HEMI",
                format_token(stake.total_staked)
            );
            println!(
                "Locked Collateral:  {} HEMI",
                format_token(stake.locked_collateral)
            );
            println!(
                "Available:          {} HEMI",
                format_token(stake.available_collateral)
            );
            // What `run` lets every lock it holds come to together (`[prover]
            // max_locked_stake_fraction`): a job that would take them over it waits.
            let lock_cap = super::run::collateral::CapPolicy {
                fraction: config.prover.max_locked_stake_fraction,
                floor: per_claim,
            }
            .cap(stake.total_staked);
            if let Some(cap) = lock_cap {
                println!(
                    "Lock cap:           {} HEMI held at once ({:.0}% of the stake, \
                     [prover] max_locked_stake_fraction)",
                    format_token(cap),
                    config.prover.max_locked_stake_fraction * 100.0
                );
            }
            // Derived verdict: `status` printed the three numbers and left the division to
            // the reader, which is how a 4.25 HEMI shortfall idled a GPU unnoticed.
            // How many jobs the stake lets the miner hold at once, by the caps it applies (H21):
            // at the floor, which is what a claim locks while `ceil(max_price x bps / 10,000)` is
            // under it (most testnet jobs). From two jobs on the stake must be twice what they lock.
            for line in super::stake::stake_guidance(
                stake.total_staked,
                per_claim,
                config.prover.max_locked_stake_fraction,
            ) {
                println!("{line}");
            }
            // Reported as ADDITIONAL slots: from chain alone a live lock is indistinguishable
            // from a stranded one, so `locked / per_claim` would print a healthy "2 of 2" on a
            // starving wallet. `per_claim` is the floor, a lower bound on what a claim locks (a
            // claim reserves at the auction's max_price, under the job's own rate), so this is a
            // ceiling: say so.
            if let Some(extra) = stake.available_collateral.checked_div(per_claim) {
                println!(
                    "Free now:           <= {} more claim(s) at the {} HEMI floor (free stake only)",
                    extra,
                    format_token(per_claim)
                );
                if extra == 0 {
                    println!(
                        "                    [!] cannot fund even a minimum claim — stake more"
                    );
                }
            }

            if stake.deposit_block > 0 {
                // Contract stores the deposit block number (not a timestamp).
                println!("Deposit Block:      {}", stake.deposit_block);
            }
        }
        Err(e) => println!("\nStaking info:   Error: {}", e),
    }
    // The way out: a pending unstake and payouts the router holds (the stake lines are above).
    match client.get_exit_state(client.address).await {
        Ok(exit) => {
            for line in super::unstake::describe_exit(&exit) {
                println!("{line}");
            }
        }
        Err(e) => println!("Unstake/payouts:    Error: {e:#}"),
    }

    // Prover stats
    match client.get_prover_stats(client.address).await {
        Ok(stats) => {
            println!();
            println!("Statistics");
            println!("──────────────────────────────────────────────────");
            println!("Jobs Fulfilled:     {}", stats.jobs_fulfilled);
            println!("Jobs Slashed:       {}", stats.jobs_slashed);
            println!("Jobs Released:      {}", stats.jobs_released);
            println!(
                "Total Earned:       {} HEMI",
                format_token(stats.total_earned)
            );
        }
        Err(e) => println!("\nProver stats:   Error: {}", e),
    }

    // The slash latch: while it is tripped `run` claims nothing new, and this exits 2 so a cron or
    // monitoring check can alert on it.
    let (latched, lines) = super::run::slash_latch::describe(client.chain_id, client.address);
    println!();
    for (i, line) in lines.iter().enumerate() {
        let label = if i == 0 { "Slash latch:" } else { "" };
        println!("{label:<20}{line}");
    }

    // Block number
    match client.get_block_number().await {
        Ok(block) => println!("\nCurrent Block:      {}", block),
        Err(e) => println!("\nBlock number:   Error: {}", e),
    }

    if latched {
        std::process::exit(2);
    }
    Ok(())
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

    /// Review 6 D1: the pages section from a fixture `pages.log`, acknowledgement, and the exit
    /// code (2 for an unacknowledged page or locks held with no miner, else 0).
    #[test]
    fn pages_and_the_exit_code() {
        let dir = std::env::temp_dir().join(format!("zkminer-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let quiet = Local {
            lines: Vec::new(),
            harmful: false,
        };
        let none = pages_report(&dir, false, 1_900_000_000);
        assert_eq!(none.lines, ["Pages:          none"]);
        assert_eq!(exit_code(&quiet, &none), 0);
        std::fs::create_dir_all(&dir).unwrap();
        let mut log = String::new();
        for n in 0..12 {
            log.push_str(&format!(
                "2026-11-21T10:{n:02}:00Z PAGE: LOCK-LATE — job {n}\n"
            ));
        }
        std::fs::write(dir.join("pages.log"), log).unwrap();
        let fresh = pages_report(&dir, false, 1_900_000_000);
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
        let acked = pages_report(&dir, true, 1_900_000_000);
        assert_eq!(acked.unacked, 0);
        assert_eq!(exit_code(&quiet, &acked), 0);
        assert_eq!(pages_report(&dir, false, 1_900_000_001).unacked, 0);
        // Locks held with nothing to drive them: 2 even with every page acknowledged.
        let stranded = Local {
            lines: Vec::new(),
            harmful: true,
        };
        assert_eq!(exit_code(&stranded, &acked), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
