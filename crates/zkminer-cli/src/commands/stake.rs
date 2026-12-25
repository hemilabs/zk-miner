//! `zkminer stake <AMOUNT>` — add collateral so more GPU slots can be funded.
//!
//! WHY THIS EXISTS: on 2026-08-08 this miner ran at half throughput for hours because
//! available collateral was 295.75 HEMI against the 300.00 needed to fund two concurrent
//! claims — short by 4.25, with 444,804 HEMI idle in the wallet. The remedy already existed
//! in the chain layer (`ChainClient::approve_and_stake`) but was reachable only from the TUI
//! first-run wizard, hardcoded to 100 HEMI. Doing it by hand meant knowing that the ABI is
//! `stake(address,uint128)` — passing `uint256` produces a transaction that silently does
//! nothing — and that an ERC-20 approve is needed first because the allowance starts at zero.
//!
//! This command is the whole remedy in one line, with the units handled.

use anyhow::{Context, Result};
use std::path::Path;
use zkminer_chain::client::ChainClient;
use zkminer_config::wallet::load_signer;
use zkminer_config::ZkMinerConfig;

use super::signer_guard;

/// 1 HEMI in wei.
const WEI_PER_HEMI: u128 = 1_000_000_000_000_000_000;

pub(crate) fn fmt_hemi(wei: u128) -> String {
    format!("{:.3}", wei as f64 / WEI_PER_HEMI as f64)
}

/// Balances come back as U256; render them in HEMI like everything else on screen.
fn fmt_u256_hemi(v: alloy::primitives::U256) -> String {
    // Saturate rather than panic: a balance beyond u128 is not representable here, and a
    // display path must never abort a staking command.
    let as_u128 = u128::try_from(v).unwrap_or(u128::MAX);
    fmt_hemi(as_u128)
}

/// Parse a decimal HEMI amount into wei.
///
/// Deliberately takes HEMI, not wei: an operator reading "short 4.25 HEMI" should be able to
/// type `zkminer stake 10`. Accepting wei here would invite `zkminer stake 500` to mean 500
/// wei — a 1e18 error that looks like success and stakes nothing measurable.
pub(crate) fn parse_hemi(s: &str) -> Result<u128> {
    let s = s.trim();
    if s.is_empty() {
        anyhow::bail!("empty amount");
    }
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if frac.len() > 18 {
        anyhow::bail!("more than 18 decimal places");
    }
    let whole: u128 = whole
        .parse()
        .with_context(|| format!("not a number: {s:?}"))?;
    let mut wei = whole
        .checked_mul(WEI_PER_HEMI)
        .context("amount too large")?;
    if !frac.is_empty() {
        let padded = format!("{frac:0<18}");
        let frac_wei: u128 = padded.parse().context("bad fractional part")?;
        wei = wei.checked_add(frac_wei).context("amount too large")?;
    }
    if wei == 0 {
        anyhow::bail!("amount must be greater than zero");
    }
    Ok(wei)
}

/// The collateral rate the guidance assumes for a job (150%, the adapters' default): a job locks the
/// floor up to `floor x 10,000 / this` of maximum price.
const USUAL_COLLATERAL_BPS: u128 = 15_000;

/// What a stake buys at the deployment's `floor` (H21), from the miner's own caps
/// (`collateral::stake_for_slots_under`): how many jobs `total_staked` lets it hold at once, the stake
/// for one to four GPUs, and what to stake for one more. Lines for `status` and `stake --dry-run`.
pub(crate) fn stake_guidance(total_staked: u128, floor: u128, stake_fraction: f64) -> Vec<String> {
    let Some(g) = guidance_figures(total_staked, floor, stake_fraction) else {
        return Vec::new();
    };
    use super::run::collateral;
    let mut lines = vec![
        format!(
            "Jobs at once:       {} at the {} HEMI floor (what the stake and the lock caps admit)",
            g.jobs_at_once,
            fmt_hemi(floor)
        ),
        format!(
            "Stake for GPUs:     1: {}, 2: {}, 3: {}, 4: {} HEMI (a job locks the floor up to a {} \
             HEMI maximum price at {}%; dearer jobs lock more)",
            fmt_hemi(g.stake_for_gpus[0]),
            fmt_hemi(g.stake_for_gpus[1]),
            fmt_hemi(g.stake_for_gpus[2]),
            fmt_hemi(g.stake_for_gpus[3]),
            fmt_hemi(collateral::floor_price_limit(floor, USUAL_COLLATERAL_BPS)),
            USUAL_COLLATERAL_BPS / 100,
        ),
    ];
    lines.push(format!(
        "{:<20}`zkminer stake {}`",
        format!("For {} at once:", g.jobs_at_once + 1),
        zkminer_chain::staking::fmt_hemi_ceil(g.more_for_one_more)
    ));
    lines
}

/// The figures behind [`stake_guidance`] (`None` while the floor is unknown, 0): how many jobs
/// the stake holds at once at the floor, the stake for 1 to 4 GPUs, and what to add for one more
/// job at once, in wei.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GuidanceFigures {
    pub jobs_at_once: usize,
    pub stake_for_gpus: [u128; 4],
    pub more_for_one_more: u128,
}

pub(crate) fn guidance_figures(
    total_staked: u128,
    floor: u128,
    stake_fraction: f64,
) -> Option<GuidanceFigures> {
    use super::run::collateral;
    if floor == 0 {
        return None;
    }
    let (job, stake) = collateral::advice_policies(stake_fraction, floor);
    let for_n = |n: usize| collateral::stake_for_slots_under(n, floor, job, stake);
    let now = collateral::slots_for_stake(total_staked, floor, job, stake);
    Some(GuidanceFigures {
        jobs_at_once: now,
        stake_for_gpus: [for_n(1), for_n(2), for_n(3), for_n(4)],
        more_for_one_more: for_n(now + 1).saturating_sub(total_staked),
    })
}

/// The locks this home's job journal keeps for the next miner start (`journal`, at `now`, unix
/// seconds): each may still need its fulfil sent, so a stake made with the miner stopped keeps
/// their gas as a running miner's does (`approve_and_stake_beside_locks`). A journal that could
/// not be read is refused (it may hold such locks), unless `force`: then none are counted.
fn journal_locks_for_stake(
    journal: &std::result::Result<crate::journal::JobJournal, String>,
    now: u64,
    force: bool,
) -> Result<usize> {
    let local = super::status::held_locks(journal, now, Some(false));
    match local.journal_error {
        None => {
            if local.live > 0 {
                println!(
                    "Held locks:     {} kept in the job journal for the next start: the stake \
                     keeps the ETH their fulfils need",
                    local.live
                );
            }
            Ok(local.live)
        }
        Some(e) if force => {
            println!(
                "WARNING: the job journal could not be read ({e}); --force stakes without keeping \
                 gas for any lock it holds."
            );
            Ok(0)
        }
        Some(e) => anyhow::bail!(
            "the job journal ({}) could not be read ({e}): it may hold locks whose fulfils need the \
             key's ETH, which a stake could spend. Nothing was sent. Fix or move the file, or run \
             again with --force to stake without keeping that gas.",
            crate::journal::JobJournal::default_path().display()
        ),
    }
}

pub async fn run(
    config_path: Option<&Path>,
    amount: String,
    dry_run: bool,
    force: bool,
    yes: bool,
) -> Result<()> {
    let wei = parse_hemi(&amount)?;

    let config = ZkMinerConfig::load_for(config_path, zkminer_config::ConfigUse::Chain)?;
    config.validate_for_chain()?;
    let signer = load_signer(&config.wallet)?;
    let client = ChainClient::new(&config, signer).await?;
    // The check `zkminer run` makes: a stale config would otherwise stake into an abandoned stack.
    signer_guard::verify_deployment(&client).await?;

    // Read the before-state so the operator can see the change rather than trust it.
    let before = client.get_stake_info(client.address).await.ok();
    let balance = client.get_hemi_balance(client.address).await?;
    let per_claim = client.get_min_collateral_amount().await.unwrap_or(0);

    println!("Stake");
    println!("──────────────────────────────────────────────────");
    println!("Account:        {:?}", client.address);
    println!("Amount:         {} HEMI", fmt_hemi(wei));
    // Format it: printing raw wei here would be the exact unit confusion this command
    // exists to prevent, in the command's own output.
    println!("Wallet HEMI:    {} HEMI", fmt_u256_hemi(balance));
    if let Some(b) = &before {
        println!("Staked now:     {} HEMI", fmt_hemi(b.total_staked));
        println!("Available now:  {} HEMI", fmt_hemi(b.available_collateral));
    }

    // A miner in this home sends with this home's key: the stake is asked of it, not sent from here
    // (see `stake_request`). `--force` does not change that.
    let miner_running = super::stop::instance_running()?
        && super::run::instance_lock_holder().as_deref() == Some("miner");

    if dry_run {
        println!();
        println!("--dry-run: nothing sent.");
        if miner_running {
            println!(
                "A miner is running here: without --dry-run this asks it to stake (at most what \
                 holds its claims back, or the stake for one more job at once)."
            );
        }
        // Do NOT eth_call the stake as a "check": `stake` is access-controlled, and a call
        // without an explicit `from` is made from the zero address, so it reverts
        // Unauthorized() even when the real transaction would succeed. A pre-flight that
        // fails on every healthy input is worse than none. (The real stake is pre-checked from
        // the prover's own address once its approve has landed: `approve_and_stake`.)
        //
        // What the stake buys, before and after, from the caps the miner applies: a claim locks at
        // least the floor (`per_claim`, 100 HEMI on 743111), and from two jobs at once the stake
        // must be twice what they lock.
        if per_claim > 0 {
            let staked = before.as_ref().map_or(0, |b| b.total_staked);
            let (job, stake) = super::run::collateral::advice_policies(
                config.prover.max_locked_stake_fraction,
                per_claim,
            );
            let now = super::run::collateral::slots_for_stake(staked, per_claim, job, stake);
            let after = super::run::collateral::slots_for_stake(
                staked.saturating_add(wei),
                per_claim,
                job,
                stake,
            );
            println!(
                "Jobs at once:   {now} -> {after}, each at the {} HEMI floor",
                fmt_hemi(per_claim)
            );
            // The per-GPU figures (the first line restates the count above; the last is "for one
            // more", which a dry run of a chosen amount does not need).
            if let Some(line) =
                stake_guidance(staked, per_claim, config.prover.max_locked_stake_fraction).get(1)
            {
                println!("{line}");
            }
            println!(
                "These are for jobs at the floor: a dearer job locks more, so size the stake from the \
                 shortfall the miner reports when it shows one."
            );
        }
        return Ok(());
    }

    if miner_running {
        return super::stake_request::ask_running_miner(&client, wei, yes).await;
    }

    // ── D1: cross-process nonce guard (see `signer_guard`) ────────────────────────
    let key_check = signer_guard::ensure_key_is_free(&client, force).await?;
    // Locks a stopped miner kept in the journal for its next start: their fulfils need the gas.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let held = journal_locks_for_stake(&crate::journal::JobJournal::peek_checked(), now, force)?;

    // ── D5: confirm an irreversible commitment ───────────────────────────────────
    // Exit is requestUnstake -> 7-day cooldown -> withdrawUnstaked, not immediate. The only
    // other bound on a fat-fingered extra digit is the wallet balance.
    signer_guard::confirm(
        &format!(
            "Stake {} HEMI? Unstaking takes 7 days (`zkminer unstake`, then `zkminer withdraw`).",
            fmt_hemi(wei)
        ),
        yes,
    )?;
    signer_guard::recheck_after_prompt(&client, &key_check).await?;

    println!();
    println!("Approving (if needed) and staking...");
    // `approve_and_stake` owns the whole sequence: balance pre-flight before any approval,
    // approve only when the allowance is short, then `stake(address,uint128)`, and — if the
    // stake reverts after an approval landed — revoking the residual allowance so no dangling
    // approval is left behind.
    // Deliberately NOT "no funds moved": on the unobserved-receipt path no receipt is ever
    // printed and the tx may still mine, so that phrasing is the retry invitation that
    // double-stakes behind a delayed unstake. StakeUnobserved carries its own honest
    // "MAY STILL BE PENDING" wording; only genuinely terminal errors (insufficient balance,
    // a mined revert) are definitive, and those say so themselves.
    let stake_tx = client
        .approve_and_stake_beside_locks(wei, held)
        .await
        .context("stake did not complete")?;

    // Read before the stake below, so the slash latch's next range starts after this transaction.
    let block = client.get_block_number().await.ok();
    // The new total, read at the block the stake was mined in: what is said of the stake below
    // comes from this read alone (`stake_report`).
    let pinned = staked_at_receipt(&client, stake_tx).await;
    let latest = client.get_stake_info(client.address).await;
    if let (Some(b), Ok(after)) = (&before, &latest) {
        super::run::slash_latch::rebaseline_after_own_tx(
            client.chain_id,
            client.address,
            (b.total_staked, b.unstake_amount),
            // The total this stake makes, not the latest answer: a fall the latest answer hides
            // (a slash meanwhile) is then still seen as one by the latch.
            (b.total_staked.saturating_add(wei), after.unstake_amount),
            block,
        );
    }
    println!();
    for line in stake_report(
        before.as_ref().map(|b| b.total_staked),
        wei,
        pinned,
        latest
            .as_ref()
            .ok()
            .map(|after| (after.total_staked, after.available_collateral)),
    ) {
        println!("{line}");
    }
    if let Err(e) = &latest {
        // The RPC's error text: no control character reaches the terminal, and no URL's key.
        println!(
            "(could not re-read stake info: {})",
            zkminer_chain::programs::clean_error_text(&format!("{e:#}"))
        );
    }
    // Staked, but a miner on this key would hold every claim for gas: say so now, not at `run`.
    if let Some(warning) = client.eth_short_of_a_claim().await {
        println!();
        println!("WARNING: {warning}");
    }
    Ok(())
}

/// How many times the staked total is read at the stake's block, and the wait between tries: a
/// replica a block or two behind its own receipt catches up in a few seconds.
const PINNED_TOTAL_TRIES: u32 = 4;
const PINNED_TOTAL_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// The staked total as of the block the stake `stake_tx` was mined in; `None` when it could not be
/// read there (no hash, no receipt from the replica that answered, or one that has not reached that
/// block and so fails a read pinned to it). A read at whatever block the endpoint serves next is no
/// substitute: behind a load balancer the receipt can come from a replica that has the block and
/// the total from one that has not, which answers with the total from before the stake.
async fn staked_at_receipt(
    client: &ChainClient,
    stake_tx: Option<alloy::primitives::TxHash>,
) -> Option<u128> {
    use alloy::providers::Provider;
    let tx = stake_tx?;
    for attempt in 0..PINNED_TOTAL_TRIES {
        if attempt > 0 {
            tokio::time::sleep(PINNED_TOTAL_WAIT).await;
        }
        let Ok(Some(receipt)) = client.provider.get_transaction_receipt(tx).await else {
            continue;
        };
        let Some(block) = receipt.block_number else {
            continue;
        };
        if let Ok(total) = client.get_total_staked_at(client.address, block).await {
            return Some(total);
        }
    }
    None
}

/// What `zkminer stake` says of a stake whose transaction is confirmed. `before`: the staked total
/// read before it; `pinned`: the total read at the block it was mined in ([`staked_at_receipt`]);
/// `latest`: the endpoint's latest answer, as (total staked, available collateral).
///
/// Only the pinned read judges the stake. It used to be the latest answer, and a lagging endpoint
/// then showed the total from before the stake with "the transaction succeeded but moved nothing —
/// check the amount": an invitation to stake a second time, behind a 7-day unstake. Without the
/// pinned read the new total is unknown, and is said to be.
fn stake_report(
    before: Option<u128>,
    amount: u128,
    pinned: Option<u128>,
    latest: Option<(u128, u128)>,
) -> Vec<String> {
    let mut lines = Vec::new();
    let Some(total) = pinned else {
        lines.push(
            "The stake transaction is confirmed, but the new staked total could not be read at \
             the block it was mined in (the endpoint's reads are behind its own receipts, or \
             failed)."
                .to_string(),
        );
        if let Some((latest_total, _)) = latest {
            lines.push(format!(
                "Staked:         {} HEMI by the endpoint's latest answer, which may be from before \
                 the stake",
                fmt_hemi(latest_total)
            ));
        }
        lines.push(
            "Do NOT stake again on the strength of that: the stake is in. `zkminer status` shows \
             the new total once the endpoint has caught up."
                .to_string(),
        );
        return lines;
    };
    lines.push(format!("Staked:         {} HEMI", fmt_hemi(total)));
    // The latest answer's other figures only when it is of the same state.
    if let Some((_, available)) = latest.filter(|(latest_total, _)| *latest_total == total) {
        lines.push(format!("Available:      {} HEMI", fmt_hemi(available)));
    }
    if let Some(before) = before {
        // Judged against the amount staked: the total before was read before the prompt, and the
        // stake can move meanwhile (a lock kept across the stop slashed at its deadline). A total
        // that is not `before + amount` is said as such, never as a stake that "moved nothing",
        // which invites staking a second time.
        let expected = before.saturating_add(amount);
        if total == expected {
            lines.push(format!("Change:         +{} HEMI staked", fmt_hemi(amount)));
        } else {
            let (more, by) = if total > expected {
                ("more", total - expected)
            } else {
                ("less", expected - total)
            };
            lines.push(format!(
                "Change:         the total is {} HEMI {more} than the {} HEMI before plus the {} \
                 HEMI staked: something else moved the stake meanwhile (a lock slashed, another \
                 stake change). Check `zkminer status`, and do NOT stake again on the strength of \
                 this line",
                fmt_hemi(by),
                fmt_hemi(before),
                fmt_hemi(amount)
            ));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A total that is not the one before plus the stake (a kept lock slashed meanwhile, by as
    /// much as the stake or by anything else) is said as such: never "moved nothing", never a
    /// reason to stake again.
    #[test]
    fn a_total_that_moved_otherwise_is_not_moved_nothing() {
        let hemi = |n: u128| n * WEI_PER_HEMI;
        for total in [450, 500, 590] {
            let lines =
                stake_report(Some(hemi(500)), hemi(100), Some(hemi(total)), None).join("\n");
            assert!(!lines.contains("moved nothing"), "{lines}");
            assert!(lines.contains("do NOT stake again"), "{lines}");
            assert!(!lines.contains("HEMI staked\n") || total == 600, "{lines}");
        }
        let lines = stake_report(Some(hemi(500)), hemi(100), Some(hemi(500)), None).join("\n");
        assert!(
            lines.contains(&format!("{} HEMI less", fmt_hemi(hemi(100)))),
            "{lines}"
        );
    }

    /// A stake confirmed in a block the endpoint's next read has not reached: the old total it
    /// answers with is neither the stake's result nor a reason to stake again.
    #[test]
    fn a_lagging_read_back_does_not_say_the_stake_moved_nothing() {
        let hemi = |n: u128| n * WEI_PER_HEMI;
        let text = |lines: Vec<String>| lines.join("\n");
        // The total at the stake's block is read; the latest answer still shows the old state.
        let pinned = text(stake_report(
            Some(hemi(300)),
            hemi(100),
            Some(hemi(400)),
            Some((hemi(300), hemi(5))),
        ));
        assert!(pinned.contains(&format!("Staked:         {} HEMI", fmt_hemi(hemi(400)))));
        assert!(pinned.contains(&format!("+{} HEMI staked", fmt_hemi(hemi(100)))));
        assert!(!pinned.contains("moved nothing"), "{pinned}");
        assert!(
            !pinned.contains("Available"),
            "figures of an older state: {pinned}"
        );
        // It could not be read there: unknown, said as unknown, with no change and no verdict.
        let unknown = text(stake_report(
            Some(hemi(300)),
            hemi(100),
            None,
            Some((hemi(300), hemi(5))),
        ));
        assert!(!unknown.contains("moved nothing"), "{unknown}");
        assert!(!unknown.contains("Change:"), "{unknown}");
        assert!(unknown.contains("Do NOT stake again"), "{unknown}");
        assert!(
            unknown.contains("may be from before the stake"),
            "{unknown}"
        );
        let unread = text(stake_report(Some(hemi(300)), hemi(100), None, None));
        assert!(unread.contains("Do NOT stake again") && !unread.contains("Staked:"));
        // The endpoint has caught up: its other figures are shown with the total.
        let fresh = text(stake_report(
            Some(hemi(300)),
            hemi(100),
            Some(hemi(400)),
            Some((hemi(400), hemi(105))),
        ));
        assert!(fresh.contains(&format!("Available:      {} HEMI", fmt_hemi(hemi(105)))));
        // A total that did not rise by the stake, by the read at its own block, is said.
        let nothing = text(stake_report(
            Some(hemi(300)),
            hemi(100),
            Some(hemi(300)),
            Some((hemi(300), hemi(5))),
        ));
        assert!(nothing.contains("HEMI less than"), "{nothing}");
    }

    #[test]
    fn parses_whole_and_fractional_hemi() {
        assert_eq!(parse_hemi("1").unwrap(), WEI_PER_HEMI);
        assert_eq!(parse_hemi("500").unwrap(), 500 * WEI_PER_HEMI);
        assert_eq!(parse_hemi("4.25").unwrap(), 4_250_000_000_000_000_000);
        assert_eq!(parse_hemi(" 10 ").unwrap(), 10 * WEI_PER_HEMI);
    }

    /// The shortfall the miner reports is a decimal like "4.25"; it must round-trip.
    #[test]
    fn parses_a_reported_shortfall() {
        assert_eq!(parse_hemi("4.250").unwrap(), 4_250_000_000_000_000_000);
    }

    #[test]
    fn rejects_junk_and_zero() {
        for bad in ["", "abc", "-1", "1.2.3", "0", "0.0"] {
            assert!(parse_hemi(bad).is_err(), "{bad:?} must be rejected");
        }
        assert!(parse_hemi("1.0000000000000000001").is_err(), ">18 decimals");
    }

    /// THE invariant tying step 1 to step 2: the shortfall the miner PRINTS must, when
    /// typed back into this command verbatim, cover the shortfall. `fmt_hemi` floors, so
    /// it renders S as S-e and staking it leaves the slot unfundable and the warning
    /// repeating with "short ~0.00". Only a ceiling closes the loop.
    #[test]
    fn a_printed_shortfall_typed_back_in_always_covers_it() {
        use zkminer_chain::staking::fmt_hemi_ceil;
        // Real shapes: the historical incident, and wei-granular Dutch-auction remainders
        // (per_claim is a ceil over a wei-granular price, so it is essentially never a
        // clean multiple of 0.01 HEMI — the general case, which is where floor fails).
        let cases = [
            4_250_000_000_000_000_000u128, // the 2026-08-08 incident: exactly 4.25
            1,                             // 1 wei short
            WEI_PER_HEMI - 1,              // just under 1 HEMI
            4_250_000_000_000_000_001,     // 4.25 + 1 wei -> floor says 4.25, short
            149_999_999_999_999_999_999,   // ~150, one wei under
            10_000_000_000_000_000_001,
            333_333_333_333_333_333,
        ];
        for shortfall in cases {
            let printed = fmt_hemi_ceil(shortfall);
            let staked = parse_hemi(&printed)
                .unwrap_or_else(|e| panic!("miner printed {printed:?}, unparseable: {e}"));
            assert!(
                staked >= shortfall,
                "printed {printed:?} = {staked} wei, short of {shortfall} wei — \
                 staking it leaves the slot unfundable and the warning repeating"
            );
        }
    }

    /// H21: what `status` prints of a stake, at the 100 HEMI floor and the default half.
    #[test]
    fn stake_guidance_names_the_figures_and_the_next_stake() {
        let floor = 100 * WEI_PER_HEMI;
        let lines = stake_guidance(250 * WEI_PER_HEMI, floor, 0.5);
        assert!(
            lines[0].contains("Jobs at once:       1 at the 100.000 HEMI floor"),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("1: 100.000, 2: 400.000, 3: 600.000, 4: 800.000 HEMI"),
            "{lines:?}"
        );
        assert_eq!(lines[2], "For 2 at once:      `zkminer stake 150.00`");
        assert!(stake_guidance(0, 0, 0.5).is_empty());
    }

    /// A whole-HEMI amount must never be mistaken for wei — the 1e18 error that looks like
    /// success and stakes nothing.
    #[test]
    fn treats_the_amount_as_hemi_not_wei() {
        assert_eq!(parse_hemi("500").unwrap(), 500_000_000_000_000_000_000);
        assert_ne!(parse_hemi("500").unwrap(), 500);
    }

    /// A stake made with the miner stopped keeps the gas of the locks the journal keeps for the
    /// next start (those before their cutoff); an unreadable journal is refused unless forced.
    #[test]
    fn a_stopped_miners_kept_locks_are_counted_for_the_stake() {
        use crate::journal::JobJournal;
        use alloy_primitives::B256;
        let now = 1_900_000_000;
        assert_eq!(
            journal_locks_for_stake(&Ok(JobJournal::default()), now, false).unwrap(),
            0
        );
        let mut j = JobJournal::default();
        j.record_claim_intent(B256::repeat_byte(1), now + 7_200, None);
        j.record_claim_intent(B256::repeat_byte(2), now + 60, None);
        j.record_claim_intent(B256::repeat_byte(3), now - 10, None);
        assert_eq!(journal_locks_for_stake(&Ok(j), now, false).unwrap(), 2);
        let unread = Err("denied".to_string());
        let e = journal_locks_for_stake(&unread, now, false).unwrap_err();
        assert!(format!("{e}").contains("Nothing was sent"), "{e}");
        assert_eq!(journal_locks_for_stake(&unread, now, true).unwrap(), 0);
    }
}
