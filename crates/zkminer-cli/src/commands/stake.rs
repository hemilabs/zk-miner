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
    client
        .approve_and_stake_beside_locks(wei, held)
        .await
        .context("stake did not complete")?;

    // Read before the stake below, so the slash latch's next range starts after this transaction.
    let block = client.get_block_number().await.ok();
    match client.get_stake_info(client.address).await {
        Ok(after) => {
            if let Some(b) = &before {
                super::run::slash_latch::rebaseline_after_own_tx(
                    client.chain_id,
                    client.address,
                    (b.total_staked, b.unstake_amount),
                    (after.total_staked, after.unstake_amount),
                    block,
                );
            }
            println!();
            println!("Staked:         {} HEMI", fmt_hemi(after.total_staked));
            println!(
                "Available:      {} HEMI",
                fmt_hemi(after.available_collateral)
            );
            if let Some(b) = &before {
                let delta = after.total_staked.saturating_sub(b.total_staked);
                println!("Change:         +{} HEMI staked", fmt_hemi(delta));
                // Catch the units mistake this command exists to prevent: a stake that lands
                // but moves nothing measurable means the amount was mis-scaled somewhere.
                if delta == 0 {
                    println!(
                        "WARNING: staked total did not change. The transaction succeeded but \
                         moved nothing — check the amount."
                    );
                }
            }
        }
        // The RPC's error text: no control character reaches the terminal, and no URL's key.
        Err(e) => println!(
            "(staked, but could not re-read stake info: {})",
            zkminer_chain::programs::clean_error_text(&format!("{e:#}"))
        ),
    }
    // Staked, but a miner on this key would hold every claim for gas: say so now, not at `run`.
    if let Some(warning) = client.eth_short_of_a_claim().await {
        println!();
        println!("WARNING: {warning}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
