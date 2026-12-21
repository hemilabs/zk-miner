//! Staking more HEMI while the miner runs (H20): `[s]` on the Wallet tab, and `zkminer stake` beside a
//! running miner (whose request the miner takes from `~/.zkminer/stake-request`).
//!
//! In the miner's own process, through the miner's own `ChainClient`: the approve and the stake take
//! their nonces from the same allocator as the miner's claims, fulfils and releases, so neither can
//! take a nonce a job's transaction holds (a second process on the key would: `signer_guard`). The
//! send still waits while a fulfil or a release of this miner is being sent: those race a deadline,
//! and a stake sent then would sit at the nonce just below a re-published fulfil, or take the ETH a
//! fee bump needs. One stake at a time, none while the miner stops.

use std::future::Future;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use zkminer_chain::client::ChainClient;
use zkminer_chain::staking::fmt_hemi_ceil;

use crate::state::{
    JobNoteKind, LogLevel, MinerJobStatus, MinerState, SharedState, StakeActionView, StakeStage,
    StakeSuggestion,
};

/// How a stake waits for the fulfils and releases being sent.
#[derive(Debug, Clone, Copy)]
pub struct HoldPolicy {
    /// How often it looks again.
    pub poll: Duration,
    /// How long it waits before giving up (nothing sent).
    pub max_wait: Duration,
}

/// The miner's: a fulfil's send window is a few blocks per try, so ten minutes is many of them.
pub const HOLD: HoldPolicy = HoldPolicy {
    poll: Duration::from_secs(1),
    max_wait: Duration::from_secs(600),
};

fn short(id: &B256) -> String {
    let hex = format!("{id:#x}");
    hex[..10.min(hex.len())].to_string()
}

/// `wei` in HEMI rounded down to the cent: a balance, never overstated.
fn fmt_hemi_down(wei: u128) -> String {
    const ONE: u128 = 1_000_000_000_000_000_000;
    format!("{}.{:02}", wei / ONE, (wei % ONE) / (ONE / 100))
}

impl MinerState {
    /// What one more job at once costs on top of `staked` (wei), from `stake_ladder`.
    fn stake_for_one_more(&self, staked: u128) -> Option<u128> {
        self.stake_ladder
            .iter()
            .find(|s| **s > staked)
            .map(|s| s - staked)
    }

    /// The stake the Wallet tab offers: what holds claims back now (the free-collateral shortfall
    /// for one more GPU slot, or the stake the stake-wide cap needs to admit the job it refuses; the
    /// larger when both do), else the stake for one more job at once. `None` before the stake has
    /// been read, or with nothing to offer.
    pub fn stake_suggestion(&self) -> Option<StakeSuggestion> {
        let staked = self.stake_info.as_ref()?.total_staked;
        let headroom = self
            .collateral_headroom
            .filter(|h| h.is_starved() && h.shortfall > 0)
            .map(|h| h.shortfall);
        let cap = self
            .collateral_cap_limit
            .filter(|c| c.share == "stake" && !c.kept_for_waiting)
            .and_then(|c| c.stake_more)
            .filter(|m| *m > 0);
        let (amount, why) = match (headroom, cap) {
            (Some(h), Some(c)) => (
                h.max(c),
                "free collateral and the stake-wide cap both hold claims back",
            ),
            (Some(h), None) => (h, "free collateral is short of one more GPU slot"),
            (None, Some(c)) => (c, "the stake-wide cap holds claims back"),
            (None, None) => (
                self.stake_for_one_more(staked)?,
                "the stake for one more job at once",
            ),
        };
        Some(StakeSuggestion { amount, why })
    }

    /// The most a `zkminer stake` request may stake in this miner: the larger of what holds claims
    /// back and the stake for one more job at once (`None` before the stake has been read). A larger
    /// stake is for `zkminer stake` with the miner stopped, where it asks on its own.
    pub fn stake_request_cap(&self) -> Option<u128> {
        let staked = self.stake_info.as_ref()?.total_staked;
        let suggested = self.stake_suggestion().map_or(0, |s| s.amount);
        let one_more = self.stake_for_one_more(staked).unwrap_or(0);
        Some(suggested.max(one_more)).filter(|c| *c > 0)
    }

    /// Why a stake must wait now: a fulfil or a release of this miner is being sent. `None` when
    /// nothing is.
    pub fn stake_hold_reason(&self) -> Option<String> {
        if let Some(j) = self
            .active_jobs
            .iter()
            .find(|j| matches!(j.status, MinerJobStatus::Submitting))
        {
            return Some(format!(
                "job {} is sending its fulfil",
                short(&j.info.job_id)
            ));
        }
        let mut releasing: Vec<&B256> = self
            .job_notes
            .iter()
            .filter(|(_, n)| n.kind == JobNoteKind::Release)
            .map(|(id, _)| id)
            .collect();
        releasing.sort();
        releasing
            .first()
            .map(|id| format!("job {} is sending its release", short(id)))
    }

    /// Whether the miner is stopping (or asked to): no stake starts then.
    fn stopping(&self) -> bool {
        self.shutdown.is_some() || self.stop_request.is_some() || self.shutdown_requested
    }

    /// Start a stake of `amount` wei asked for by `origin`, or say why not (nothing sent): the
    /// miner is stopping, a stake is already under way, mock mode, or the wallet holds less.
    pub fn begin_stake(&mut self, amount: u128, origin: &str) -> Result<(), String> {
        if self.mock {
            return Err("mock mode stakes nothing".into());
        }
        if self.stopping() {
            return Err("the miner is stopping; nothing was sent".into());
        }
        if let Some(a) = &self.stake_action {
            return Err(format!(
                "a stake of {} HEMI ({}) is already under way: one at a time; nothing was sent",
                fmt_hemi_ceil(a.amount),
                a.origin
            ));
        }
        if amount == 0 {
            return Err("nothing to stake".into());
        }
        if amount > self.hemi_balance {
            return Err(format!(
                "the wallet holds {} HEMI, less than the {} HEMI asked for; nothing was sent",
                fmt_hemi_down(self.hemi_balance),
                fmt_hemi_ceil(amount)
            ));
        }
        self.stake_action = Some(StakeActionView {
            amount,
            origin: origin.to_string(),
            stage: match self.stake_hold_reason() {
                Some(why) => StakeStage::Waiting(why),
                None => StakeStage::Sending,
            },
        });
        Ok(())
    }
}

/// Run a stake of `amount` asked for by `origin`: start it ([`MinerState::begin_stake`]), wait while
/// a fulfil or release is being sent ([`MinerState::stake_hold_reason`], at most `hold.max_wait`),
/// then `send` it. `Ok` with the stake transaction's hash (`None`: it landed without its receipt
/// being seen), `Err` with why nothing (or not all) was done. The stake under way is cleared either
/// way.
pub async fn run_stake<F, Fut>(
    state: &SharedState,
    amount: u128,
    origin: &str,
    hold: HoldPolicy,
    send: F,
) -> Result<Option<B256>, String>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Option<B256>, String>>,
{
    state.write().await.begin_stake(amount, origin)?;
    let started = Instant::now();
    let mut said = false;
    let held = loop {
        let mut s = state.write().await;
        if s.stopping() {
            break Err("the miner began to stop; nothing was sent".to_string());
        }
        let Some(why) = s.stake_hold_reason() else {
            if let Some(a) = s.stake_action.as_mut() {
                a.stage = StakeStage::Sending;
            }
            break Ok(());
        };
        if started.elapsed() >= hold.max_wait {
            break Err(format!(
                "waited {} min for the fulfils and releases being sent to finish ({why}); \
                 nothing was sent, try again later",
                hold.max_wait.as_secs().div_ceil(60)
            ));
        }
        if !said {
            said = true;
            s.add_log(
                LogLevel::Info,
                format!(
                    "Stake of {} HEMI waits: {why}. It is sent once no fulfil or release is \
                     being sent.",
                    fmt_hemi_ceil(amount)
                ),
            );
        }
        if let Some(a) = s.stake_action.as_mut() {
            a.stage = StakeStage::Waiting(why);
        }
        drop(s);
        tokio::time::sleep(hold.poll).await;
    };
    let out = match held {
        Ok(()) => send().await,
        Err(e) => Err(e),
    };
    state.write().await.stake_action = None;
    out
}

/// [`run_stake`] through the miner's `client`: refuses a watch-only client, checks the deployment
/// `zkminer run` checks, approves (when the allowance is short) and stakes, then reads the stake and
/// balance back and says how it went in the activity log. What the caller shows: the outcome in
/// words.
pub async fn stake_with_client(
    state: &SharedState,
    client: &ChainClient,
    amount: u128,
    origin: &str,
) -> Result<String, String> {
    if client.is_watch_only() {
        return Err("a watch-only miner signs nothing; nothing was sent".into());
    }
    let sent = run_stake(state, amount, origin, HOLD, || async {
        // Not into a deployment `zkminer run` would refuse: the same check `zkminer stake` makes.
        client.verify_deployment().await.map_err(|e| {
            format!("the configured deployment did not pass its check, so nothing was sent: {e:#}")
        })?;
        client
            .approve_and_stake(amount)
            .await
            .map_err(|e| format!("{e:#}"))
    })
    .await;
    match sent {
        Ok(hash) => {
            let stake = client.get_stake_info(client.address).await.ok();
            let balance = client.get_hemi_balance(client.address).await.ok();
            let warning = client.eth_short_of_a_claim().await;
            let mut s = state.write().await;
            if let Some(stake) = stake {
                s.stake_info = Some(stake);
            }
            if let Some(balance) = balance {
                s.hemi_balance = u128::try_from(balance).unwrap_or(u128::MAX);
            }
            let tx = hash.map_or_else(
                || "its receipt was not seen, but the staked total shows it".to_string(),
                |h| format!("tx {h:#x}"),
            );
            let total = s
                .stake_info
                .as_ref()
                .map(|i| format!("; staked now {} HEMI", fmt_hemi_down(i.total_staked)))
                .unwrap_or_default();
            let done = format!(
                "staked {} HEMI ({tx}){total}. It comes back only 7 days after an unstake.",
                fmt_hemi_ceil(amount)
            );
            s.add_log(LogLevel::Success, format!("Stake: {done}"));
            if let Some(w) = warning {
                s.add_log(LogLevel::Warn, w);
            }
            Ok(done)
        }
        Err(e) => {
            state.write().await.add_log(
                LogLevel::Error,
                format!("Stake of {} HEMI not done: {e}", fmt_hemi_ceil(amount)),
            );
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{CapLimitView, HeadroomView, TrackedJob};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use zkminer_chain::staking::StakeInfo;

    const H: u128 = 1_000_000_000_000_000_000;

    fn staked(total: u128) -> StakeInfo {
        StakeInfo {
            total_staked: total,
            locked_collateral: 0,
            available_collateral: total,
            unstake_amount: 0,
            unstake_request_time: 0,
            deposit_block: 1,
            read_block: None,
        }
    }

    fn state_with(total: u128) -> MinerState {
        MinerState {
            stake_info: Some(staked(total)),
            hemi_balance: 10_000 * H,
            // The 743111 floor at the default half: 100, 400, 600, 800 HEMI for 1-4 jobs at once.
            stake_ladder: vec![100 * H, 400 * H, 600 * H, 800 * H],
            ..Default::default()
        }
    }

    fn job(id: u8, status: MinerJobStatus) -> TrackedJob {
        TrackedJob {
            info: zkminer_chain::jobs::JobInfo {
                job_id: B256::repeat_byte(id),
                ..Default::default()
            },
            status,
            current_price: 20,
            gpu_bus_id: None,
            prover_backend: String::new(),
            estimated_cycles: 0,
        }
    }

    /// The offer: the shortfall that holds claims back, else the stake-wide cap's, else one more
    /// job at once.
    #[test]
    fn the_offer_is_what_holds_claims_back_else_one_more_job() {
        let mut s = state_with(250 * H);
        assert_eq!(
            s.stake_suggestion(),
            Some(StakeSuggestion {
                amount: 150 * H,
                why: "the stake for one more job at once"
            })
        );
        s.collateral_headroom = Some(HeadroomView {
            fundable: 1,
            wanted: 2,
            per_claim: 100 * H,
            shortfall: 4 * H,
        });
        assert_eq!(s.stake_suggestion().unwrap().amount, 4 * H);
        let cap = CapLimitView {
            share: "stake",
            held: 100 * H,
            required: 100 * H,
            cap: 125 * H,
            jobs: 1,
            kept_for_waiting: false,
            stake_more: Some(150 * H),
        };
        s.collateral_cap_limit = Some(cap);
        assert_eq!(s.stake_suggestion().unwrap().amount, 150 * H);
        s.collateral_headroom = None;
        assert_eq!(
            s.stake_suggestion().unwrap().why,
            "the stake-wide cap holds claims back"
        );
        // Room kept for a waiting witness job is not a stake problem; nor is another share's cap.
        s.collateral_cap_limit = Some(CapLimitView {
            kept_for_waiting: true,
            ..cap
        });
        assert_eq!(s.stake_suggestion().unwrap().amount, 150 * H);
        s.collateral_cap_limit = Some(CapLimitView {
            share: "program",
            ..cap
        });
        assert_eq!(
            s.stake_suggestion().unwrap().why,
            "the stake for one more job at once"
        );
        // Past the ladder, and before the stake was read: nothing to offer.
        s.collateral_cap_limit = None;
        s.stake_info = Some(staked(900 * H));
        assert_eq!(s.stake_suggestion(), None);
        s.stake_info = None;
        assert_eq!(s.stake_suggestion(), None);
        assert_eq!(s.stake_request_cap(), None);
    }

    /// A request may stake up to the larger of what holds claims back and one more job at once.
    #[test]
    fn the_request_cap_is_the_larger_of_the_shortfall_and_one_more_job() {
        let mut s = state_with(250 * H);
        assert_eq!(s.stake_request_cap(), Some(150 * H));
        s.collateral_headroom = Some(HeadroomView {
            fundable: 1,
            wanted: 2,
            per_claim: 300 * H,
            shortfall: 290 * H,
        });
        assert_eq!(s.stake_request_cap(), Some(290 * H));
        s.collateral_headroom = Some(HeadroomView {
            shortfall: 4 * H,
            ..s.collateral_headroom.unwrap()
        });
        assert_eq!(s.stake_request_cap(), Some(150 * H));
    }

    /// No stake starts while the miner stops, beside another, in mock mode, or above the balance.
    #[test]
    fn begin_stake_refuses_what_it_must() {
        let mut s = state_with(100 * H);
        s.hemi_balance = 50 * H;
        assert!(s
            .begin_stake(60 * H, "the Wallet tab")
            .unwrap_err()
            .contains("holds 50.00 HEMI"));
        assert!(s.begin_stake(0, "the Wallet tab").is_err());
        assert_eq!(s.stake_action, None);
        s.begin_stake(50 * H, "the Wallet tab").unwrap();
        assert_eq!(s.stake_action.as_ref().unwrap().stage, StakeStage::Sending);
        let busy = s.begin_stake(1, "`zkminer stake`").unwrap_err();
        assert!(busy.contains("already under way"), "{busy}");
        s.stake_action = None;
        s.stop_request = Some(crate::state::StopMode::Drain);
        assert!(s.begin_stake(H, "x").unwrap_err().contains("stopping"));
        s.stop_request = None;
        s.mock = true;
        assert!(s.begin_stake(H, "x").unwrap_err().contains("mock"));
    }

    /// A fulfil being sent, or a release, holds the stake; nothing else does.
    #[test]
    fn fulfils_and_releases_being_sent_hold_the_stake() {
        let mut s = state_with(100 * H);
        s.active_jobs.push(job(1, MinerJobStatus::Queued));
        assert_eq!(s.stake_hold_reason(), None);
        s.active_jobs.push(job(2, MinerJobStatus::Submitting));
        assert!(s
            .stake_hold_reason()
            .unwrap()
            .contains("is sending its fulfil"));
        s.active_jobs.clear();
        s.set_job_note(B256::repeat_byte(3), JobNoteKind::Release, "releasing");
        assert!(s
            .stake_hold_reason()
            .unwrap()
            .contains("is sending its release"));
        s.clear_job_notes(B256::repeat_byte(3));
        s.set_job_note(B256::repeat_byte(4), JobNoteKind::Claim, "claiming");
        assert_eq!(s.stake_hold_reason(), None);
    }

    const FAST: HoldPolicy = HoldPolicy {
        poll: Duration::from_millis(10),
        max_wait: Duration::from_secs(20),
    };

    /// The send waits while a fulfil is being sent, says why on the Wallet tab, and goes once it is
    /// done; the stake under way is cleared after.
    #[tokio::test]
    async fn the_send_waits_for_a_fulfil_being_sent() {
        let state = crate::state::new_shared_state();
        {
            let mut s = state.write().await;
            *s = state_with(100 * H);
            s.active_jobs.push(job(7, MinerJobStatus::Submitting));
        }
        let sent = Arc::new(AtomicBool::new(false));
        let flag = sent.clone();
        let st = state.clone();
        let task = tokio::spawn(async move {
            run_stake(&st, 10 * H, "the Wallet tab", FAST, || async move {
                flag.store(true, Ordering::SeqCst);
                Ok(Some(B256::repeat_byte(9)))
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !sent.load(Ordering::SeqCst),
            "sent while a fulfil was being sent"
        );
        {
            let s = state.read().await;
            let a = s.stake_action.as_ref().expect("a stake under way");
            assert!(
                matches!(&a.stage, StakeStage::Waiting(w) if w.contains("fulfil")),
                "{a:?}"
            );
        }
        // A second stake meanwhile is refused, not queued.
        let second = run_stake(&state, H, "`zkminer stake`", FAST, || async { Ok(None) }).await;
        assert!(second.unwrap_err().contains("already under way"));
        state.write().await.active_jobs[0].status = MinerJobStatus::Fulfilled { payout: 0 };
        let out = task.await.unwrap();
        assert_eq!(out, Ok(Some(B256::repeat_byte(9))));
        assert!(sent.load(Ordering::SeqCst));
        assert_eq!(state.read().await.stake_action, None);
    }

    /// A wait past its limit, or a stop meanwhile, sends nothing.
    #[tokio::test]
    async fn a_long_wait_or_a_stop_sends_nothing() {
        let state = crate::state::new_shared_state();
        {
            let mut s = state.write().await;
            *s = state_with(100 * H);
            s.active_jobs.push(job(7, MinerJobStatus::Submitting));
        }
        let short = HoldPolicy {
            poll: Duration::from_millis(10),
            max_wait: Duration::from_millis(50),
        };
        let out = run_stake(&state, H, "x", short, || async {
            panic!("must not send");
        })
        .await;
        assert!(out.unwrap_err().contains("nothing was sent"));
        assert_eq!(state.read().await.stake_action, None);
        let st = state.clone();
        let task = tokio::spawn(async move {
            run_stake(&st, H, "x", FAST, || async {
                panic!("must not send");
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        state.write().await.stop_request = Some(crate::state::StopMode::Drain);
        assert!(task.await.unwrap().unwrap_err().contains("began to stop"));
    }
}
