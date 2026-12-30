//! Staking more HEMI while the miner runs (H20): `[s]` on the Wallet tab, and `zkminer stake` beside a
//! running miner (whose request the miner takes from `~/.zkminer/stake-request`).
//!
//! In the miner's own process, through the miner's own `ChainClient`: the approve and the stake take
//! their nonces from the same allocator as the miner's claims, fulfils and releases, so neither can
//! take a nonce a job's transaction holds (a second process on the key would: `signer_guard`). The
//! send still waits while a fulfil or a release of this miner is being sent: those race a deadline,
//! and a stake sent then would sit at the nonce just below a re-published fulfil, or take the ETH a
//! fee bump needs. One stake at a time, none while the miner stops; a stake sent whose receipt was
//! not seen stays pending (no other starts) until it is seen to land or fail, or the miner restarts.
//! After a restart no stake is sent while a transaction of the account the earlier run sent is
//! still unmined (`approve_and_stake`'s pre-flight, `ChainClient::foreign_pending`): that may be
//! the stake, its receipt wait cut off by the restart.

use std::future::Future;
use std::sync::Mutex;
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
        // Only a job still listed (worked on, or a lock kept) can be sending a release: a note
        // left behind on a job that has gone from the lists is stale and must not hold a stake.
        let listed = |id: &B256| {
            self.active_jobs
                .iter()
                .chain(self.kept_locks.iter())
                .any(|j| j.info.job_id == *id)
        };
        let mut releasing: Vec<&B256> = self
            .job_notes
            .iter()
            .filter(|(id, n)| n.kind == JobNoteKind::Release && listed(id))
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

    /// Why no other stake may start now: one is under way, or one was sent whose receipt was not
    /// seen (it may still land). `None` when none is.
    pub fn stake_busy_reason(&self) -> Option<String> {
        let a = self.stake_action.as_ref()?;
        Some(match &a.stage {
            StakeStage::Pending(tx) => format!(
                "a stake of {} HEMI ({}) was sent in tx {tx:#x} and has not been seen to land or \
                 fail yet: it may still land, so no other stake is sent until it is known; nothing \
                 was sent (restart the miner to override after checking `zkminer status`)",
                fmt_hemi_ceil(a.amount),
                a.origin
            ),
            _ => format!(
                "a stake of {} HEMI ({}) is already under way: one at a time; nothing was sent",
                fmt_hemi_ceil(a.amount),
                a.origin
            ),
        })
    }

    /// Locks this miner holds (proving or waiting to, sending a fulfil, or kept), and claims on
    /// their way: each may still need its fulfil sent, which a stake from inside the miner must
    /// leave the gas for.
    pub fn locks_held(&self) -> usize {
        let held = |id: &B256| {
            self.active_jobs.iter().any(|j| {
                j.info.job_id == *id
                    && matches!(
                        j.status,
                        MinerJobStatus::Queued
                            | MinerJobStatus::Proving { .. }
                            | MinerJobStatus::Submitting
                    )
            }) || self.kept_locks.iter().any(|j| j.info.job_id == *id)
        };
        let mut ids: Vec<B256> = self
            .active_jobs
            .iter()
            .chain(self.kept_locks.iter())
            .map(|j| j.info.job_id)
            .filter(|id| held(id))
            .chain(
                self.job_notes
                    .iter()
                    .filter(|(_, n)| n.kind == JobNoteKind::Claim)
                    .map(|(id, _)| *id),
            )
            .collect();
        ids.sort();
        ids.dedup();
        ids.len()
    }

    /// Start a stake of `amount` wei asked for by `origin`, or say why not (nothing sent): the
    /// miner is stopping, a stake is already under way (or not yet known to have landed), mock
    /// mode, or the wallet holds less.
    pub fn begin_stake(&mut self, amount: u128, origin: &str) -> Result<(), String> {
        if self.mock {
            return Err("mock mode stakes nothing".into());
        }
        if self.stopping() {
            return Err("the miner is stopping; nothing was sent".into());
        }
        if let Some(busy) = self.stake_busy_reason() {
            return Err(busy);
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
        let stage = match self.stake_hold_reason() {
            Some(why) => StakeStage::Waiting(why),
            None => StakeStage::Sending,
        };
        set_action(
            self,
            Some(StakeActionView {
                amount,
                origin: origin.to_string(),
                stage,
            }),
        );
        Ok(())
    }
}

/// The stake under way, mirrored outside the shared state for the force exit, which cannot wait
/// for its lock (`stake_in_flight`).
static IN_FLIGHT: Mutex<Option<StakeActionView>> = Mutex::new(None);

fn set_action(s: &mut MinerState, action: Option<StakeActionView>) {
    *IN_FLIGHT.lock().unwrap_or_else(|p| p.into_inner()) = action.clone();
    s.stake_action = action;
}

fn set_stage(s: &mut MinerState, stage: StakeStage) {
    if let Some(a) = s.stake_action.as_mut() {
        a.stage = stage;
    }
    let action = s.stake_action.clone();
    set_action(s, action);
}

/// The stake under way in this process, read without the shared state's lock (the force exit).
pub fn stake_in_flight() -> Option<StakeActionView> {
    IN_FLIGHT.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// How a stake through the miner ended when it did not stake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StakeError {
    /// Nothing was staked: refused, not sent, or definitely failed.
    Refused(String),
    /// The stake was sent and not yet seen to land or fail: it may still land.
    Unknown(String),
}

impl StakeError {
    /// Why, in words.
    pub fn text(&self) -> &str {
        match self {
            Self::Refused(why) | Self::Unknown(why) => why,
        }
    }
}

impl std::fmt::Display for StakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.text())
    }
}

/// What a stake's send reports when it did not stake ([`run_stake`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendFailure {
    /// Nothing was staked (a refusal, a failed send, a mined revert).
    Refused(String),
    /// The stake was sent as `tx` at `nonce` and its receipt was not seen in time: it may still
    /// land. `staked_before`: the staked total read just before it was sent.
    Unobserved {
        tx: B256,
        nonce: u64,
        staked_before: Option<u128>,
        why: String,
    },
}

impl SendFailure {
    /// Why, in words.
    pub fn text(&self) -> &str {
        match self {
            Self::Refused(why) | Self::Unobserved { why, .. } => why,
        }
    }
}

/// Wait while a fulfil or release is being sent (at most `hold.max_wait` since `started`), or say
/// why nothing is sent (the miner began to stop, or the wait ran out). Marks the stake `Sending`
/// once nothing holds it.
async fn hold_until_clear(
    state: &SharedState,
    amount: u128,
    hold: HoldPolicy,
    started: Instant,
    said: &mut bool,
) -> Result<(), String> {
    loop {
        let mut s = state.write().await;
        if s.stopping() {
            return Err("the miner began to stop; nothing was sent".to_string());
        }
        let Some(why) = s.stake_hold_reason() else {
            set_stage(&mut s, StakeStage::Sending);
            return Ok(());
        };
        if started.elapsed() >= hold.max_wait {
            return Err(format!(
                "waited {} min for the fulfils and releases being sent to finish ({why}); \
                 nothing was sent, try again later",
                hold.max_wait.as_secs().div_ceil(60)
            ));
        }
        if !*said {
            *said = true;
            s.add_log(
                LogLevel::Info,
                format!(
                    "Stake of {} HEMI waits: {why}. It is sent once no fulfil or release is \
                     being sent.",
                    fmt_hemi_ceil(amount)
                ),
            );
        }
        set_stage(&mut s, StakeStage::Waiting(why));
        drop(s);
        tokio::time::sleep(hold.poll).await;
    }
}

/// Run a stake of `amount` asked for by `origin`: start it ([`MinerState::begin_stake`]), wait while
/// a fulfil or release is being sent ([`MinerState::stake_hold_reason`], at most `hold.max_wait`),
/// `prepare` (the deployment check), look again (a fulfil may have begun meanwhile), then `send`
/// it. `Ok` with the stake transaction's hash (`None`: it landed without its receipt being seen),
/// `Err` with why nothing (or not all) was done. The stake under way is cleared, except when it was
/// sent and its receipt not seen ([`SendFailure::Unobserved`]): it stays `Pending`, and no other
/// stake starts, until [`resolve_pending`] clears it.
pub async fn run_stake<P, PFut, F, Fut>(
    state: &SharedState,
    amount: u128,
    origin: &str,
    hold: HoldPolicy,
    prepare: P,
    send: F,
) -> Result<Option<B256>, SendFailure>
where
    P: FnOnce() -> PFut,
    PFut: Future<Output = Result<(), String>>,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Option<B256>, SendFailure>>,
{
    state
        .write()
        .await
        .begin_stake(amount, origin)
        .map_err(SendFailure::Refused)?;
    let started = Instant::now();
    let mut said = false;
    let mut cleared = hold_until_clear(state, amount, hold, started, &mut said).await;
    if cleared.is_ok() {
        cleared = match prepare().await {
            // Right before the send: the check above may be a while ago.
            Ok(()) => hold_until_clear(state, amount, hold, started, &mut said).await,
            Err(e) => Err(e),
        };
    }
    let out = match cleared {
        Ok(()) => send().await,
        Err(e) => Err(SendFailure::Refused(e)),
    };
    let mut s = state.write().await;
    match &out {
        Err(SendFailure::Unobserved { tx, .. }) => set_stage(&mut s, StakeStage::Pending(*tx)),
        _ => set_action(&mut s, None),
    }
    out
}

/// A two-press stake (the Wallet tab's `[s]`, the setup wizard's `s`): `s` offers it, and only
/// [`is_confirm_key`] (`y`) sends it. The confirming key is a different key on purpose: a held key's
/// auto-repeat reaches the miner as ordinary presses of that key (crossterm tells no repeat from a
/// press on Windows, nor on Unix terminals without the keyboard enhancement protocol), and its
/// first repeat comes after the OS repeat delay, so no gap on the clock tells a held `s` from a
/// second press. A held `s` keeps the offer and sends nothing; a held `y` sends once (the offer is
/// gone after it).
pub fn is_confirm_key(c: char) -> bool {
    matches!(c, 'y' | 'Y')
}

/// An offer lapses this long after it was made: a later `y` sends nothing, and `s` asks again.
pub const CONFIRM_TIMEOUT: Duration = Duration::from_secs(15);

/// Whether an offer made at `armed_at` still stands at `now` (see [`CONFIRM_TIMEOUT`]).
pub fn offer_stands(armed_at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(armed_at) <= CONFIRM_TIMEOUT
}

/// A confirmation this soon after its offer was made, or after the key before it, is no answer to
/// it: text pasted into a console without bracketed paste (the Windows console's, and any
/// terminal's that lacks it) arrives as ordinary key presses, so "…sy…" would offer a stake and
/// confirm it at once. Such a `y` sends nothing and cancels the offer: left standing, the next of
/// a long paste's `y`s, once the redraws between them had taken the delay, sent it. One pressed
/// after reading the offer is far slower, and comes after a pause in the typing.
pub const CONFIRM_MIN_DELAY: Duration = Duration::from_millis(400);

/// Whether a confirmation at `now` came too soon after the offer made at `armed_at`, or after the
/// key event before it (`key_before`, when known; see [`CONFIRM_MIN_DELAY`]).
pub fn confirm_too_soon(armed_at: Instant, key_before: Option<Instant>, now: Instant) -> bool {
    now.saturating_duration_since(armed_at) < CONFIRM_MIN_DELAY
        || key_before.is_some_and(|k| now.saturating_duration_since(k) < CONFIRM_MIN_DELAY)
}

/// What a confirmation that came too soon says: nothing sent, and the offer is cancelled.
pub const CONFIRM_TOO_SOON: &str =
    "That y came too soon after the offer or the key before it to have read the offer (pasted or \
     typed-ahead text?); nothing was sent and the offer is cancelled. Press s to be asked again.";

/// How a stake whose receipt was not seen is looked at again. Staking stays shut until it is seen
/// to land or fail (or the miner restarts): opening it on a timeout could stake the same HEMI twice.
#[derive(Debug, Clone, Copy)]
pub struct PendingPolicy {
    /// How often, at first.
    pub poll: Duration,
    /// After this long still unknown, it is said in the log and looked at every `slow_poll`.
    pub slow_after: Duration,
    pub slow_poll: Duration,
}

/// The miner's: a stake left in the mempool is usually mined or replaced within minutes (the
/// miner's own later transactions resolve its nonce).
pub const PENDING: PendingPolicy = PendingPolicy {
    poll: Duration::from_secs(15),
    slow_after: Duration::from_secs(30 * 60),
    slow_poll: Duration::from_secs(60),
};

/// What a look at a pending stake found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingCheck {
    /// It landed (its receipt, or the staked total rose by it).
    Landed,
    /// It cannot land now (why).
    Failed(String),
    /// Not known yet.
    Unknown,
}

/// Look at the pending stake `tx` with `probe` every `policy.poll` (every `policy.slow_poll` after
/// `policy.slow_after`, said once in the log) until it is seen to land or fail; then clear it
/// (staking opens again) and say how it ended in the activity log. What it found: `Landed` or
/// `Failed`, never `Unknown` (it keeps looking for the life of the miner).
pub async fn resolve_pending<F, Fut>(
    state: &SharedState,
    amount: u128,
    tx: B256,
    policy: PendingPolicy,
    mut probe: F,
) -> PendingCheck
where
    F: FnMut() -> Fut,
    Fut: Future<Output = PendingCheck>,
{
    let started = Instant::now();
    let mut slow = false;
    let found = loop {
        tokio::time::sleep(if slow { policy.slow_poll } else { policy.poll }).await;
        match probe().await {
            PendingCheck::Unknown => {
                if !slow && started.elapsed() >= policy.slow_after {
                    slow = true;
                    state.write().await.add_log(
                        LogLevel::Warn,
                        format!(
                            "Stake of {} HEMI (tx {tx:#x}): still not seen to land or fail after \
                             {} min; looking again every {}s. No other stake is sent until it is \
                             known: restart the miner to override after checking `zkminer \
                             status` (the staked total), or the same HEMI may be staked twice.",
                            fmt_hemi_ceil(amount),
                            policy.slow_after.as_secs().div_ceil(60),
                            policy.slow_poll.as_secs()
                        ),
                    );
                }
            }
            other => break other,
        }
    };
    let mut s = state.write().await;
    if matches!(
        s.stake_action.as_ref().map(|a| &a.stage),
        Some(StakeStage::Pending(t)) if *t == tx
    ) {
        set_action(&mut s, None);
    }
    let hemi = fmt_hemi_ceil(amount);
    match &found {
        PendingCheck::Landed => s.add_log(
            LogLevel::Success,
            format!(
                "Stake: the stake of {hemi} HEMI (tx {tx:#x}) landed. It comes back only 7 days \
                 after an unstake."
            ),
        ),
        PendingCheck::Failed(why) => s.add_log(
            LogLevel::Warn,
            format!(
                "Stake of {hemi} HEMI (tx {tx:#x}) did not land: {why}. Staking is open again."
            ),
        ),
        PendingCheck::Unknown => {}
    }
    found
}

/// How many blocks past the first `Replaced` answer a later look must be, still `Replaced` and
/// with no rise in the staked total at its own head, before the stake is said to have failed. One
/// answer is not enough: a load-balanced RPC can serve the nonce count from a replica that has
/// mined the stake and the receipt from one a block or two behind.
pub const REPLACED_CONFIRM_BLOCKS: u64 = 4;

/// What a `Replaced` answer at block `head` means, given the first block one was seen at
/// (`first`, updated here) and whether the staked total read at `head` had risen by the stake
/// (`None`: that read failed). `Failed` only once a `Replaced` answer has been seen at least
/// [`REPLACED_CONFIRM_BLOCKS`] blocks after the first and the total still has not risen.
fn replaced_verdict(first: &mut Option<u64>, head: u64, rose: Option<bool>) -> PendingCheck {
    match rose {
        Some(true) => return PendingCheck::Landed,
        None => return PendingCheck::Unknown,
        Some(false) => {}
    }
    match *first {
        Some(f) if head >= f.saturating_add(REPLACED_CONFIRM_BLOCKS) => PendingCheck::Failed(
            "another transaction of this account took its nonce, so it can no longer land (no \
             HEMI moved; an allowance its approve gave is used by the next stake)"
                .into(),
        ),
        Some(_) => PendingCheck::Unknown,
        None => {
            *first = Some(head);
            PendingCheck::Unknown
        }
    }
}

/// Whether the staked total `after` shows a stake of `amount` over `before`: `None` when either is
/// not known. Never `Some(false)` without both figures: a `Replaced` answer counts toward `Failed`
/// only with the total read and not risen ([`replaced_verdict`]), so a missing figure must not
/// stand in for "not risen" (a receipt from a lagging replica would then reopen staking alone).
fn total_rose_by(before: Option<u128>, after: Option<u128>, amount: u128) -> Option<bool> {
    Some(after? >= before?.saturating_add(amount))
}

/// Where the pending stake `tx` (sent at `nonce`, with `before` staked just before) stands: its
/// receipt, the account's nonce, and the staked total. `first_replaced` carries, from one look
/// to the next, the head block of the first look that found its nonce taken
/// ([`replaced_verdict`]).
async fn probe_pending(
    client: &ChainClient,
    tx: B256,
    nonce: u64,
    before: Option<u128>,
    amount: u128,
    first_replaced: &std::sync::Mutex<Option<u64>>,
) -> PendingCheck {
    use zkminer_chain::staking::StakeTxState;
    let total_rose = || async {
        match before {
            Some(b) => client
                .get_stake_info(client.address)
                .await
                .is_ok_and(|i| i.total_staked >= b.saturating_add(amount)),
            None => false,
        }
    };
    match client.stake_tx_state(tx, nonce).await {
        Ok(StakeTxState::Mined { success: true }) => PendingCheck::Landed,
        Ok(StakeTxState::Mined { success: false }) => PendingCheck::Failed(
            "it was mined but reverted (its gas is spent, no HEMI moved)".into(),
        ),
        Ok(StakeTxState::Replaced { head }) => {
            // The total as of the block the nonce count was read at: a replica behind it fails
            // the read rather than answering from before the stake. With no total from before
            // the send there is nothing to compare it with, so no read.
            let total = match before {
                Some(_) => client.get_total_staked_at(client.address, head).await.ok(),
                None => None,
            };
            let rose = total_rose_by(before, total, amount);
            let mut first = first_replaced.lock().unwrap_or_else(|e| e.into_inner());
            replaced_verdict(&mut first, head, rose)
        }
        Ok(StakeTxState::Pending) | Err(_) => {
            if total_rose().await {
                PendingCheck::Landed
            } else {
                PendingCheck::Unknown
            }
        }
    }
}

/// How long the stop waits for a stake being sent: the approve's and the stake's receipt waits and
/// the reads around them.
pub const STOP_WAIT: Duration =
    Duration::from_secs(2 * zkminer_chain::tx::TX_RECEIPT_TIMEOUT.as_secs() + 60);

/// At a stop: wait (at most `max`) while a stake is waiting or being sent, and return the stake
/// still outstanding then (`None`: none, or none sent).
pub async fn wait_for_stake_send(
    state: &SharedState,
    max: Duration,
    poll: Duration,
) -> Option<StakeActionView> {
    let started = Instant::now();
    loop {
        let action = state.read().await.stake_action.clone();
        match action {
            Some(a) if !matches!(a.stage, StakeStage::Pending(_)) && started.elapsed() < max => {
                tokio::time::sleep(poll).await;
            }
            other => return other,
        }
    }
}

/// What to tell the operator of a stake the miner exits with (`None`: nothing of it was sent).
pub fn outstanding_note(a: &StakeActionView) -> Option<String> {
    let hemi = fmt_hemi_ceil(a.amount);
    match &a.stage {
        StakeStage::Waiting(_) => None,
        StakeStage::Sending => Some(format!(
            "The miner exits while a stake of {hemi} HEMI ({}) was being sent: its approve may \
             have left the staking contract an allowance of up to {hemi} HEMI, and the stake may \
             still land. Check `zkminer status` (the staked total) before staking again; the next \
             stake uses the allowance.",
            a.origin
        )),
        StakeStage::Pending(tx) => Some(format!(
            "The miner exits with a stake of {hemi} HEMI ({}, tx {tx:#x}) sent but not seen to \
             land or fail: it may still land. Check `zkminer status` (the staked total) before \
             staking again.",
            a.origin
        )),
    }
}

/// A stake error as the dashboard shows and keeps it: an RPC's error text (its JSON-RPC message, a
/// request URL with the provider's key) with control characters stripped and URLs cut to the host.
fn error_text(e: &anyhow::Error) -> String {
    zkminer_chain::programs::clean_error_text(&format!("{e:#}"))
}

/// [`run_stake`] through the miner's `client`: refuses a watch-only client, checks the deployment
/// `zkminer run` checks, approves (when the allowance is short) and stakes, keeping the gas the
/// held locks' fulfils need, then reads the stake and balance back and says how it went in the
/// activity log. What the caller shows: the outcome in words.
///
/// A stake whose receipt is not seen in time is [`StakeError::Unknown`]: it stays pending (no
/// other stake starts) while a task looks at it again ([`resolve_pending`]).
///
/// Fees: the approve and the stake are priced at `base_fees()`, the price a fulfil's fee ladder
/// starts at (`fulfill_job`'s first attempt), so neither is priced below a fulfil sent at the same
/// time. Residual risk: a fulfil that starts after fees rose can sit behind a stake still unmined
/// at the lower price (a lower nonce) until it mines or the nonce watchdog replaces it; the hold
/// and its re-check right before the send keep that window to the approve and stake themselves.
pub async fn stake_with_client(
    state: &SharedState,
    client: &ChainClient,
    amount: u128,
    origin: &str,
) -> Result<String, StakeError> {
    if client.is_watch_only() {
        return Err(StakeError::Refused(
            "a watch-only miner signs nothing; nothing was sent".into(),
        ));
    }
    let prepare = || async {
        // Not into a deployment `zkminer run` would refuse: the same check `zkminer stake` makes.
        client.verify_deployment().await.map(|_| ()).map_err(|e| {
            format!(
                "the configured deployment did not pass its check, so nothing was sent: {}",
                error_text(&e)
            )
        })
    };
    let send = || async {
        let before = client
            .get_stake_info(client.address)
            .await
            .ok()
            .map(|s| s.total_staked);
        let held = state.read().await.locks_held();
        client
            .approve_and_stake_beside_locks(amount, held)
            .await
            .map_err(|e| {
                match e
                    .chain()
                    .find_map(|c| c.downcast_ref::<zkminer_chain::staking::StakeUnobserved>())
                {
                    Some(u) => SendFailure::Unobserved {
                        tx: u.tx_hash,
                        nonce: u.nonce,
                        staked_before: before,
                        why: error_text(&e),
                    },
                    None => SendFailure::Refused(error_text(&e)),
                }
            })
    };
    let sent = run_stake(state, amount, origin, HOLD, prepare, send).await;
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
        Err(SendFailure::Unobserved {
            tx,
            nonce,
            staked_before,
            ..
        }) => {
            let why = format!(
                "the stake of {} HEMI was sent (tx {tx:#x}) but its receipt was not seen in time: \
                 it may still land. The miner sends no other stake until it knows; check `zkminer \
                 status` (the staked total) before staking again",
                fmt_hemi_ceil(amount)
            );
            state
                .write()
                .await
                .add_log(LogLevel::Warn, format!("Stake not confirmed: {why}."));
            let (state, client) = (state.clone(), client.clone());
            tokio::spawn(async move {
                let first_replaced = std::sync::Mutex::new(None);
                let found = resolve_pending(&state, amount, tx, PENDING, || {
                    probe_pending(&client, tx, nonce, staked_before, amount, &first_replaced)
                })
                .await;
                if found == PendingCheck::Landed {
                    let stake = client.get_stake_info(client.address).await.ok();
                    let balance = client.get_hemi_balance(client.address).await.ok();
                    let mut s = state.write().await;
                    if let Some(stake) = stake {
                        s.stake_info = Some(stake);
                    }
                    if let Some(balance) = balance {
                        s.hemi_balance = u128::try_from(balance).unwrap_or(u128::MAX);
                    }
                }
            });
            Err(StakeError::Unknown(why))
        }
        Err(SendFailure::Refused(e)) => {
            state.write().await.add_log(
                LogLevel::Error,
                format!("Stake of {} HEMI not done: {e}", fmt_hemi_ceil(amount)),
            );
            Err(StakeError::Refused(e))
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
        // A release note on a job no longer listed is stale: it holds nothing.
        s.set_job_note(B256::repeat_byte(3), JobNoteKind::Release, "releasing");
        assert_eq!(s.stake_hold_reason(), None);
        s.active_jobs.push(job(3, MinerJobStatus::Queued));
        assert!(s
            .stake_hold_reason()
            .unwrap()
            .contains("is sending its release"));
        s.active_jobs.clear();
        s.kept_locks.push(job(3, MinerJobStatus::Queued));
        assert!(s
            .stake_hold_reason()
            .unwrap()
            .contains("is sending its release"));
        s.kept_locks.clear();
        s.clear_job_notes(B256::repeat_byte(3));
        s.set_job_note(B256::repeat_byte(4), JobNoteKind::Claim, "claiming");
        assert_eq!(s.stake_hold_reason(), None);
    }

    /// An offer stands up to the timeout, and only `y` confirms it.
    #[test]
    fn an_offer_stands_until_its_timeout_and_only_y_confirms() {
        let t0 = Instant::now();
        assert!(offer_stands(t0, t0));
        assert!(offer_stands(t0, t0 + CONFIRM_TIMEOUT));
        assert!(!offer_stands(
            t0,
            t0 + CONFIRM_TIMEOUT + Duration::from_millis(1)
        ));
        assert!(is_confirm_key('y') && is_confirm_key('Y'));
        assert!(!is_confirm_key('s') && !is_confirm_key('S'));
    }

    /// A confirmation sooner than the minimum delay after the offer, or after the key before it,
    /// is too soon (a paste typing "sy", or "syyyy…", through the console); one at or after both is
    /// not.
    #[test]
    fn a_confirmation_right_after_the_offer_is_too_soon() {
        let t0 = Instant::now();
        assert!(confirm_too_soon(t0, None, t0));
        assert!(confirm_too_soon(t0, None, t0 + Duration::from_millis(5)));
        assert!(confirm_too_soon(
            t0,
            None,
            t0 + CONFIRM_MIN_DELAY - Duration::from_millis(1)
        ));
        assert!(!confirm_too_soon(t0, None, t0 + CONFIRM_MIN_DELAY));
        assert!(!confirm_too_soon(t0, None, t0 + Duration::from_secs(2)));
        // A clock that reads earlier than the offer (never, for an `Instant`) is too soon too.
        assert!(confirm_too_soon(t0 + Duration::from_secs(1), None, t0));
        // Long after the offer, but right after another key: too soon.
        let late = t0 + Duration::from_secs(2);
        assert!(confirm_too_soon(
            t0,
            Some(late - Duration::from_millis(5)),
            late
        ));
        assert!(!confirm_too_soon(t0, Some(late - CONFIRM_MIN_DELAY), late));
    }

    /// A nonce found taken fails the pending stake only when a later look, some blocks on, still
    /// finds it taken and the staked total at that block has not risen: one answer (which a lagging
    /// replica can give for a stake that landed) is not enough.
    #[test]
    fn a_replaced_stake_fails_only_when_confirmed_blocks_later() {
        let mut first = None;
        assert_eq!(
            replaced_verdict(&mut first, 100, Some(false)),
            PendingCheck::Unknown
        );
        assert_eq!(first, Some(100));
        // Too soon after the first: still unknown, and the first block is kept.
        let soon = 100 + REPLACED_CONFIRM_BLOCKS - 1;
        assert_eq!(
            replaced_verdict(&mut first, soon, Some(false)),
            PendingCheck::Unknown
        );
        assert_eq!(first, Some(100));
        // The total could not be read at the head: unknown.
        let later = 100 + REPLACED_CONFIRM_BLOCKS;
        assert_eq!(
            replaced_verdict(&mut first, later, None),
            PendingCheck::Unknown
        );
        assert!(matches!(
            replaced_verdict(&mut first, later, Some(false)),
            PendingCheck::Failed(_)
        ));
        // A total that rose means it landed, at any look.
        let mut first = None;
        assert_eq!(
            replaced_verdict(&mut first, 7, Some(true)),
            PendingCheck::Landed
        );
        assert_eq!(first, None);
    }

    /// With no staked total from before the send, a `Replaced` answer never counts toward
    /// `Failed`: however many looks and blocks, the stake stays unknown (pending).
    #[test]
    fn a_replaced_stake_with_no_total_before_never_fails() {
        assert_eq!(total_rose_by(None, Some(500 * H), 100 * H), None);
        assert_eq!(total_rose_by(Some(H), None, 100 * H), None);
        assert_eq!(total_rose_by(Some(H), Some(H), 100 * H), Some(false));
        assert_eq!(total_rose_by(Some(H), Some(101 * H), 100 * H), Some(true));
        let mut first = None;
        for head in [
            100,
            100 + REPLACED_CONFIRM_BLOCKS,
            100 + 10 * REPLACED_CONFIRM_BLOCKS,
        ] {
            let rose = total_rose_by(None, None, 100 * H);
            assert_eq!(
                replaced_verdict(&mut first, head, rose),
                PendingCheck::Unknown
            );
        }
    }

    /// A stake error from the RPC reaches the dashboard with no terminal escapes and no RPC key.
    #[test]
    fn stake_error_text_is_cleaned() {
        let e = anyhow::anyhow!("server said \u{1b}]52;c;QUFB\u{7}")
            .context("error sending request for url (https://rpc.example/v2/SECRETKEY)");
        let text = error_text(&e);
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(!text.contains("SECRETKEY"), "{text}");
        assert!(text.contains("https://rpc.example/…"), "{text}");
    }

    /// A deployment check that passes at once.
    async fn ready() -> Result<(), String> {
        Ok(())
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
            run_stake(&st, 10 * H, "the Wallet tab", FAST, ready, || async move {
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
        let second = run_stake(&state, H, "`zkminer stake`", FAST, ready, || async {
            Ok(None)
        })
        .await;
        assert!(second.unwrap_err().text().contains("already under way"));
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
        let out = run_stake(&state, H, "x", short, ready, || async {
            panic!("must not send");
        })
        .await;
        assert!(out.unwrap_err().text().contains("nothing was sent"));
        assert_eq!(state.read().await.stake_action, None);
        let st = state.clone();
        let task = tokio::spawn(async move {
            run_stake(&st, H, "x", FAST, ready, || async {
                panic!("must not send");
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        state.write().await.stop_request = Some(crate::state::StopMode::Drain);
        assert!(task
            .await
            .unwrap()
            .unwrap_err()
            .text()
            .contains("began to stop"));
    }
    fn unobserved(tx: u8) -> SendFailure {
        SendFailure::Unobserved {
            tx: B256::repeat_byte(tx),
            nonce: 7,
            staked_before: Some(100 * H),
            why: "stake receipt not confirmed".into(),
        }
    }

    const QUICK: PendingPolicy = PendingPolicy {
        poll: Duration::from_millis(5),
        slow_after: Duration::from_secs(20),
        slow_poll: Duration::from_millis(5),
    };

    /// A stake sent whose receipt was not seen stays pending: a second stake is refused with why
    /// (it may still land), until a later look sees it land; then staking opens again.
    #[tokio::test]
    async fn an_unseen_stake_stays_pending_until_it_is_seen_to_land() {
        let state = crate::state::new_shared_state();
        *state.write().await = state_with(100 * H);
        let out = run_stake(&state, 10 * H, "`zkminer stake`", FAST, ready, || async {
            Err(unobserved(5))
        })
        .await;
        assert!(
            matches!(out, Err(SendFailure::Unobserved { .. })),
            "{out:?}"
        );
        {
            let s = state.read().await;
            let a = s.stake_action.as_ref().expect("kept while unknown");
            assert_eq!(a.stage, StakeStage::Pending(B256::repeat_byte(5)));
        }
        let again = run_stake(&state, H, "the Wallet tab", FAST, ready, || async {
            panic!("a second stake must not be sent while the first may still land");
        })
        .await
        .unwrap_err();
        assert!(again.text().contains("may still land"), "{}", again.text());
        // Unknown twice, then landed: cleared only then.
        let looks = std::sync::atomic::AtomicU32::new(0);
        let found = resolve_pending(&state, 10 * H, B256::repeat_byte(5), QUICK, || async {
            if looks.fetch_add(1, Ordering::SeqCst) < 2 {
                PendingCheck::Unknown
            } else {
                PendingCheck::Landed
            }
        })
        .await;
        assert_eq!(found, PendingCheck::Landed);
        assert_eq!(looks.load(Ordering::SeqCst), 3);
        let s = state.read().await;
        assert_eq!(s.stake_action, None, "staking opens again");
        assert!(s.activity_log.iter().any(|l| l.message.contains("landed")));
    }

    /// A pending stake seen to fail is cleared with why; one still unknown past the first stretch
    /// keeps staking shut (said once, with how to override) and is looked at more slowly until it
    /// resolves.
    #[tokio::test]
    async fn a_pending_stake_that_fails_is_cleared_and_an_unknown_one_keeps_the_gate_shut() {
        let state = crate::state::new_shared_state();
        *state.write().await = state_with(100 * H);
        let _ = run_stake(&state, H, "x", FAST, ready, || async { Err(unobserved(6)) }).await;
        let found = resolve_pending(&state, H, B256::repeat_byte(6), QUICK, || async {
            PendingCheck::Failed("another transaction took its nonce".into())
        })
        .await;
        assert!(matches!(found, PendingCheck::Failed(_)));
        assert_eq!(state.read().await.stake_action, None);
        let _ = run_stake(&state, H, "x", FAST, ready, || async { Err(unobserved(7)) }).await;
        let soon = PendingPolicy {
            poll: Duration::from_millis(5),
            slow_after: Duration::from_millis(30),
            slow_poll: Duration::from_millis(20),
        };
        let resolved = Arc::new(AtomicBool::new(false));
        let (st, flag) = (state.clone(), resolved.clone());
        let task = tokio::spawn(async move {
            resolve_pending(&st, H, B256::repeat_byte(7), soon, || {
                let flag = flag.clone();
                async move {
                    if flag.load(Ordering::SeqCst) {
                        PendingCheck::Landed
                    } else {
                        PendingCheck::Unknown
                    }
                }
            })
            .await
        });
        // Well past the first stretch: still pending, said once, and a new stake is refused.
        tokio::time::sleep(Duration::from_millis(300)).await;
        {
            let s = state.read().await;
            assert_eq!(
                s.stake_action.as_ref().map(|a| a.stage.clone()),
                Some(StakeStage::Pending(B256::repeat_byte(7)))
            );
            let said = s
                .activity_log
                .iter()
                .filter(|l| l.message.contains("restart the miner to override"))
                .count();
            assert_eq!(said, 1);
        }
        let refused = run_stake(&state, H, "x", FAST, ready, || async {
            panic!("must not send while the first may still land");
        })
        .await
        .unwrap_err();
        assert!(
            refused
                .text()
                .contains("restart the miner to override after checking `zkminer status`"),
            "{}",
            refused.text()
        );
        resolved.store(true, Ordering::SeqCst);
        assert_eq!(task.await.unwrap(), PendingCheck::Landed);
        assert_eq!(state.read().await.stake_action, None);
    }

    /// A fulfil that begins while the deployment is checked holds the send: the hold is looked at
    /// again right before it.
    #[tokio::test]
    async fn the_hold_is_checked_again_right_before_the_send() {
        let state = crate::state::new_shared_state();
        *state.write().await = state_with(100 * H);
        let sent = Arc::new(AtomicBool::new(false));
        let (st, flag) = (state.clone(), sent.clone());
        let task = tokio::spawn(async move {
            let st2 = st.clone();
            run_stake(
                &st,
                H,
                "x",
                FAST,
                || async move {
                    st2.write()
                        .await
                        .active_jobs
                        .push(job(8, MinerJobStatus::Submitting));
                    Ok(())
                },
                || async move {
                    flag.store(true, Ordering::SeqCst);
                    Ok(None)
                },
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !sent.load(Ordering::SeqCst),
            "sent while a fulfil was being sent"
        );
        assert!(matches!(
            state.read().await.stake_action.as_ref().unwrap().stage,
            StakeStage::Waiting(_)
        ));
        state.write().await.active_jobs[0].status = MinerJobStatus::Fulfilled { payout: 0 };
        assert_eq!(task.await.unwrap(), Ok(None));
        assert!(sent.load(Ordering::SeqCst));
    }

    /// The stop waits for a stake being sent (bounded), not for a pending one, and says what is
    /// left: an allowance and a stake that may still land, or nothing when nothing was sent.
    #[tokio::test]
    async fn the_stop_waits_for_a_stake_being_sent() {
        let state = crate::state::new_shared_state();
        *state.write().await = state_with(100 * H);
        state
            .write()
            .await
            .begin_stake(H, "the Wallet tab")
            .unwrap();
        let st = state.clone();
        let clear = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            st.write().await.stake_action = None;
        });
        let t = Instant::now();
        let left =
            wait_for_stake_send(&state, Duration::from_secs(20), Duration::from_millis(5)).await;
        assert_eq!(left, None);
        assert!(t.elapsed() >= Duration::from_millis(100), "it waited");
        clear.await.unwrap();
        // Still sending at the bound: returned, with what to check.
        state
            .write()
            .await
            .begin_stake(H, "the Wallet tab")
            .unwrap();
        let left = wait_for_stake_send(&state, Duration::from_millis(30), Duration::from_millis(5))
            .await
            .expect("still sending");
        let note = outstanding_note(&left).unwrap();
        assert!(
            note.contains("allowance") && note.contains("zkminer status"),
            "{note}"
        );
        // Pending: not waited for.
        state.write().await.stake_action.as_mut().unwrap().stage =
            StakeStage::Pending(B256::repeat_byte(1));
        let t = Instant::now();
        let left = wait_for_stake_send(&state, Duration::from_secs(20), Duration::from_millis(5))
            .await
            .unwrap();
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(outstanding_note(&left).unwrap().contains("may still land"));
        let waiting = StakeActionView {
            stage: StakeStage::Waiting("x".into()),
            ..left
        };
        assert_eq!(outstanding_note(&waiting), None, "nothing was sent");
    }

    /// Locks held or kept and claims on their way count; finished jobs and other notes do not.
    #[test]
    fn locks_held_counts_what_may_still_send_a_fulfil() {
        let mut s = state_with(100 * H);
        s.active_jobs.push(job(1, MinerJobStatus::Queued));
        s.active_jobs.push(job(2, MinerJobStatus::Submitting));
        s.active_jobs
            .push(job(3, MinerJobStatus::Fulfilled { payout: 0 }));
        s.kept_locks.push(job(6, MinerJobStatus::Queued));
        s.open_jobs.push(job(4, MinerJobStatus::Open));
        s.set_job_note(B256::repeat_byte(4), JobNoteKind::Claim, "claiming");
        s.set_job_note(B256::repeat_byte(1), JobNoteKind::Claim, "claimed");
        s.set_job_note(B256::repeat_byte(5), JobNoteKind::Release, "releasing");
        // Jobs 1, 2 (held), 6 (kept) and 4 (claiming); 1's claim note is not counted twice.
        assert_eq!(s.locks_held(), 4);
    }
}
