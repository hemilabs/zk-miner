//! The collateral cap: how much of the stake one job may lock, how much the jobs of one program, or
//! of one submitter, may lock together while this miner holds them, and how much every lock it holds
//! may come to together.
//!
//! A forced release burns a share of what its job locked, and a job's collateral is its submitter's
//! choice (a rate up to 500% of a maximum price it also chose). Without a cap one job could lock most
//! of the stake; without the aggregate, one program or one submitter could do the same with many jobs
//! each under the cap. The cap is `max(fraction × total stake, MIN_COLLATERAL_AMOUNT)`:
//! - the fraction is [`FRACTION_ENV`] ([`DEFAULT_FRACTION`] unset; `0` turns the cap off), read once
//!   and warned about (the cap then 5%, `REFUSED_FRACTION`) when it is not a fraction from 0 to 1;
//! - the floor is the deployment's per-job minimum, which every claim locks whatever its price, so a
//!   stake that can lock one job at all (100–199 HEMI on 743111) can still claim one.
//!
//! The same cap bounds the jobs of one program, and of one submitter, that this miner holds and has
//! not settled yet ([`decide`]): inline claims ([`record`] at the brain's commit), witness claims
//! ([`admit`] right before their claim) and recovered locks. Programs and submitters cost nothing to
//! make, so with those bounds alone a few of them could lock nearly the whole stake together, and a
//! miner then cut off from the chain until their deadlines pass is slashed for all of it. So every
//! lock held here together is bounded too: by `[prover] max_locked_stake_fraction` of the total stake
//! ([`set_stake_fraction`], [`DEFAULT_STAKE_FRACTION`]), with the same floor.
//!
//! A witness job that is ready to claim but finds its program's, submitter's or the stake's room
//! taken by locks held here can **reserve** that room ([`reserve`]): every other claim decided after
//! counts the reservation as held, so the room the held locks free as they settle is kept for it
//! instead of being taken again at once by the next inline claim (an inline claim decides within a
//! tick; a witness job only at its next retry, so without this it lost every such race while the
//! same submitter had inline jobs open). A reservation lasts [`RESERVATION_TTL`] unless renewed, and
//! counts only against claims that decide after it: a witness job holding one counts the older
//! reservations only, so two of them waiting at once never hold each other off. A submitter's jobs
//! hold room for at most [`MAX_RESERVATION_HOLD`] at a stretch, then may not reserve for
//! [`RESERVATION_COOL_OFF`]: a lock that keeps the share full for days must not keep every other
//! claim out with it, and all reservations together, whatever their submitters, for at most
//! [`MAX_ALL_RESERVATIONS_HOLD`]. A reservation keeps every share that holds its job back, and is
//! counted only by the claims competing for one of them ([`Shares`]).
//!
//! A job leaves the count only once its lock is settled (fulfilled, released, slashed, or no longer
//! ours). Not once it is proven: a proof whose fulfil cannot be sent still loses the whole lock. Nor
//! once the task driving it ends: a lock handed back to recovery is still on chain, so it counts for
//! as long as the journal holds it ([`journalled_locks`], [`retain`]), up to an hour past its window.
//!
//! The registry is this process's view. A lock it holds no entry for (one recovery has not found
//! again since a restart, one it forgot) is still on chain, so the stake-wide sum is the larger of the
//! registry's and the chain's own figure (`stake_info.locked_collateral`, when fresh) plus the claims
//! that figure does not include yet ([`Caps::chain`], [`decide_with`]).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use alloy::primitives::{Address, B256};

/// The variable naming the share of the total stake one job (and the unsettled jobs of one program
/// or submitter together) may lock.
pub(crate) const FRACTION_ENV: &str = "ZKMINER_MAX_JOB_COLLATERAL_FRACTION";

/// The share when [`FRACTION_ENV`] is unset or unreadable.
///
/// The cap is checked against a job's collateral at its maximum price, the most its claim could
/// lock, so it must clear an honest job on a rig staked for only a couple of concurrent ones, and
/// still stop one job from locking most of the stake, where a forced release then burns a share of
/// all of it.
pub(crate) const DEFAULT_FRACTION: f64 = 0.5;

/// The share used when [`FRACTION_ENV`] is set to a value that is not a fraction from 0 to 1 (`5`
/// meant as 5%, `half`): the strictest share an operator would mean, not the default ten times
/// looser, so a slip never loosens the cap.
pub(crate) const REFUSED_FRACTION: f64 = 0.05;

/// The share of the total stake every lock held here may come to together when the config does not
/// say (`[prover] max_locked_stake_fraction`, whose default is the same).
pub(crate) const DEFAULT_STAKE_FRACTION: f64 = 0.5;

/// The config key naming the stake-wide share, for log lines.
pub(crate) const STAKE_FRACTION_KEY: &str = "[prover] max_locked_stake_fraction";

/// The share `raw` (the variable's value) names: unset is the default; a number from 0 to 1 is
/// itself; anything else is `Err` with the text, and the caller falls back to the default after
/// saying so. Above 1 is refused as the config's `max_locked_stake_fraction` is: `5` meant as 5%
/// would be a cap of five times the stake, which no job reaches, so the cap would be off unsaid.
pub(crate) fn parse_fraction(raw: Option<&str>) -> Result<f64, String> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_FRACTION);
    };
    raw.trim()
        .parse::<f64>()
        .ok()
        .filter(|f| (0.0..=1.0).contains(f))
        .ok_or_else(|| raw.to_string())
}

/// What the cap is made of.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct CapPolicy {
    /// The share of the total stake ([`FRACTION_ENV`]); 0 turns the cap off.
    pub fraction: f64,
    /// The deployment's `MIN_COLLATERAL_AMOUNT` in wei, once read (0 until then).
    pub floor: u128,
}

impl CapPolicy {
    /// The most one job, and the unsettled jobs of one program or submitter together, may lock, in
    /// wei: `max(fraction × total_staked, floor)`. `None` when the cap is off or the stake is not
    /// known (0). A threshold, so f64 rounding at wei magnitudes does not matter.
    pub(crate) fn cap(&self, total_staked: u128) -> Option<u128> {
        if self.fraction <= 0.0 || total_staked == 0 {
            return None;
        }
        Some((((total_staked as f64) * self.fraction) as u128).max(self.floor))
    }

    /// Whether the floor, not the fraction, sets the cap at this stake.
    pub(crate) fn floor_sets_cap(&self, total_staked: u128) -> bool {
        self.fraction > 0.0
            && total_staked > 0
            && (((total_staked as f64) * self.fraction) as u128) < self.floor
    }
}

/// The least total stake at which locks coming to `total` together fit under a cap of `fraction`
/// with `floor` (`max(fraction x stake, floor)`, as [`CapPolicy::cap`]), and which also covers them
/// on chain (a claim locks free stake): `max(floor, total)` when the floor alone admits them, else
/// `ceil(total / fraction)`. 0 for no locks; with the cap off, the total itself.
pub(crate) fn stake_for_locks(total: u128, fraction: f64, floor: u128) -> u128 {
    if total == 0 {
        return 0;
    }
    if fraction <= 0.0 || total <= floor {
        return total.max(floor);
    }
    let policy = CapPolicy { fraction, floor };
    let mut stake = ((total as f64) / fraction).ceil().min(u128::MAX as f64) as u128;
    // The cap is taken in f64 and truncated: step up until it really admits the total, so a stake
    // this advises is never a few wei short of the next job.
    while policy.cap(stake).is_some_and(|cap| cap < total) && stake < u128::MAX {
        stake = stake.saturating_add((stake >> 40).max(1));
    }
    stake.max(total)
}

/// The stake one share cap (`fraction`, `floor`) needs for `n` jobs at once that lock `lock` each
/// (for a job with no terms in view, the floor: what a claim locks while `ceil(max_price x bps /
/// 10,000)` is under it). With the default half and 743111's 100 HEMI floor: 100 HEMI for one job,
/// then 400, 600, 800 for two, three, four, since from two jobs on the stake must be twice what they
/// lock.
pub(crate) fn stake_for_slots(n: usize, lock: u128, fraction: f64, floor: u128) -> u128 {
    stake_for_locks(lock.saturating_mul(n as u128), fraction, floor)
}

/// [`stake_for_slots`] under both caps a claim is held to: the per-job one (which also bounds one
/// program's or one submitter's jobs, and the jobs of one GPU rig often are one submitter's) and the
/// stake-wide one. The larger.
pub(crate) fn stake_for_slots_under(
    n: usize,
    lock: u128,
    job: CapPolicy,
    stake: CapPolicy,
) -> u128 {
    stake_for_slots(n, lock, job.fraction, job.floor).max(stake_for_slots(
        n,
        lock,
        stake.fraction,
        stake.floor,
    ))
}

/// How many jobs at once (each locking `lock`) `total_staked` lets the caps admit: the largest `n`
/// whose [`stake_for_slots_under`] it covers (0 when not even one).
pub(crate) fn slots_for_stake(
    total_staked: u128,
    lock: u128,
    job: CapPolicy,
    stake: CapPolicy,
) -> usize {
    const MOST: usize = 256;
    (1..=MOST)
        .take_while(|n| stake_for_slots_under(*n, lock, job, stake) <= total_staked)
        .last()
        .unwrap_or(0)
}

/// The policies `status`, `stake --dry-run` and `init` advise by: the per-job fraction
/// ([`FRACTION_ENV`]), the configured stake-wide one, and the deployment's floor.
pub(crate) fn advice_policies(stake_fraction: f64, floor: u128) -> (CapPolicy, CapPolicy) {
    (
        CapPolicy {
            fraction: fraction(),
            floor,
        },
        CapPolicy {
            fraction: stake_fraction,
            floor,
        },
    )
}

/// The highest maximum price (wei) whose lock at `bps` is still the `floor`: below it a job locks the
/// floor, whatever its price.
pub(crate) fn floor_price_limit(floor: u128, bps: u128) -> u128 {
    if bps == 0 {
        return u128::MAX;
    }
    floor.saturating_mul(10_000) / bps
}

/// The fraction, read once.
static FRACTION: OnceLock<f64> = OnceLock::new();
/// The stake-wide fraction the config set (`set_stake_fraction`), if it did.
static STAKE_FRACTION: Mutex<Option<f64>> = Mutex::new(None);
/// The deployment's per-job floor, once read (`set_floor`).
static FLOOR: Mutex<Option<u128>> = Mutex::new(None);
/// Whether the floor-sets-the-cap notice was logged.
static FLOOR_NOTED: AtomicBool = AtomicBool::new(false);

/// What is said of a [`FRACTION_ENV`] value `raw` that [`parse_fraction`] refuses: at start and
/// by `zkminer doctor`.
pub(crate) fn refused_fraction_text(raw: &str) -> String {
    format!(
        "{FRACTION_ENV}={raw:?} is not a fraction of the stake from 0 to 1 (0.05 for 5%, 0 turns \
         the cap off): one job, program or submitter may lock at most {:.0}% of the stake until \
         it is fixed",
        REFUSED_FRACTION * 100.0
    )
}

/// Reads the share now (warning of a refused value), for the start's override warnings.
pub(crate) fn note_fraction() {
    let _ = fraction();
}

fn fraction() -> f64 {
    *FRACTION.get_or_init(
        || match parse_fraction(std::env::var(FRACTION_ENV).ok().as_deref()) {
            Ok(f) => f,
            Err(raw) => {
                tracing::warn!("{}", refused_fraction_text(&raw));
                REFUSED_FRACTION
            }
        },
    )
}

/// Sets the share of the total stake every lock held here may come to together
/// (`[prover] max_locked_stake_fraction`, which config validation holds to `(0, 1]`).
pub(crate) fn set_stake_fraction(f: f64) {
    *STAKE_FRACTION.lock().unwrap_or_else(|p| p.into_inner()) = Some(f);
}

/// The stake-wide share in force: the config's, or [`DEFAULT_STAKE_FRACTION`].
pub(crate) fn stake_fraction() -> f64 {
    STAKE_FRACTION
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .unwrap_or(DEFAULT_STAKE_FRACTION)
}

/// The cap's settings now: the fraction (read, and warned about, on first use) and the floor as far
/// as it is known.
pub(crate) fn policy() -> CapPolicy {
    CapPolicy {
        fraction: fraction(),
        floor: floor().unwrap_or(0),
    }
}

/// The stake-wide cap's settings now: the config's share, and the same floor, so a stake that can
/// lock one job at all can still hold one.
pub(crate) fn stake_policy() -> CapPolicy {
    CapPolicy {
        fraction: stake_fraction(),
        floor: floor().unwrap_or(0),
    }
}

/// Both caps at `total_staked`.
pub(crate) fn caps(total_staked: u128) -> Caps {
    Caps {
        job: policy().cap(total_staked),
        stake: stake_policy().cap(total_staked),
        chain: None,
        stranger: super::standing::stranger_caps(total_staked, floor().unwrap_or(0)),
    }
}

/// The deployment's per-job floor, if read yet.
pub(crate) fn floor() -> Option<u128> {
    *FLOOR.lock().unwrap_or_else(|p| p.into_inner())
}

/// Records the deployment's `MIN_COLLATERAL_AMOUNT` (constant for a deployment).
pub(crate) fn set_floor(wei: u128) {
    *FLOOR.lock().unwrap_or_else(|p| p.into_inner()) = Some(wei);
}

/// Says once, at the first stake read where it is so, that the floor sets the cap: the fraction of
/// this stake is less than every job locks.
pub(crate) fn note_stake(total_staked: u128) {
    let p = policy();
    if p.floor_sets_cap(total_staked) && !FLOOR_NOTED.swap(true, Ordering::SeqCst) {
        tracing::info!(
            "{:.0}% of the {} HEMI stake ({FRACTION_ENV}) is under the {} HEMI every job locks: one job \
             (and the unsettled jobs of one program or submitter) may lock up to {} HEMI",
            p.fraction * 100.0,
            super::fmt_hemi(total_staked),
            super::fmt_hemi(p.floor),
            super::fmt_hemi(p.floor),
        );
    }
}

/// A job held here (or about to be claimed) and not yet settled: whose it is and what it locks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Exposure {
    pub program: B256,
    pub submitter: Address,
    /// Wei: what its claim locks, or at most locks (at its maximum price) before it is claimed.
    pub collateral: u128,
}

/// The two caps a job is held to, in wei: what one job (and one program's or submitter's held jobs)
/// may lock, and what every lock held here may come to together. `None`: that cap is off, or the
/// stake is not known yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Caps {
    pub job: Option<u128>,
    pub stake: Option<u128>,
    /// What every lock of this prover comes to on chain, from a fresh stake read; `None` when the
    /// read is stale or missing, and the stake-wide sum is then the registry's alone.
    pub chain: Option<ChainLocked>,
    /// The caps on jobs of submitters with no paid history (`standing`); `None`: none apply (the
    /// stake is not known yet).
    pub stranger: Option<StrangerCaps>,
}

/// The caps on jobs by submitter standing (`[prover.strangers]`, `standing`): a job whose proof
/// fails for a reason of its own is released after one attempt, in seconds, so these, not proving
/// time, bound what a submitter with no paid history can cost.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct StrangerCaps {
    /// What one stranger job may lock: `max(floor, job_collateral_fraction × stake)`.
    pub job: u128,
    /// What every stranger lock held here may come to: `max(2 × floor, locks_fraction × stake)`.
    pub all: u128,
    /// The strangers' penalty pool is spent: no stranger job is claimed until it rolls.
    pub pool_spent: bool,
    /// A paying submitter's job may lock at most this many times what they paid in 90 days, or
    /// [`StrangerCaps::job`] if that is more (`payer_collateral_multiple`).
    pub payer_multiple: f64,
}

// The multiple is validated finite (`StrangerConfig::validate`), so equality is total.
impl Eq for StrangerCaps {}

impl StrangerCaps {
    /// What one job of a payer who paid `paid_wei` in 90 days may lock.
    pub(crate) fn payer_job(&self, paid_wei: u128) -> u128 {
        (((paid_wei as f64) * self.payer_multiple.max(0.0)) as u128).max(self.job)
    }
}

/// The chain's figure for every lock of this prover (`stake_info.locked_collateral`) and the block it
/// was read at, if known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChainLocked {
    pub locked: u128,
    pub read_block: Option<u64>,
}

/// Whether a stake read stamped at `last_refresh` is fresh enough to count locks by: newer than the
/// refresh's staleness ceiling, as the claim freshness hold and the recovery gate read it.
pub(crate) fn fresh_reading(last_refresh: Option<chrono::DateTime<chrono::Utc>>) -> bool {
    last_refresh.is_some_and(|t| {
        (chrono::Utc::now() - t)
            .to_std()
            .is_ok_and(|d| d < super::REFRESH_STALENESS_CEILING)
    })
}

/// Both caps at the stake read `stake`, with that read's locked figure when it is `fresh`.
pub(crate) fn caps_at(stake: Option<&zkminer_chain::staking::StakeInfo>, fresh: bool) -> Caps {
    Caps {
        chain: stake.filter(|_| fresh).map(|s| ChainLocked {
            locked: s.locked_collateral,
            read_block: s.read_block,
        }),
        ..caps(stake.map_or(0, |s| s.total_staked))
    }
}

/// The cap's answer for one job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapVerdict {
    Admit,
    /// The job alone would lock more than the cap. Its terms are fixed while it is Open: set aside.
    OverJob {
        required: u128,
        cap: u128,
    },
    /// With the unsettled jobs of its program held here (`held`), it would lock more than the cap:
    /// not now, while they are.
    OverProgram {
        held: u128,
        required: u128,
        cap: u128,
    },
    /// The same for its submitter's.
    OverSubmitter {
        held: u128,
        required: u128,
        cap: u128,
    },
    /// Its submitter has no paid history, and the job alone would lock more than a stranger's job
    /// may: set aside (its terms are fixed while it is Open).
    OverStrangerJob {
        required: u128,
        cap: u128,
    },
    /// With every stranger lock held here (`held`), it would lock more than they may together.
    OverStrangers {
        held: u128,
        required: u128,
        cap: u128,
    },
    /// Its submitter has no paid history, and the strangers' penalty pool is spent.
    StrangerPoolSpent,
    /// Its submitter pays this miner, but has paid too little in 90 days for what it would lock.
    OverPayerHistory {
        required: u128,
        cap: u128,
    },
    /// A listed or paying submitter's job whose full pre-claim check did not fit its band: it may
    /// lock at most this share of the stake (`[prover.sp1_preclaim]
    /// unchecked_collateral_fraction`).
    OverUnchecked {
        required: u128,
        cap: u128,
    },
    /// With every lock of this prover not settled (`held`: those held here, or the chain's figure and
    /// the claims it does not show yet, whichever is more), it would take more of the stake than all
    /// of them may lock together: not now, while they are (and never, when it alone is over).
    OverStake {
        held: u128,
        required: u128,
        cap: u128,
    },
}

impl CapVerdict {
    /// Whether the job stays over the cap for as long as it is Open (not only while others are held).
    pub(crate) fn is_final(&self) -> bool {
        match *self {
            CapVerdict::OverJob { .. }
            | CapVerdict::OverStrangerJob { .. }
            | CapVerdict::OverPayerHistory { .. }
            | CapVerdict::OverUnchecked { .. }
            | CapVerdict::StrangerPoolSpent => true,
            CapVerdict::OverStake { required, cap, .. } => required > cap,
            CapVerdict::OverStrangers { required, cap, .. } => required > cap,
            _ => false,
        }
    }

    /// The reason, for a log line.
    pub(crate) fn describe(&self) -> Option<String> {
        use super::fmt_hemi;
        match *self {
            CapVerdict::Admit => None,
            CapVerdict::OverJob { required, cap } => Some(format!(
                "it would lock up to {} HEMI of collateral, over the {} HEMI one job may lock ({FRACTION_ENV})",
                fmt_hemi(required),
                fmt_hemi(cap)
            )),
            CapVerdict::OverProgram { held, required, cap } => Some(format!(
                "its program's unsettled jobs here lock {} HEMI: with its {} HEMI that is over the {} HEMI \
                 one program may lock ({FRACTION_ENV})",
                fmt_hemi(held),
                fmt_hemi(required),
                fmt_hemi(cap)
            )),
            CapVerdict::OverSubmitter { held, required, cap } => Some(format!(
                "its submitter's unsettled jobs here lock {} HEMI: with its {} HEMI that is over the {} HEMI \
                 one submitter may lock ({FRACTION_ENV})",
                fmt_hemi(held),
                fmt_hemi(required),
                fmt_hemi(cap)
            )),
            CapVerdict::OverStrangerJob { required, cap } => Some(format!(
                "its submitter has no paid history here, and it would lock up to {} HEMI, over the \
                 {} HEMI one such job may lock ([prover.strangers] job_collateral_fraction)",
                fmt_hemi(required),
                fmt_hemi(cap)
            )),
            CapVerdict::OverStrangers { held, required, cap } => Some(format!(
                "jobs of submitters with no paid history lock {} HEMI here: with its {} HEMI that \
                 is over the {} HEMI they may lock together ([prover.strangers] locks_fraction)",
                fmt_hemi(held),
                fmt_hemi(required),
                fmt_hemi(cap)
            )),
            CapVerdict::StrangerPoolSpent => Some(
                "its submitter has no paid history here, and release penalties on such jobs \
                 have spent their pool ([prover.strangers] pool_fraction, pool_days)"
                    .to_string(),
            ),
            CapVerdict::OverPayerHistory { required, cap } => Some(format!(
                "it would lock up to {} HEMI, over the {} HEMI its submitter's payments here in 90 \
                 days allow one job ([prover.strangers] payer_collateral_multiple)",
                fmt_hemi(required),
                fmt_hemi(cap)
            )),
            CapVerdict::OverUnchecked { required, cap } => Some(format!(
                "its full pre-claim check costs more than its band, and it would lock up to {} \
                 HEMI, over the {} HEMI such a job may lock ([prover.sp1_preclaim] \
                 unchecked_collateral_fraction)",
                fmt_hemi(required),
                fmt_hemi(cap)
            )),
            CapVerdict::OverStake { held, required, cap } => Some(format!(
                "the locks this prover holds (on chain, and claims in flight) come to {} HEMI: with its {} \
                 HEMI that is over the {} HEMI of the stake they may lock together ({STAKE_FRACTION_KEY})",
                fmt_hemi(held),
                fmt_hemi(required),
                fmt_hemi(cap)
            )),
        }
    }
}

/// The decision: whether `job` (with id `jid`) may be claimed under `caps`, beside the unsettled
/// jobs `held` here (its own entry, if any, is not counted twice). No cap: admitted. No held job's
/// lock block is known ([`decide_with`]).
pub(crate) fn decide(
    jid: B256,
    job: &Exposure,
    caps: Caps,
    held: &HashMap<B256, Exposure>,
) -> CapVerdict {
    decide_with(jid, job, caps, held, &HashMap::new())
}

/// [`decide`], with the block each held job's lock is known at (`lock_at`). The stake-wide sum is the
/// larger of what is held here and, when `caps.chain` has a fresh reading, the chain's locked figure
/// plus the held jobs it does not count yet: those whose lock is not known at or before the block it
/// was read at (a claim still pending counts; one mined by then is in the figure already, the rule
/// the available-collateral gate uses). A reading of no known block adds nothing to its figure.
pub(crate) fn decide_with(
    jid: B256,
    job: &Exposure,
    caps: Caps,
    held: &HashMap<B256, Exposure>,
    lock_at: &HashMap<B256, u64>,
) -> CapVerdict {
    decide_with_reserved(jid, job, caps, held, lock_at, 0)
}

/// [`decide_with`], where `reserved` of what `held` counts is reservations: room kept for claims not
/// made yet, so never in the chain's figure (with a reading of no known block too, where the held
/// jobs' part of the figure cannot be told).
fn decide_with_reserved(
    jid: B256,
    job: &Exposure,
    caps: Caps,
    held: &HashMap<B256, Exposure>,
    lock_at: &HashMap<B256, u64>,
    reserved: u128,
) -> CapVerdict {
    refusals(jid, job, caps, held, lock_at, reserved)
        .into_iter()
        .next()
        .unwrap_or(CapVerdict::Admit)
}

/// Every cap that refuses `job` ([`decide_with_reserved`] takes the first): a refusal for good
/// alone, else each share whose room is taken, in the order program, submitter, stake.
fn refusals(
    jid: B256,
    job: &Exposure,
    caps: Caps,
    held: &HashMap<B256, Exposure>,
    lock_at: &HashMap<B256, u64>,
    reserved: u128,
) -> Vec<CapVerdict> {
    refusals_with(
        jid,
        job,
        caps,
        held,
        lock_at,
        reserved,
        &super::standing::standing,
    )
}

/// [`refusals`], with each submitter's standing (`standing::standing`) given.
fn refusals_with(
    jid: B256,
    job: &Exposure,
    caps: Caps,
    held: &HashMap<B256, Exposure>,
    lock_at: &HashMap<B256, u64>,
    reserved: u128,
    standing: &dyn Fn(Address) -> super::standing::Standing,
) -> Vec<CapVerdict> {
    use super::standing::Standing;
    let is_stranger = |a: Address| standing(a) == Standing::Stranger;
    let mut out = Vec::new();
    let required = job.collateral;
    let others = || held.iter().filter(|(j, _)| **j != jid).map(|(_, e)| e);
    let sum = |it: &mut dyn Iterator<Item = &Exposure>| {
        it.fold(0u128, |s, e| s.saturating_add(e.collateral))
    };
    // A payer's job: within what their payments allow one job.
    if let (Some(sc), Standing::Paying { paid_wei }) = (caps.stranger, standing(job.submitter)) {
        let cap = sc.payer_job(paid_wei);
        if required > cap {
            return vec![CapVerdict::OverPayerHistory { required, cap }];
        }
    }
    // Strangers first: their refusals for good come before any share's.
    if let Some(sc) = caps.stranger.filter(|_| is_stranger(job.submitter)) {
        if sc.pool_spent {
            return vec![CapVerdict::StrangerPoolSpent];
        }
        if required > sc.job {
            return vec![CapVerdict::OverStrangerJob {
                required,
                cap: sc.job,
            }];
        }
        let strangers = sum(&mut others().filter(|e| is_stranger(e.submitter)));
        if strangers.saturating_add(required) > sc.all {
            out.push(CapVerdict::OverStrangers {
                held: strangers,
                required,
                cap: sc.all,
            });
        }
    }
    if let Some(cap) = caps.job {
        if required > cap {
            return vec![CapVerdict::OverJob { required, cap }];
        }
        let program = sum(&mut others().filter(|e| e.program == job.program));
        if program.saturating_add(required) > cap {
            out.push(CapVerdict::OverProgram {
                held: program,
                required,
                cap,
            });
        }
        let submitter = sum(&mut others().filter(|e| e.submitter == job.submitter));
        if submitter.saturating_add(required) > cap {
            out.push(CapVerdict::OverSubmitter {
                held: submitter,
                required,
                cap,
            });
        }
    }
    if let Some(cap) = caps.stake {
        let here = sum(&mut others());
        let all = match caps.chain {
            None => here,
            Some(ChainLocked {
                locked,
                read_block: None,
            }) => here
                .saturating_sub(reserved)
                .max(locked)
                .saturating_add(reserved),
            Some(ChainLocked {
                locked,
                read_block: Some(read),
            }) => {
                let pending = sum(&mut held
                    .iter()
                    .filter(|(j, _)| {
                        **j != jid
                            && !super::lock_counted_on_chain(Some(read), lock_at.get(*j).copied())
                    })
                    .map(|(_, e)| e));
                here.max(locked.saturating_add(pending))
            }
        };
        if all.saturating_add(required) > cap {
            let v = CapVerdict::OverStake {
                held: all,
                required,
                cap,
            };
            if v.is_final() {
                return vec![v];
            }
            out.push(v);
        }
    }
    out
}

/// The unsettled jobs held here (or being claimed), by job id, and the block each one's lock is
/// known at once its claim mined (or a read found it ours); and the room reserved for jobs waiting
/// to claim ([`reserve`]).
#[derive(Default)]
struct Registry {
    held: HashMap<B256, Exposure>,
    lock_at: HashMap<B256, u64>,
    reserved: HashMap<B256, Reservation>,
    /// The order reservations were made in (a renewal keeps its place).
    #[cfg(any(target_os = "linux", windows, test))]
    next_seq: u64,
    /// Submitters whose reservations held room for [`MAX_RESERVATION_HOLD`], and until when none of
    /// their jobs may reserve again. By submitter, not job: a fresh job id would start over.
    cooling: HashMap<Address, Instant>,
    /// Each submitter's current stretch of reservations: the job that holds it and its place in
    /// line, when the stretch began, and until when its last reservation ran. Kept for
    /// [`RESERVATION_TTL`] past that, so a reservation that lapsed for a moment (a retry queued
    /// behind other simulations) resumes its place, and a next job of the same submitter its
    /// stretch, rather than starting a new one; once dropped, a stretch that did not end in a claim
    /// costs its submitter a cool-off as long as it held room ([`Registry::purge`]).
    stretch: HashMap<Address, Stretch>,
    /// The jobs admitted from a stretch whose claim has not landed yet, and the `since` of that
    /// stretch: [`claimed`] ends it whichever job of the submitter holds it by then.
    pending: HashMap<B256, (Address, Instant)>,
    /// The stretch of all reservations together, whatever their submitters (`holder` unused): many
    /// allowlisted addresses taking turns must not keep room reserved without a break, each within
    /// its own limit ([`MAX_ALL_RESERVATIONS_HOLD`]).
    all: Option<Stretch>,
    /// Until when no job may reserve, after all reservations together held room for
    /// [`MAX_ALL_RESERVATIONS_HOLD`].
    all_cooling: Option<Instant>,
}

/// A submitter's stretch of reservations ([`Registry::stretch`]).
#[derive(Debug, Clone, Copy)]
struct Stretch {
    /// The job whose reservation runs in it now (or last did), and its place in line.
    holder: B256,
    #[cfg(any(target_os = "linux", windows, test))]
    seq: u64,
    /// When it began.
    since: Instant,
    /// Until when its last reservation ran: what its cool-off is reckoned from.
    last: Instant,
    /// Until when it is kept besides (a claim admitted from it, landing): not hold time.
    keep: Instant,
}

/// Which shares' room a reservation waits for: every cap that refuses its job for as long as other
/// locks are held (a job may wait for its program's and its submitter's room at once, and the
/// stake's). It is counted only by the claims that compete for that room (the same program's, the
/// same submitter's, or every claim for the stake's), so a job held back by its own program's or
/// submitter's share keeps nothing from anyone else's, and none of the shares it needs is refilled
/// by a claim that does not count it while it waits for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Shares(u8);

impl Shares {
    pub(crate) const PROGRAM: Shares = Shares(1);
    pub(crate) const SUBMITTER: Shares = Shares(2);
    pub(crate) const STAKE: Shares = Shares(4);

    fn has(self, s: Shares) -> bool {
        self.0 & s.0 != 0
    }

    /// The shares the refusals that hold only while other locks are held name.
    #[cfg(any(target_os = "linux", windows, test))]
    fn of(vs: &[CapVerdict]) -> Shares {
        vs.iter().fold(Shares::default(), |acc, v| {
            acc | match v {
                CapVerdict::OverProgram { .. } => Shares::PROGRAM,
                CapVerdict::OverSubmitter { .. } => Shares::SUBMITTER,
                CapVerdict::OverStake { .. } if !v.is_final() => Shares::STAKE,
                _ => Shares::default(),
            }
        })
    }

    /// Whether a claim of `claim` competes for room these shares keep for `waiting`.
    fn compete(self, waiting: &Exposure, claim: &Exposure) -> bool {
        self.has(Shares::STAKE)
            || (self.has(Shares::SUBMITTER) && waiting.submitter == claim.submitter)
            || (self.has(Shares::PROGRAM) && waiting.program == claim.program)
    }
}

impl std::ops::BitOr for Shares {
    type Output = Shares;
    fn bitor(self, o: Shares) -> Shares {
        Shares(self.0 | o.0)
    }
}

/// Room kept for a job that waits to claim: what its claim would lock, the shares it waits for, its
/// place in line, and when it lapses unless renewed.
#[derive(Debug, Clone, Copy)]
struct Reservation {
    exposure: Exposure,
    shares: Shares,
    seq: u64,
    until: Instant,
    /// When its submitter's stretch of reservations began.
    since: Instant,
}

/// How long a reservation lasts unless its job renews it (each retry of a job still waiting does):
/// a few of the witness path's cap-wait retries, so one job that stops waiting (claimed by another
/// prover, cancelled, no longer served) holds no room for long.
pub(crate) const RESERVATION_TTL: Duration = Duration::from_secs(60);

/// The longest one submitter's jobs hold room at a stretch: long enough for the locks in a share to
/// settle in the usual run of things (minutes), short of keeping other claims out while a lock of
/// days does.
pub(crate) const MAX_RESERVATION_HOLD: Duration = Duration::from_secs(30 * 60);

/// The longest reservations hold room together without a break, whatever their submitters: twice
/// one submitter's, then none for [`RESERVATION_COOL_OFF`]. A stretch of all ends when nothing is
/// reserved for [`RESERVATION_TTL`], or with a claim that lands while nothing else is reserved.
pub(crate) const MAX_ALL_RESERVATIONS_HOLD: Duration = Duration::from_secs(60 * 60);

/// After [`MAX_RESERVATION_HOLD`], how long the submitter's jobs wait as any job does (no
/// reservation) before one may reserve again. A stretch given up sooner (its job judged, cancelled,
/// no longer waiting) costs as long as it held room: a caller cannot hold room nearly all the time by
/// dropping each job just short of the limit.
pub(crate) const RESERVATION_COOL_OFF: Duration = Duration::from_secs(15 * 60);

impl Registry {
    /// What `jid`'s decision (for `job`) counts as held at `now`: the jobs held here, and the live
    /// reservations of other jobs that compete with it for their share's room (any for the stake's;
    /// the same program's or submitter's for theirs): all of those when `jid` holds none (an inline
    /// claim, or a witness job deciding for the first time), else only those made before its own.
    fn counted(
        &self,
        jid: B256,
        job: &Exposure,
        now: Instant,
    ) -> std::borrow::Cow<'_, HashMap<B256, Exposure>> {
        // A lapsed reservation of its own keeps no place in line.
        let own = self
            .reserved
            .get(&jid)
            .filter(|r| r.until > now)
            .map(|r| r.seq);
        let mut extra = self
            .reserved
            .iter()
            .filter(|(j, r)| {
                **j != jid
                    && r.until > now
                    && !self.held.contains_key(*j)
                    && own.is_none_or(|own| r.seq < own)
                    && r.shares.compete(&r.exposure, job)
            })
            .peekable();
        if extra.peek().is_none() {
            return std::borrow::Cow::Borrowed(&self.held);
        }
        let mut all = self.held.clone();
        all.extend(extra.map(|(j, r)| (*j, r.exposure)));
        std::borrow::Cow::Owned(all)
    }

    fn decide(&self, jid: B256, job: &Exposure, caps: Caps, now: Instant) -> CapVerdict {
        self.refusals(jid, job, caps, now)
            .into_iter()
            .next()
            .unwrap_or(CapVerdict::Admit)
    }

    fn refusals(&self, jid: B256, job: &Exposure, caps: Caps, now: Instant) -> Vec<CapVerdict> {
        let counted = self.counted(jid, job, now);
        // What reservations add to `counted` (none of them is on chain, whatever the chain says).
        let reserved = counted
            .iter()
            .filter(|(j, _)| !self.held.contains_key(*j))
            .fold(0u128, |s, (_, e)| s.saturating_add(e.collateral));
        refusals(jid, job, caps, &counted, &self.lock_at, reserved)
    }

    /// Ends `submitter`'s stretch: its reservations dropped, none for [`RESERVATION_COOL_OFF`].
    fn cool_off(&mut self, submitter: Address, now: Instant) {
        self.reserved
            .retain(|_, v| v.exposure.submitter != submitter);
        self.stretch.remove(&submitter);
        self.cooling.insert(submitter, now + RESERVATION_COOL_OFF);
    }

    /// Drops lapsed reservations, ended cool-offs, and stretches no reservation ran in for
    /// [`RESERVATION_TTL`]: a stretch dropped so (not ended by a claim) costs its submitter a
    /// cool-off as long as it held room, at most [`RESERVATION_COOL_OFF`].
    fn purge(&mut self, now: Instant) {
        self.reserved.retain(|_, v| v.until > now);
        let mut ended = Vec::new();
        self.stretch.retain(|s, st| {
            let keep = st.last.max(st.keep) + RESERVATION_TTL > now;
            if !keep {
                ended.push((
                    *s,
                    st.last + st.last.duration_since(st.since).min(RESERVATION_COOL_OFF),
                ));
            }
            keep
        });
        for (s, until) in ended {
            let c = self.cooling.entry(s).or_insert(until);
            *c = (*c).max(until);
        }
        self.cooling.retain(|_, until| *until > now);
        // The stretch of all: dropped as a submitter's is, a cool-off as long as it held (at most
        // the cool-off) when it ran to its end, none otherwise (one submitter's limit charges that).
        if let Some(st) = self
            .all
            .filter(|st| st.last.max(st.keep) + RESERVATION_TTL <= now)
        {
            if st.last.duration_since(st.since) >= MAX_ALL_RESERVATIONS_HOLD {
                self.all_cooling = Some(st.last + RESERVATION_COOL_OFF);
            }
            self.all = None;
        }
        if self.all_cooling.is_some_and(|c| c <= now) {
            self.all_cooling = None;
        }
    }

    /// Ends the stretch of all reservations: every reservation dropped, none for
    /// [`RESERVATION_COOL_OFF`].
    fn cool_off_all(&mut self, now: Instant) {
        self.reserved.clear();
        self.all = None;
        self.all_cooling = Some(now + RESERVATION_COOL_OFF);
    }
}

static HELD: Mutex<Option<Registry>> = Mutex::new(None);

fn with_registry<T>(f: impl FnOnce(&mut Registry) -> T) -> T {
    let mut g = HELD.lock().unwrap_or_else(|p| p.into_inner());
    f(g.get_or_insert_with(Registry::default))
}

/// What the job `jid` held here locks, wei, if it is held.
pub(crate) fn held_collateral(jid: B256) -> Option<u128> {
    with_held(|h| h.get(&jid).map(|e| e.collateral))
}

/// What every lock held here would cost in release penalties, at the contract's least rate (the
/// daily penalty budget counts it once a release has been counted).
pub(crate) fn held_release_penalties() -> u128 {
    with_held(|h| {
        h.values().fold(0u128, |s, e| {
            s.saturating_add(
                e.collateral
                    .saturating_mul(super::standing::RELEASE_PENALTY_BPS)
                    / 10_000,
            )
        })
    })
}

/// The penalty of one release at the deployment's per-job floor collateral (0 while unread).
pub(crate) fn floor_release_penalty() -> u128 {
    floor()
        .unwrap_or(0)
        .saturating_mul(super::standing::RELEASE_PENALTY_BPS)
        / 10_000
}

fn with_held<T>(f: impl FnOnce(&mut HashMap<B256, Exposure>) -> T) -> T {
    with_registry(|r| f(&mut r.held))
}

/// [`decide_with`] against the unsettled jobs held now and the room reserved ahead of `jid`.
pub(crate) fn check(jid: B256, job: &Exposure, caps: Caps) -> CapVerdict {
    with_registry(|r| r.decide(jid, job, caps, Instant::now()))
}

/// [`check`] and, when admitted, [`record`] in one step (its reservation, if any, becomes the held
/// entry): two claims deciding at once never both take the last of a program's (or the stake's)
/// room.
pub(crate) fn admit(jid: B256, job: Exposure, caps: Caps) -> CapVerdict {
    with_registry(|r| {
        let now = Instant::now();
        let v = r.decide(jid, &job, caps, now);
        if v == CapVerdict::Admit {
            // Its reservation (lapsed or not) becomes the held entry. The stretch it ran in ends
            // only once the claim lands ([`claimed`]): a claim not sent, lost or failed must not
            // have reset its submitter's hold limit and cool-off. Kept meanwhile for the claim's
            // time, which is not hold time.
            r.reserved.remove(&jid);
            if let Some(s) = r
                .stretch
                .get_mut(&job.submitter)
                .filter(|s| s.holder == jid)
            {
                s.keep = s.keep.max(now + CLAIM_GRACE);
                r.pending.insert(jid, (job.submitter, s.since));
            }
            r.held.insert(jid, job);
        }
        v
    })
}

/// How long an admitted job's stretch is kept for its claim to land ([`claimed`]) before it is
/// dropped as given up (with its cool-off).
const CLAIM_GRACE: Duration = Duration::from_secs(10 * 60);

/// `jid`'s claim landed, by whatever path (a recovered lock too): the stretch it was admitted from
/// ends without a cool-off. A no-op unless `jid` was admitted from a stretch.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn claimed_pending(jid: B256) {
    let submitter = with_registry(|r| r.pending.get(&jid).map(|(s, _)| *s));
    if let Some(s) = submitter {
        claimed_at(jid, s, Instant::now());
    }
}

/// `jid`'s claim landed: the stretch of its submitter's reservations it was admitted from ends
/// without a cool-off, whichever job of the submitter holds it now (one that reserved while the
/// claim was on its way starts a stretch of its own).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn claimed(jid: B256, submitter: Address) {
    claimed_at(jid, submitter, Instant::now());
}

#[cfg(any(target_os = "linux", windows, test))]
fn claimed_at(jid: B256, submitter: Address, now: Instant) {
    with_registry(|r| {
        let Some((s, since)) = r.pending.remove(&jid) else {
            return;
        };
        // Nothing else reserved: the stretch of all ends with the claim too.
        if !r.reserved.values().any(|v| v.until > now) {
            r.all = None;
        }
        if s != submitter || r.stretch.get(&submitter).is_none_or(|st| st.since != since) {
            return;
        }
        r.stretch.remove(&submitter);
        let next = r
            .reserved
            .iter_mut()
            .find(|(_, v)| v.exposure.submitter == submitter && v.since == since);
        if let Some((j, v)) = next {
            v.since = now;
            let st = Stretch {
                holder: *j,
                seq: v.seq,
                since: now,
                last: v.until,
                keep: v.until,
            };
            r.stretch.insert(submitter, st);
        }
    });
}

/// Keeps room for `jid`, which is ready to claim but finds room it needs taken by the locks held
/// here: until [`RESERVATION_TTL`] from now, every claim competing for the shares that refuse it
/// (under `caps`, as it decides now) and deciding after it counts `job` as held. A job that reserved
/// already renews its reservation (the shares as they refuse it now) and keeps its place in line.
/// Whether it holds room now; `false` (and any reservation it held is dropped) when:
/// - another job of its submitter holds a reservation (one at a time per submitter: many jobs of
///   one caller must not add up to keep everyone else out);
/// - it waits for the stake's room, or its program's, and another job holds that already (one at a
///   time);
/// - its submitter's reservations held room for [`MAX_RESERVATION_HOLD`] (they are dropped, and none
///   of its jobs may reserve for [`RESERVATION_COOL_OFF`]), or are cooling off.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn reserve(jid: B256, job: Exposure, caps: Caps) -> bool {
    let now = Instant::now();
    let shares = with_registry(|r| {
        r.purge(now);
        Shares::of(&r.refusals(jid, &job, caps, now))
    });
    reserve_shares_at(jid, job, shares, now)
}

#[cfg(any(target_os = "linux", windows, test))]
fn reserve_shares_at(jid: B256, job: Exposure, shares: Shares, now: Instant) -> bool {
    with_registry(|r| {
        r.purge(now);
        let submitter = job.submitter;
        let all_since = r.all.map_or(now, |a| a.since);
        if r.all_cooling.is_some() {
            r.reserved.remove(&jid);
            return false;
        }
        if now.duration_since(all_since) >= MAX_ALL_RESERVATIONS_HOLD {
            r.cool_off_all(now);
            return false;
        }
        let taken = r.cooling.contains_key(&submitter)
            || r.reserved.iter().any(|(j, v)| {
                *j != jid
                    && (v.exposure.submitter == submitter
                        || (shares.has(Shares::STAKE) && v.shares.has(Shares::STAKE))
                        || (shares.has(Shares::PROGRAM)
                            && v.shares.has(Shares::PROGRAM)
                            && v.exposure.program == job.program))
            });
        if taken {
            r.reserved.remove(&jid);
            return false;
        }
        // The same job keeps its place; a next job of the submitter its stretch, at the back.
        let kept = r.stretch.get(&submitter).map(|st| st.keep);
        let (seq, since) = match r.stretch.get(&submitter) {
            Some(st) if st.holder == jid => (st.seq, st.since),
            Some(st) => {
                r.next_seq += 1;
                (r.next_seq, st.since)
            }
            None => {
                r.next_seq += 1;
                (r.next_seq, now)
            }
        };
        if now.duration_since(since) >= MAX_RESERVATION_HOLD {
            r.cool_off(submitter, now);
            return false;
        }
        // Never past the stretch's end, nor the stretch of all's.
        let until = (now + RESERVATION_TTL)
            .min(since + MAX_RESERVATION_HOLD)
            .min(all_since + MAX_ALL_RESERVATIONS_HOLD);
        r.reserved.insert(
            jid,
            Reservation {
                exposure: job,
                shares,
                seq,
                until,
                since,
            },
        );
        let all = r.all.get_or_insert(Stretch {
            holder: B256::ZERO,
            seq: 0,
            since: now,
            last: until,
            keep: until,
        });
        all.last = all.last.max(until);
        all.keep = all.keep.max(until);
        let keep = kept.map_or(until, |k| k.max(until));
        r.stretch.insert(
            submitter,
            Stretch {
                holder: jid,
                seq,
                since,
                last: until,
                keep,
            },
        );
        true
    })
}

/// Keeps `jid`'s reservation, if it holds one, for another [`RESERVATION_TTL`] (never past its
/// stretch's end): the job still waits though nothing could look at it now. At the end of the
/// stretch its submitter cools off.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn renew(jid: B256) {
    renew_at(jid, Instant::now());
}

fn renew_at(jid: B256, now: Instant) {
    with_registry(|r| {
        // A lapsed reservation is not renewed (the stretch it ran in costs its cool-off once
        // dropped); a live one never runs past its stretch's end (`until` is clamped to it).
        r.purge(now);
        let Some(v) = r.reserved.get(&jid).copied() else {
            return;
        };
        if now.duration_since(v.since) >= MAX_RESERVATION_HOLD {
            r.cool_off(v.exposure.submitter, now);
            return;
        }
        let all_since = r.all.map_or(now, |a| a.since);
        if now.duration_since(all_since) >= MAX_ALL_RESERVATIONS_HOLD {
            r.cool_off_all(now);
            return;
        }
        let until = (now + RESERVATION_TTL)
            .min(v.since + MAX_RESERVATION_HOLD)
            .min(all_since + MAX_ALL_RESERVATIONS_HOLD);
        if let Some(all) = r.all.as_mut() {
            all.last = all.last.max(until);
            all.keep = all.keep.max(until);
        }
        if let Some(v) = r.reserved.get_mut(&jid) {
            v.until = until;
        }
        if let Some(s) = r.stretch.get_mut(&v.exposure.submitter) {
            s.last = until;
            s.keep = s.keep.max(until);
        }
    });
}

/// Every reservation `still_waits` says (for its job and submitter) is still waited on renewed
/// ([`renew`]: never past its stretch's end, which then cools its submitter off), every other
/// dropped: once a tick, whatever holds the claims back.
pub(crate) fn renew_waiting(still_waits: impl Fn(B256, Address) -> bool) {
    let now = Instant::now();
    let jids: Vec<(B256, Address)> = with_registry(|r| {
        r.reserved
            .iter()
            .map(|(j, v)| (*j, v.exposure.submitter))
            .collect()
    });
    for (jid, submitter) in jids {
        if still_waits(jid, submitter) {
            renew_at(jid, now);
        } else {
            unreserve(jid);
        }
    }
}

/// `jid` no longer waits for room (judged, aborted, set aside). Its submitter's stretch and any
/// cool-off stay: a next job of the same submitter does not start over, and a stretch given up
/// costs its cool-off once dropped.
pub(crate) fn unreserve(jid: B256) {
    with_registry(|r| {
        r.reserved.remove(&jid);
    });
}

/// Whether `jid` is refused only for room reservations keep (it would be admitted against the
/// locks held here alone): the "Capped" line then says room is kept for a waiting job, not that
/// the stake is short.
pub(crate) fn refused_only_for_reservations(jid: B256, job: &Exposure, caps: Caps) -> bool {
    with_registry(|r| {
        r.decide(jid, job, caps, Instant::now()) != CapVerdict::Admit
            && decide_with(jid, job, caps, &r.held, &r.lock_at) == CapVerdict::Admit
    })
}

/// Whether `jid` holds a reservation that has not lapsed.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn is_reserved(jid: B256) -> bool {
    with_registry(|r| {
        r.reserved
            .get(&jid)
            .is_some_and(|v| v.until > Instant::now())
    })
}

/// `jid`'s lock is known at `block` (its claim's receipt, or a read that found it ours): a stake read
/// at or after it already counts it.
pub(crate) fn note_lock_block(jid: B256, block: u64) {
    with_registry(|r| {
        r.lock_at.insert(jid, block);
    });
}

/// Counts `jid` as held and unsettled (a claim the brain commits, a lock recovered).
pub(crate) fn record(jid: B256, job: Exposure) {
    with_held(|held| {
        held.insert(jid, job);
    });
}

/// Counts a recovered lock that is being released, not driven: its program is not read, so it
/// counts only toward the stake-wide sum (`collateral` locked: what it locked when that is known,
/// else the deployment's floor) until its release settles. An entry the lock already has is kept, at
/// the larger of the two.
pub(crate) fn record_settling(jid: B256, collateral: u128) {
    with_held(|held| {
        let e = held.entry(jid).or_insert(Exposure {
            program: B256::ZERO,
            submitter: Address::ZERO,
            collateral,
        });
        e.collateral = e.collateral.max(collateral);
    });
}

/// Raises what `jid` counts at to `collateral`, if it is counted at all and at less (a release
/// recorded at the floor whose real collateral was read after).
pub(crate) fn raise(jid: B256, collateral: u128) {
    with_held(|held| {
        if let Some(e) = held.get_mut(&jid) {
            e.collateral = e.collateral.max(collateral);
        }
    });
}

/// `jid` is settled, or no longer held. A reservation it holds is not touched: a witness job that
/// gives up a claim attempt for want of room forgets its intent and keeps waiting ([`unreserve`]).
pub(crate) fn forget(jid: B256) {
    with_registry(|r| {
        r.held.remove(&jid);
        r.lock_at.remove(&jid);
        r.pending.remove(&jid);
    });
}

/// Keeps only the jobs `keep` says are still held and unsettled.
pub(crate) fn retain(keep: impl Fn(&B256) -> bool) {
    with_registry(|r| {
        r.held.retain(|j, _| keep(j));
        let held = &r.held;
        r.lock_at.retain(|j, _| held.contains_key(j));
        // An admitted claim that never landed and was dropped (no forget, no claimed) leaves its
        // pending entry: only held jobs keep one.
        r.pending.retain(|j, _| held.contains_key(j));
    });
}

/// How long past its window a journalled lock still counts here: an entry left behind (a bug, a lock
/// no pass has dropped) must not hold cap room for ever. A lock really held that long (through a
/// pause's grace) still counts in the chain's own figure.
pub(crate) const JOURNAL_STALE_AFTER_SECS: u64 = 3600;

/// Whether a journal entry still counts as a held lock at `now` (unix seconds): until an hour past its
/// recorded cutoff and the prover grace or, with no cutoff recorded (a claim not yet seen locked), an
/// hour past the age at which recovery drops a claim intent.
pub(crate) fn journal_entry_counts(lock_deadline: u64, claimed_at: i64, now: u64) -> bool {
    let end = if lock_deadline != 0 {
        lock_deadline.saturating_add(zkminer_chain::auction::PROVER_GRACE_SECS)
    } else {
        u64::try_from(claimed_at)
            .unwrap_or(0)
            .saturating_add(super::CLAIM_INTENT_MAX_AGE_SECS)
    };
    now <= end.saturating_add(JOURNAL_STALE_AFTER_SECS)
}

/// The jobs the journal holds a lock of (or a claim that may have landed) that still count at `now`
/// ([`journal_entry_counts`]). A lock handed back by its task, kept, or not yet found again by
/// recovery is still on chain, so it keeps its place in the registry until the journal drops it
/// (fulfilled, released, found ended).
pub(crate) fn journalled_locks(journal: &crate::journal::JobJournal, now: u64) -> HashSet<B256> {
    journal
        .entries
        .iter()
        .filter(|(_, e)| journal_entry_counts(e.lock_deadline, e.claimed_at, now))
        .map(|(j, _)| *j)
        .collect()
}

/// A job's task ended: it leaves the registry unless the journal still holds its lock (`journalled`,
/// from [`journalled_locks`]), as after a hand-back to recovery.
pub(crate) fn forget_unless_journalled(jid: B256, journalled: &HashSet<B256>) {
    if !journalled.contains(&jid) {
        forget(jid);
    }
}

/// The registry is process-wide: the tests that use it (here and in the witness runtime) take turns.
#[cfg(test)]
pub(crate) fn registry_turn() -> std::sync::MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|p| p.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::run::ONE_HEMI_WEI;
    use zkminer_chain::auction::compute_collateral;

    const HEMI: u128 = ONE_HEMI_WEI;
    /// The deployment's per-job floor on 743111.
    const FLOOR: u128 = 100 * HEMI;

    fn policy(fraction: f64) -> CapPolicy {
        CapPolicy {
            fraction,
            floor: FLOOR,
        }
    }

    /// The per-job cap alone, as before the stake-wide one.
    fn jc(job: Option<u128>) -> Caps {
        Caps {
            job,
            stake: None,
            chain: None,
            stranger: None,
        }
    }

    use super::registry_turn;

    fn job(program: u8, submitter: u8, collateral: u128) -> Exposure {
        Exposure {
            program: B256::repeat_byte(program),
            submitter: Address::repeat_byte(submitter),
            collateral,
        }
    }

    /// A stranger's job (submitter 0x5x) is held to the strangers' caps; a payer's (0x6x, paid
    /// 1,000 HEMI) is not; the pool, once spent, refuses strangers for good and nobody else.
    #[test]
    fn strangers_are_held_to_their_own_caps() {
        use super::super::standing::Standing;
        let id = |b: u8| B256::repeat_byte(b);
        let stranger = |a: Address| {
            if a.0[0] & 0xf0 == 0x50 {
                Standing::Stranger
            } else {
                Standing::Paying {
                    paid_wei: 1_000 * HEMI,
                }
            }
        };
        let caps = Caps {
            job: Some(500 * HEMI),
            stake: Some(1_000 * HEMI),
            chain: None,
            stranger: Some(StrangerCaps {
                job: 100 * HEMI,
                all: 200 * HEMI,
                pool_spent: false,
                payer_multiple: 4.0,
            }),
        };
        let none = HashMap::new();
        let decide = |j: &Exposure, held: &HashMap<B256, Exposure>, caps: Caps| {
            refusals_with(id(0x01), j, caps, held, &HashMap::new(), 0, &stranger)
                .into_iter()
                .next()
                .unwrap_or(CapVerdict::Admit)
        };
        // Over a stranger's per-job cap: for good. A payer's job of the same size: admitted.
        let v = decide(&job(1, 0x51, 150 * HEMI), &none, caps);
        assert!(matches!(v, CapVerdict::OverStrangerJob { .. }) && v.is_final());
        assert_eq!(
            decide(&job(1, 0x61, 150 * HEMI), &none, caps),
            CapVerdict::Admit
        );
        // Strangers' locks together: 2 x 100 held by two strangers, a third waits; a payer's
        // held job does not count toward them.
        let held = HashMap::from([
            (id(0x10), job(2, 0x52, 100 * HEMI)),
            (id(0x11), job(3, 0x53, 100 * HEMI)),
            (id(0x12), job(4, 0x62, 300 * HEMI)),
        ]);
        let v = decide(&job(5, 0x54, 50 * HEMI), &held, caps);
        assert!(
            matches!(v, CapVerdict::OverStrangers { held, .. } if held == 200 * HEMI)
                && !v.is_final()
        );
        assert_eq!(
            decide(&job(5, 0x64, 50 * HEMI), &held, caps),
            CapVerdict::Admit
        );
        // The pool spent: every stranger job is refused, nobody else's.
        let spent = Caps {
            stranger: Some(StrangerCaps {
                pool_spent: true,
                ..caps.stranger.unwrap()
            }),
            ..caps
        };
        let v = decide(&job(6, 0x55, HEMI), &none, spent);
        assert!(v == CapVerdict::StrangerPoolSpent && v.is_final() && v.describe().is_some());
        assert_eq!(decide(&job(6, 0x65, HEMI), &none, spent), CapVerdict::Admit);
        // No stranger caps (stake unknown): the other caps only.
        let off = Caps {
            stranger: None,
            ..caps
        };
        assert_eq!(
            decide(&job(1, 0x51, 150 * HEMI), &none, off),
            CapVerdict::Admit
        );
    }

    /// A payer's job may lock what their payments allow, and at least a stranger job's cap.
    #[test]
    fn a_payers_job_is_held_to_its_payment_history() {
        use super::super::standing::Standing;
        let id = |b: u8| B256::repeat_byte(b);
        let paid = |wei: u128| move |_: Address| Standing::Paying { paid_wei: wei };
        let caps = Caps {
            job: Some(500 * HEMI),
            stake: Some(1_000 * HEMI),
            chain: None,
            stranger: Some(StrangerCaps {
                job: 100 * HEMI,
                all: 200 * HEMI,
                pool_spent: false,
                payer_multiple: 4.0,
            }),
        };
        let decide = |j: &Exposure, s: &dyn Fn(Address) -> Standing| {
            refusals_with(id(0x01), j, caps, &HashMap::new(), &HashMap::new(), 0, s)
                .into_iter()
                .next()
                .unwrap_or(CapVerdict::Admit)
        };
        // Paid 50 HEMI: 4 x 50 = 200 HEMI for one job; a 300 HEMI lock is over it, for good.
        let v = decide(&job(1, 0x61, 300 * HEMI), &paid(50 * HEMI));
        assert!(
            matches!(v, CapVerdict::OverPayerHistory { cap, .. } if cap == 200 * HEMI)
                && v.is_final()
                && v.describe().is_some()
        );
        assert_eq!(
            decide(&job(1, 0x61, 200 * HEMI), &paid(50 * HEMI)),
            CapVerdict::Admit
        );
        // Paid little: still a stranger job's cap.
        assert_eq!(
            decide(&job(1, 0x61, 100 * HEMI), &paid(1)),
            CapVerdict::Admit
        );
        // A listed submitter is held to neither.
        assert_eq!(
            decide(&job(1, 0x61, 450 * HEMI), &|_| Standing::Listed),
            CapVerdict::Admit
        );
    }

    #[test]
    fn the_fraction_is_read_from_the_variable_or_defaults_to_half() {
        assert_eq!(parse_fraction(None), Ok(0.5));
        assert_eq!(parse_fraction(Some("0.25")), Ok(0.25));
        assert_eq!(parse_fraction(Some(" 1 ")), Ok(1.0));
        assert_eq!(parse_fraction(Some("0")), Ok(0.0));
        // Unreadable: refused, with the text, for the caller's warning.
        // Above 1 too: `5` meant as 5% would be a cap no job reaches.
        for bad in ["", "half", "-0.5", "NaN", "inf", "50%", "5", "1.01", "100"] {
            assert_eq!(parse_fraction(Some(bad)), Err(bad.to_string()), "{bad:?}");
        }
    }

    /// H21: the stake `n` jobs need, from the caps themselves. One job fits at the floor; from two on
    /// the stake must be twice what they lock (two at the floor: 400 HEMI, not 200), and the advised
    /// stake is exactly enough: the gate admits the n-th job beside the others at it, and a stake one
    /// HEMI under it refuses that job.
    #[test]
    fn stake_for_slots_is_what_the_gate_admits() {
        assert_eq!(stake_for_slots(0, FLOOR, 0.5, FLOOR), 0);
        // One job under (at) the floor: the floor.
        assert_eq!(stake_for_slots(1, FLOOR, 0.5, FLOOR), FLOOR);
        // One job over the floor: twice its lock.
        assert_eq!(stake_for_slots(1, 150 * HEMI, 0.5, FLOOR), 300 * HEMI);
        for n in 2..=4usize {
            assert_eq!(
                stake_for_slots(n, FLOOR, 0.5, FLOOR),
                2 * n as u128 * FLOOR,
                "{n}"
            );
        }
        assert_eq!(stake_for_slots(2, 150 * HEMI, 0.5, FLOOR), 600 * HEMI);
        // Another share: a quarter wants four times the locks.
        assert_eq!(stake_for_slots(2, FLOOR, 0.25, FLOOR), 800 * HEMI);
        // The cap off: only the chain's free-stake check, the locks themselves.
        assert_eq!(stake_for_slots(3, FLOOR, 0.0, FLOOR), 300 * HEMI);
        // A share over 1 never advises less than the locks.
        assert_eq!(stake_for_slots(2, FLOOR, 2.0, FLOOR), 200 * HEMI);
        // Both caps: the larger.
        assert_eq!(
            stake_for_slots_under(2, FLOOR, policy(0.25), policy(0.5)),
            800 * HEMI
        );

        // Against the gate: n jobs of one program and submitter at the advised stake.
        for (n, lock) in [
            (1usize, FLOOR),
            (1, 150 * HEMI),
            (2, FLOOR),
            (3, FLOOR),
            (2, 333 * HEMI + 7),
        ] {
            let stake = stake_for_slots_under(n, lock, policy(0.5), policy(0.5));
            let held: HashMap<B256, Exposure> = (1..n as u8)
                .map(|i| (B256::repeat_byte(i), job(1, 1, lock)))
                .collect();
            let at = |stake: u128| {
                let caps = Caps {
                    job: policy(0.5).cap(stake),
                    stake: policy(0.5).cap(stake),
                    chain: None,
                    stranger: None,
                };
                decide(B256::ZERO, &job(1, 1, lock), caps, &held)
            };
            assert_eq!(at(stake), CapVerdict::Admit, "{n} x {lock} at {stake}");
            assert!(stake >= n as u128 * lock, "the free stake covers them");
            if stake > FLOOR {
                assert_ne!(
                    at(stake - HEMI),
                    CapVerdict::Admit,
                    "{n} x {lock}: not over-advised"
                );
            }
        }
    }

    #[test]
    fn the_jobs_a_stake_holds_at_once() {
        let p = policy(0.5);
        assert_eq!(slots_for_stake(0, FLOOR, p, p), 0);
        assert_eq!(slots_for_stake(99 * HEMI, FLOOR, p, p), 0);
        assert_eq!(slots_for_stake(100 * HEMI, FLOOR, p, p), 1);
        // 200-399: still one (two at the floor lock half of no less than 400).
        assert_eq!(slots_for_stake(399 * HEMI, FLOOR, p, p), 1);
        assert_eq!(slots_for_stake(400 * HEMI, FLOOR, p, p), 2);
        assert_eq!(slots_for_stake(850 * HEMI, FLOOR, p, p), 4);
    }

    /// Below this maximum price a job at the default 150% locks the floor.
    #[test]
    fn the_floor_holds_up_to_two_thirds_of_it_at_the_default_rate() {
        let limit = floor_price_limit(FLOOR, 15_000);
        assert_eq!(compute_collateral(limit, 15_000, FLOOR), FLOOR);
        assert!(compute_collateral(limit + HEMI, 15_000, FLOOR) > FLOOR);
        assert_eq!(limit / HEMI, 66);
    }

    #[test]
    fn no_cap_without_a_stake_or_with_the_cap_off() {
        assert_eq!(policy(0.5).cap(0), None);
        assert_eq!(policy(0.0).cap(1_000 * HEMI), None);
        assert_eq!(policy(0.5).cap(1_000 * HEMI), Some(500 * HEMI));
        assert_eq!(
            decide(
                B256::ZERO,
                &job(1, 1, u128::MAX),
                Caps::default(),
                &HashMap::new()
            ),
            CapVerdict::Admit
        );
    }

    /// A rig staked for one job at the deployment's floor: half its stake is under what every job
    /// locks, so without the floor the cap set every job aside, honest ones too.
    #[test]
    fn a_stake_of_one_or_two_floors_can_claim_one_honest_job() {
        // An honest job: a 5 HEMI price at 150%, floored at 100 HEMI.
        let honest = compute_collateral(5 * HEMI, 15_000, FLOOR);
        assert_eq!(honest, FLOOR);
        for stake_hemi in [100u128, 150, 199] {
            let stake = stake_hemi * HEMI;
            let p = policy(0.5);
            assert!(p.floor_sets_cap(stake), "{stake_hemi}");
            let cap = p.cap(stake);
            assert_eq!(cap, Some(FLOOR), "{stake_hemi}");
            assert_eq!(
                decide(B256::ZERO, &job(1, 1, honest), jc(cap), &HashMap::new()),
                CapVerdict::Admit,
                "{stake_hemi}"
            );
            // One at a time: a second job of the same program waits for the first.
            let held = HashMap::from([(B256::repeat_byte(9), job(1, 1, honest))]);
            assert!(matches!(
                decide(B256::ZERO, &job(1, 2, honest), jc(cap), &held),
                CapVerdict::OverProgram { .. }
            ));
        }
        assert!(!policy(0.5).floor_sets_cap(200 * HEMI));
        assert!(!policy(0.0).floor_sets_cap(150 * HEMI));
    }

    /// The case the cap is for, at localnet's stake: a job whose terms its submitter chose (500% at a
    /// 120 HEMI maximum price: 600 HEMI) fits in the free stake, so the stake check alone would claim
    /// it, and a forced release would then burn a share of most of the stake. An honest job is far
    /// under the cap.
    #[test]
    fn a_job_asking_for_most_of_the_stake_is_set_aside_and_an_honest_one_is_not() {
        let stake = 1_000 * HEMI;
        let cap = policy(DEFAULT_FRACTION).cap(stake);
        let decoy = compute_collateral(120 * HEMI, 50_000, FLOOR);
        assert_eq!(decoy, 600 * HEMI);
        assert!(decoy <= stake, "the stake check alone would admit it");
        let v = decide(B256::ZERO, &job(1, 1, decoy), jc(cap), &HashMap::new());
        assert_eq!(
            v,
            CapVerdict::OverJob {
                required: decoy,
                cap: 500 * HEMI
            }
        );
        assert!(v.is_final() && v.describe().unwrap().contains("600.00 HEMI"));
        let honest = compute_collateral(5 * HEMI, 15_000, FLOOR);
        assert_eq!(
            decide(B256::ZERO, &job(2, 2, honest), jc(cap), &HashMap::new()),
            CapVerdict::Admit
        );
    }

    /// What the brain, the witness gate and the watch-only inspector size a job at (`claim_exposure`):
    /// its collateral at its maximum price under its own terms, whatever the current price, so a job
    /// claimed early on its ramp is held to what its claim can come to lock.
    #[test]
    fn a_job_is_sized_at_its_maximum_price_under_its_own_terms() {
        let info = zkminer_chain::jobs::JobInfo {
            program_id: B256::repeat_byte(1),
            caller: Address::repeat_byte(2),
            max_price: 120 * HEMI,
            ..Default::default()
        };
        // 500% of 120 HEMI, early on the ramp (5 HEMI now).
        let e = super::super::claim_exposure(&info, 5 * HEMI, (FLOOR, 50_000));
        assert_eq!(e, job(1, 2, 600 * HEMI));
        // The default rate on a small price: the floor.
        assert_eq!(
            super::super::claim_exposure(&info, 0, (FLOOR, 15_000)).collateral,
            180 * HEMI
        );
        let cheap = zkminer_chain::jobs::JobInfo {
            max_price: 5 * HEMI,
            ..info.clone()
        };
        assert_eq!(
            super::super::claim_exposure(&cheap, 0, (FLOOR, 15_000)).collateral,
            FLOOR
        );
        // A price past the maximum (a stale maximum): the higher one.
        assert_eq!(
            super::super::claim_exposure(&cheap, 10 * HEMI, (FLOOR, 50_000)).collateral,
            FLOOR.max(50 * HEMI)
        );
        // At localnet's 1,000 HEMI stake the 600 HEMI job is set aside.
        assert!(decide(
            B256::ZERO,
            &e,
            jc(policy(DEFAULT_FRACTION).cap(1_000 * HEMI)),
            &HashMap::new()
        )
        .is_final());
    }

    /// Many jobs each under the cap: one program, or one submitter, holds at most the cap here until
    /// its locks settle; other programs and submitters are not held back by it.
    #[test]
    fn the_unsettled_jobs_of_one_program_or_submitter_share_the_cap() {
        let cap = policy(DEFAULT_FRACTION).cap(1_000 * HEMI);
        let id = |b: u8| B256::repeat_byte(b);
        let mut held = HashMap::new();
        // Program 1 from submitter 1: two 200 HEMI jobs fit (400 ≤ 500), a third does not.
        for n in 0..2u8 {
            assert_eq!(
                decide(id(n), &job(1, 1, 200 * HEMI), jc(cap), &held),
                CapVerdict::Admit
            );
            held.insert(id(n), job(1, 1, 200 * HEMI));
        }
        let third = decide(id(2), &job(1, 3, 200 * HEMI), jc(cap), &held);
        assert_eq!(
            third,
            CapVerdict::OverProgram {
                held: 400 * HEMI,
                required: 200 * HEMI,
                cap: 500 * HEMI
            }
        );
        assert!(!third.is_final());
        // Another program from the same submitter: over the submitter's share.
        assert!(matches!(
            decide(id(2), &job(2, 1, 200 * HEMI), jc(cap), &held),
            CapVerdict::OverSubmitter { .. }
        ));
        // Another program and submitter: admitted.
        assert_eq!(
            decide(id(2), &job(2, 2, 200 * HEMI), jc(cap), &held),
            CapVerdict::Admit
        );
        // A job's own entry is not counted against it again.
        assert_eq!(
            decide(id(1), &job(1, 1, 200 * HEMI), jc(cap), &held),
            CapVerdict::Admit
        );
        // Once one settles (forgotten), the third fits.
        held.remove(&id(0));
        assert_eq!(
            decide(id(2), &job(1, 1, 200 * HEMI), jc(cap), &held),
            CapVerdict::Admit
        );
    }

    /// `admit` decides and records in one step; `forget` and `retain` give the room back.
    #[test]
    fn admit_records_what_it_admits() {
        let _turn = registry_turn();
        let cap = jc(Some(500 * HEMI));
        // A program and submitter no other test uses: the registry is process-wide.
        let mine = |c| job(0xa1, 0xa1, c);
        let (a, b, c) = (
            B256::repeat_byte(0xa1),
            B256::repeat_byte(0xa2),
            B256::repeat_byte(0xa3),
        );
        assert_eq!(admit(a, mine(300 * HEMI), cap), CapVerdict::Admit);
        assert!(matches!(
            admit(b, mine(300 * HEMI), cap),
            CapVerdict::OverProgram { .. }
        ));
        assert!(matches!(
            check(b, &mine(300 * HEMI), cap),
            CapVerdict::OverProgram { .. }
        ));
        forget(a);
        assert_eq!(admit(b, mine(300 * HEMI), cap), CapVerdict::Admit);
        record(c, mine(100 * HEMI));
        assert!(matches!(
            check(a, &mine(200 * HEMI), cap),
            CapVerdict::OverProgram { .. }
        ));
        retain(|j| *j != b && *j != c);
        assert_eq!(check(a, &mine(500 * HEMI), cap), CapVerdict::Admit);
    }

    /// X-A: Sybil submitters, each with its own program and a job just under the per-job cap. Each
    /// share alone admits every one, so without the stake-wide cap two of them locked 98% of the
    /// stake; with it, every lock held here together stays within its share of the stake.
    #[test]
    fn sybil_programs_and_submitters_share_the_stake_wide_cap() {
        let stake = 1_000 * HEMI;
        let caps = Caps {
            job: policy(DEFAULT_FRACTION).cap(stake),
            stake: policy(DEFAULT_STAKE_FRACTION).cap(stake),
            chain: None,
            stranger: None,
        };
        let id = |b: u8| B256::repeat_byte(b);
        let lure = |n: u8| job(0x10 + n, 0x20 + n, 490 * HEMI);
        let mut held = HashMap::from([(id(1), lure(1))]);
        // The per-job, per-program and per-submitter caps alone admit the second lure.
        assert_eq!(
            decide(id(2), &lure(2), jc(caps.job), &held),
            CapVerdict::Admit
        );
        let v = decide(id(2), &lure(2), caps, &held);
        assert_eq!(
            v,
            CapVerdict::OverStake {
                held: 490 * HEMI,
                required: 490 * HEMI,
                cap: 500 * HEMI
            }
        );
        assert!(!v.is_final(), "it may fit once the first lock settles");
        assert!(v.describe().unwrap().contains(STAKE_FRACTION_KEY));
        // Many small jobs from as many programs and submitters: five fit, the sixth does not.
        held.clear();
        for n in 0..5u8 {
            let e = job(0x40 + n, 0x50 + n, 100 * HEMI);
            assert_eq!(
                decide(id(0x40 + n), &e, caps, &held),
                CapVerdict::Admit,
                "{n}"
            );
            held.insert(id(0x40 + n), e);
        }
        assert!(matches!(
            decide(id(0x45), &job(0x45, 0x55, 100 * HEMI), caps, &held),
            CapVerdict::OverStake { .. }
        ));
        // A lock being released after a restart (its program unread) counts toward the stake only.
        held.clear();
        held.insert(
            id(0x60),
            Exposure {
                program: B256::ZERO,
                submitter: Address::ZERO,
                collateral: 450 * HEMI,
            },
        );
        assert!(matches!(
            decide(id(0x61), &job(0x61, 0x61, 100 * HEMI), caps, &held),
            CapVerdict::OverStake { .. }
        ));
        assert_eq!(
            decide(id(0x61), &job(0x61, 0x61, 50 * HEMI), caps, &held),
            CapVerdict::Admit
        );
        // A job alone over a stake-wide share set lower than the per-job one never fits.
        let low = Caps {
            job: caps.job,
            stake: policy(0.25).cap(stake),
            chain: None,
            stranger: None,
        };
        let v = decide(id(0x70), &job(0x70, 0x70, 300 * HEMI), low, &HashMap::new());
        assert!(matches!(v, CapVerdict::OverStake { held: 0, .. }) && v.is_final());
        // A small stake still holds one job at the deployment's floor.
        let small = Caps {
            job: policy(DEFAULT_FRACTION).cap(150 * HEMI),
            stake: policy(DEFAULT_STAKE_FRACTION).cap(150 * HEMI),
            chain: None,
            stranger: None,
        };
        assert_eq!(small.stake, Some(FLOOR));
        assert_eq!(
            decide(id(0x71), &job(0x71, 0x71, FLOOR), small, &HashMap::new()),
            CapVerdict::Admit
        );
    }

    /// E8: a lock stays counted after its proof is done, until the task driving it ends (its fulfil
    /// or release settled, a slash, the lock lost): a proof whose fulfil cannot be sent still loses
    /// the whole lock. The brain keeps every job it holds (`in_flight`) and forgets one only when its
    /// task ends.
    #[test]
    fn a_lock_counts_until_it_settles_not_until_it_is_proven() {
        let _turn = registry_turn();
        let caps = Caps {
            job: Some(500 * HEMI),
            stake: Some(500 * HEMI),
            chain: None,
            stranger: None,
        };
        let (a, b) = (B256::repeat_byte(0xb1), B256::repeat_byte(0xb2));
        let in_flight: HashMap<B256, u128> = HashMap::from([(a, 400 * HEMI)]);
        assert_eq!(
            admit(a, job(0xb1, 0xb1, 400 * HEMI), caps),
            CapVerdict::Admit
        );
        // Proven: its card is freed, and the brain's pass keeps what it still holds.
        retain(|j| in_flight.contains_key(j));
        assert!(matches!(
            check(b, &job(0xb2, 0xb2, 400 * HEMI), caps),
            CapVerdict::OverStake { .. }
        ));
        // Its task ended (fulfilled): the room comes back.
        forget(a);
        assert_eq!(
            admit(b, job(0xb2, 0xb2, 400 * HEMI), caps),
            CapVerdict::Admit
        );
        forget(b);
    }

    /// After a restart the registry starts empty: recovery counts the locks it finds held (from the
    /// journal and the chain) again, those it drives under their program and submitter, those it
    /// releases toward the stake, so a new claim is held to what they already lock.
    #[test]
    fn recovered_locks_are_counted_again_after_a_restart() {
        let _turn = registry_turn();
        let caps = Caps {
            job: Some(500 * HEMI),
            stake: Some(500 * HEMI),
            chain: None,
            stranger: None,
        };
        let (driven, released, new) = (
            B256::repeat_byte(0xc1),
            B256::repeat_byte(0xc2),
            B256::repeat_byte(0xc3),
        );
        assert_eq!(
            check(new, &job(0xc3, 0xc3, 400 * HEMI), caps),
            CapVerdict::Admit
        );
        record(driven, job(0xc1, 0xc1, 250 * HEMI));
        record_settling(released, 200 * HEMI);
        // A settling entry never replaces what a lock already counts.
        record_settling(driven, 1);
        assert_eq!(
            check(new, &job(0xc3, 0xc3, 100 * HEMI), caps),
            CapVerdict::OverStake {
                held: 450 * HEMI,
                required: 100 * HEMI,
                cap: 500 * HEMI
            }
        );
        assert_eq!(
            check(new, &job(0xc3, 0xc3, 50 * HEMI), caps),
            CapVerdict::Admit
        );
        forget(driven);
        forget(released);
        assert_eq!(
            check(new, &job(0xc3, 0xc3, 400 * HEMI), caps),
            CapVerdict::Admit
        );
    }

    /// The stake-wide caps at localnet's 1,000 HEMI stake, with the chain's figure `chain`.
    fn stake_caps(chain: Option<ChainLocked>) -> Caps {
        Caps {
            job: Some(500 * HEMI),
            stake: Some(500 * HEMI),
            chain,
            stranger: None,
        }
    }

    fn read(locked: u128, read_block: Option<u64>) -> Option<ChainLocked> {
        Some(ChainLocked { locked, read_block })
    }

    /// CH-1: a lure locks half the stake and its task hands the lock back (or the miner restarts and
    /// recovery has not found it again): the registry holds nothing, but the chain's own figure still
    /// shows the lock, so a second lure is refused, where the registry alone admitted it.
    #[test]
    fn a_lock_the_registry_lost_still_counts_through_the_chain_figure() {
        let id = B256::repeat_byte(0xd1);
        let lure = job(0xd1, 0xd1, 490 * HEMI);
        let empty = HashMap::new();
        // The registry alone: admitted (the hole).
        assert_eq!(
            decide(id, &lure, stake_caps(None), &empty),
            CapVerdict::Admit
        );
        let v = decide(id, &lure, stake_caps(read(500 * HEMI, Some(100))), &empty);
        assert_eq!(
            v,
            CapVerdict::OverStake {
                held: 500 * HEMI,
                required: 490 * HEMI,
                cap: 500 * HEMI
            }
        );
        assert!(!v.is_final());
        assert!(v.describe().unwrap().contains("on chain"));
        // A reading of no known block still counts its figure.
        assert!(matches!(
            decide(id, &lure, stake_caps(read(500 * HEMI, None)), &empty),
            CapVerdict::OverStake { .. }
        ));
        // Room left on chain: admitted.
        assert_eq!(
            decide(id, &lure, stake_caps(read(10 * HEMI, Some(100))), &empty),
            CapVerdict::Admit
        );
    }

    /// A claim sent but not in the chain's figure yet (pending, or mined after the read) counts on top
    /// of it; once the figure is read at or after its lock block it is in the figure, and is not
    /// counted twice.
    #[test]
    fn a_claim_counts_on_top_of_the_chain_figure_until_a_read_includes_it() {
        let (a, b, new) = (
            B256::repeat_byte(0xd2),
            B256::repeat_byte(0xd3),
            B256::repeat_byte(0xd4),
        );
        let held = HashMap::from([(a, job(0xd2, 0xd2, 200 * HEMI))]);
        let other = job(0xd4, 0xd4, 100 * HEMI);
        // The chain shows 300 HEMI of other locks (a hand-back), read at block 110.
        let caps = stake_caps(read(300 * HEMI, Some(110)));
        // Pending (no lock block yet): 300 + 200 = 500, no room.
        let pending = decide_with(new, &other, caps, &held, &HashMap::new());
        assert_eq!(
            pending,
            CapVerdict::OverStake {
                held: 500 * HEMI,
                required: 100 * HEMI,
                cap: 500 * HEMI
            }
        );
        // Mined after the read: still on top.
        let after = HashMap::from([(a, 120u64)]);
        assert_eq!(decide_with(new, &other, caps, &held, &after), pending);
        // Mined by the read: the figure has it (its 300 then holds a's 200): room for 100 more.
        for at in [105u64, 110] {
            let by = HashMap::from([(a, at)]);
            assert_eq!(
                decide_with(new, &other, caps, &held, &by),
                CapVerdict::Admit,
                "{at}"
            );
        }
        // Never under what the registry holds: a low figure does not hide what is held here.
        let more = HashMap::from([
            (a, job(0xd2, 0xd2, 200 * HEMI)),
            (b, job(0xd3, 0xd3, 250 * HEMI)),
        ]);
        let by = HashMap::from([(a, 100u64), (b, 100u64)]);
        assert_eq!(
            decide_with(new, &other, stake_caps(read(0, Some(110))), &more, &by),
            CapVerdict::OverStake {
                held: 450 * HEMI,
                required: 100 * HEMI,
                cap: 500 * HEMI
            }
        );
        // The job's own entry is not counted against it, pending or not.
        let own = HashMap::from([(new, other)]);
        assert_eq!(
            decide_with(
                new,
                &other,
                stake_caps(read(400 * HEMI, Some(110))),
                &own,
                &HashMap::new()
            ),
            CapVerdict::Admit
        );
    }

    /// A stale (or missing) stake read gives the registry-only rule, as before the chain figure.
    #[test]
    fn a_stale_reading_falls_back_to_the_registry_alone() {
        let stake = zkminer_chain::staking::StakeInfo {
            total_staked: 1_000 * HEMI,
            locked_collateral: 500 * HEMI,
            available_collateral: 500 * HEMI,
            unstake_amount: 0,
            unstake_request_time: 0,
            deposit_block: 0,
            read_block: Some(100),
        };
        let fresh = caps_at(Some(&stake), true);
        assert_eq!(fresh.chain, read(500 * HEMI, Some(100)));
        assert_eq!(fresh.job, caps(1_000 * HEMI).job);
        assert_eq!(fresh.stake, caps(1_000 * HEMI).stake);
        assert_eq!(caps_at(Some(&stake), false).chain, None);
        assert_eq!(caps_at(None, true), caps(0));
        let (held_id, id) = (B256::repeat_byte(0xd5), B256::repeat_byte(0xd6));
        let small = job(0xd6, 0xd6, 50 * HEMI);
        let held = |c| HashMap::from([(held_id, job(0xd5, 0xd5, c))]);
        assert_eq!(
            decide(id, &small, stake_caps(None), &held(450 * HEMI)),
            CapVerdict::Admit
        );
        assert!(matches!(
            decide(id, &small, stake_caps(None), &held(451 * HEMI)),
            CapVerdict::OverStake { .. }
        ));
        // Freshness is the refresh's staleness ceiling.
        assert!(fresh_reading(Some(chrono::Utc::now())));
        assert!(!fresh_reading(None));
        assert!(!fresh_reading(Some(
            chrono::Utc::now() - chrono::Duration::seconds(3_600)
        )));
    }

    /// A lock handed back to recovery (its task ended, the journal still holds it) stays in the
    /// registry, with its lock block; it leaves once the journal drops it (fulfilled, released, found
    /// ended).
    #[test]
    fn a_handed_back_lock_counts_while_the_journal_holds_it() {
        let _turn = registry_turn();
        let caps = stake_caps(None);
        let (back, live, new) = (
            B256::repeat_byte(0xe1),
            B256::repeat_byte(0xe2),
            B256::repeat_byte(0xe3),
        );
        let now = chrono::Utc::now().timestamp() as u64;
        let mut journal = crate::journal::JobJournal::default();
        journal.mark_claimed(back, None, now + 600);
        record(back, job(0xe1, 0xe1, 300 * HEMI));
        record(live, job(0xe2, 0xe2, 150 * HEMI));
        note_lock_block(back, 90);
        // `back`'s task handed it back: no longer in flight, but journalled.
        let journalled = journalled_locks(&journal, now);
        assert!(journalled.contains(&back));
        forget_unless_journalled(back, &journalled);
        let in_flight = HashSet::from([live]);
        retain(|j| in_flight.contains(j) || journalled.contains(j));
        assert!(matches!(
            check(new, &job(0xe3, 0xe3, 100 * HEMI), caps),
            CapVerdict::OverStake { held, .. } if held == 450 * HEMI
        ));
        // Its lock block is kept with it: a read after it has it in the figure, not on top of it.
        let with_chain = stake_caps(read(300 * HEMI, Some(95)));
        assert!(matches!(
            check(new, &job(0xe3, 0xe3, 100 * HEMI), with_chain),
            CapVerdict::OverStake { held, .. } if held == 450 * HEMI
        ));
        assert_eq!(
            check(new, &job(0xe3, 0xe3, 50 * HEMI), with_chain),
            CapVerdict::Admit
        );
        // Released by recovery: the journal drops it, and so does the next pass.
        journal.remove(back);
        let journalled = journalled_locks(&journal, now);
        retain(|j| in_flight.contains(j) || journalled.contains(j));
        assert_eq!(
            check(new, &job(0xe3, 0xe3, 300 * HEMI), caps),
            CapVerdict::Admit
        );
        // A task whose lock settled (not journalled) leaves at once.
        forget_unless_journalled(live, &journalled);
        assert_eq!(
            check(new, &job(0xe3, 0xe3, 500 * HEMI), caps),
            CapVerdict::Admit
        );
    }

    /// An entry counts until an hour past its cutoff and the prover grace (or, with no cutoff, past
    /// the claim-intent age), then no longer.
    #[test]
    fn a_journal_entry_long_past_its_window_stops_counting() {
        let grace = zkminer_chain::auction::PROVER_GRACE_SECS;
        let cutoff = 1_000_000u64;
        let last = cutoff + grace + JOURNAL_STALE_AFTER_SECS;
        assert!(journal_entry_counts(cutoff, 0, cutoff));
        assert!(journal_entry_counts(cutoff, 0, last));
        assert!(!journal_entry_counts(cutoff, 0, last + 1));
        // A claim not yet seen locked: by its age.
        let claimed = 2_000_000i64;
        let last =
            claimed as u64 + super::super::CLAIM_INTENT_MAX_AGE_SECS + JOURNAL_STALE_AFTER_SECS;
        assert!(journal_entry_counts(0, claimed, last));
        assert!(!journal_entry_counts(0, claimed, last + 1));
        let mut journal = crate::journal::JobJournal::default();
        let (old, fresh) = (B256::repeat_byte(0xe4), B256::repeat_byte(0xe5));
        journal.mark_claimed(old, None, cutoff);
        journal.mark_claimed(fresh, None, cutoff + 10 * 3600);
        assert_eq!(
            journalled_locks(&journal, cutoff + grace + 2 * 3600),
            HashSet::from([fresh])
        );
    }

    /// A recovered lock being released counts at what it locked when that is known, not the floor,
    /// and a figure read after it was recorded at the floor raises it.
    #[test]
    fn a_recovered_release_counts_at_its_real_collateral() {
        let _turn = registry_turn();
        let caps = stake_caps(None);
        let (rel, raised, new) = (
            B256::repeat_byte(0xe6),
            B256::repeat_byte(0xe7),
            B256::repeat_byte(0xe8),
        );
        record_settling(rel, 300 * HEMI);
        assert!(matches!(
            check(new, &job(0xe8, 0xe8, 250 * HEMI), caps),
            CapVerdict::OverStake { held, .. } if held == 300 * HEMI
        ));
        // Recorded at the floor, then its terms were read: raised, never lowered.
        record_settling(raised, FLOOR);
        raise(raised, 150 * HEMI);
        raise(raised, 1);
        assert!(matches!(
            check(new, &job(0xe8, 0xe8, 100 * HEMI), caps),
            CapVerdict::OverStake { held, .. } if held == 450 * HEMI
        ));
        // A job not counted is not added by a raise.
        raise(new, 400 * HEMI);
        forget(rel);
        forget(raised);
        assert_eq!(
            check(new, &job(0xe8, 0xe8, 500 * HEMI), caps),
            CapVerdict::Admit
        );
    }

    /// Every claim path holds a job to the same stake-wide inputs: the brain's claims and the witness
    /// gate both build their caps with the chain's figure (`caps_at`), and both note lock blocks; a
    /// task that ends keeps its lock counted while the journal holds it.
    #[test]
    fn every_claim_path_counts_the_chain_figure() {
        let run = include_str!("../run.rs");
        let witness = include_str!("witness/runtime.rs");
        assert!(run.contains("collateral::caps_at("));
        assert!(witness.contains("run::collateral::caps_at("));
        assert!(!witness.contains("run::collateral::caps(total"));
        assert!(run.contains("collateral::note_lock_block(job_id, block)"));
        assert!(witness.contains("run::collateral::note_lock_block(jid, l.lock_block)"));
        assert!(run.contains("collateral::forget_unless_journalled(jid, &journalled)"));
        assert!(run.contains("|| journalled.contains(j)"));
    }

    /// Drops every entry and reservation of `ids` (the registry is process-wide).
    /// `reserve` with the shares given (the code under test works them out from the caps).
    fn reserve(jid: B256, job: Exposure, shares: Shares) -> bool {
        reserve_shares_at(jid, job, shares, Instant::now())
    }

    fn reserve_at(jid: B256, job: Exposure, shares: Shares, now: Instant) -> bool {
        reserve_shares_at(jid, job, shares, now)
    }

    fn clear(ids: &[B256]) {
        for id in ids {
            forget(*id);
            unreserve(*id);
        }
        // Stretches and cool-offs are by submitter, which the tests share (they take turns).
        with_registry(|r| {
            r.stretch.clear();
            r.cooling.clear();
            r.pending.clear();
            r.all = None;
            r.all_cooling = None;
        });
    }

    /// Clears `ids` now and again when dropped, so a failing test leaves nothing for the next.
    struct Cleared(Vec<B256>);

    impl Cleared {
        fn new(ids: &[B256]) -> Self {
            clear(ids);
            Self(ids.to_vec())
        }
    }

    impl Drop for Cleared {
        fn drop(&mut self) {
            clear(&self.0);
        }
    }

    /// A witness job of a submitter whose inline jobs this miner keeps claiming waited for ever on
    /// testnet: each inline lock that settled freed room the next inline claim took within a tick,
    /// and the witness job, looked at again only at its next retry, was refused every time. Its
    /// reservation now keeps that room: the inline claims deciding after it count it as held.
    #[test]
    fn a_reservation_keeps_freed_room_for_the_waiting_job() {
        let _turn = registry_turn();
        let (a, b, inline, witness) = (
            B256::repeat_byte(0xa1),
            B256::repeat_byte(0xa2),
            B256::repeat_byte(0xa3),
            B256::repeat_byte(0xa4),
        );
        let _cleared = Cleared::new(&[a, b, inline, witness]);
        // 585 HEMI staked, half of it per submitter; every lock at the 100 HEMI floor, each of its
        // own program (one submitter's jobs, as on testnet).
        let caps = jc(Some(292 * HEMI + HEMI / 2));
        let lock = job(1, 7, FLOOR);
        record(a, job(2, 7, FLOOR));
        record(b, job(3, 7, FLOOR));
        assert!(
            matches!(check(witness, &lock, caps), CapVerdict::OverSubmitter { held, .. } if held == 2 * FLOOR)
        );
        reserve(witness, lock, Shares::SUBMITTER);
        assert!(is_reserved(witness));
        // One inline lock settles: the next inline claim of the same submitter finds the room kept.
        forget(a);
        let inline_lock = job(5, 7, FLOOR);
        assert!(
            matches!(check(inline, &inline_lock, caps), CapVerdict::OverSubmitter { held, .. } if held == 2 * FLOOR),
            "the reservation counts as held for an inline claim"
        );
        assert_ne!(admit(inline, inline_lock, caps), CapVerdict::Admit);
        // The witness job does not count its own reservation, and takes the room.
        assert_eq!(admit(witness, lock, caps), CapVerdict::Admit);
        assert!(
            !is_reserved(witness),
            "an admitted job's reservation becomes its held entry"
        );
        // Counted once, as held, not again as a reservation.
        assert!(
            matches!(check(inline, &inline_lock, caps), CapVerdict::OverSubmitter { held, .. } if held == 2 * FLOOR)
        );
        // Another submitter's inline claim is not held back by this submitter's reservation.
        clear(&[witness]);
        reserve(witness, lock, Shares::SUBMITTER);
        assert_eq!(check(inline, &job(4, 8, FLOOR), caps), CapVerdict::Admit);
    }

    /// Two witness jobs waiting for the same room never hold each other off: each counts only the
    /// reservations made before its own, so the older one takes the room first.
    #[test]
    fn reservations_count_only_against_later_decisions() {
        let _turn = registry_turn();
        let (held, first, second) = (
            B256::repeat_byte(0xb1),
            B256::repeat_byte(0xb2),
            B256::repeat_byte(0xb3),
        );
        let _cleared = Cleared::new(&[held, first, second]);
        let caps = jc(Some(250 * HEMI));
        record(held, job(1, 7, FLOOR));
        // Two jobs of the program, of different submitters, waiting for its share.
        let (lock, lock2) = (job(1, 8, FLOOR), job(1, 9, FLOOR));
        // Room for one more lock beside `held`: both fit alone, and both wait in line.
        reserve(first, lock, Shares::PROGRAM);
        reserve(second, lock2, Shares::PROGRAM);
        assert_eq!(
            check(first, &lock, caps),
            CapVerdict::Admit,
            "the older reservation ignores the newer"
        );
        assert!(
            matches!(check(second, &lock2, caps), CapVerdict::OverProgram { held: h, .. } if h == 2 * FLOOR),
            "the newer one counts the older"
        );
        // A renewal keeps its place in line.
        reserve(second, lock2, Shares::PROGRAM);
        reserve(first, lock, Shares::PROGRAM);
        assert_eq!(check(first, &lock, caps), CapVerdict::Admit);
        assert_eq!(admit(first, lock, caps), CapVerdict::Admit);
        // Once `first` holds its lock, `second` waits for real room.
        assert_ne!(check(second, &lock2, caps), CapVerdict::Admit);
        forget(held);
        assert_eq!(admit(second, lock2, caps), CapVerdict::Admit);
    }

    /// A reservation its job stopped renewing (claimed elsewhere, cancelled, no longer served) holds
    /// no room past its lifetime; one taken back holds none at once. Forgetting a job's claim intent
    /// (a claim attempt given up for want of room) keeps its reservation.
    #[test]
    fn a_reservation_lapses_or_is_taken_back() {
        let _turn = registry_turn();
        let (inline, witness) = (B256::repeat_byte(0xc1), B256::repeat_byte(0xc2));
        let _cleared = Cleared::new(&[inline, witness]);
        let caps = jc(Some(150 * HEMI));
        let lock = job(1, 7, FLOOR);
        let start = Instant::now();
        reserve_at(witness, lock, Shares::SUBMITTER, start);
        let at = |d: Duration| with_registry(|r| r.decide(inline, &lock, caps, start + d));
        assert_ne!(at(Duration::ZERO), CapVerdict::Admit);
        assert_ne!(
            at(RESERVATION_TTL - Duration::from_secs(1)),
            CapVerdict::Admit
        );
        assert_eq!(at(RESERVATION_TTL), CapVerdict::Admit, "lapsed");
        // A renewal extends it.
        reserve_at(
            witness,
            lock,
            Shares::SUBMITTER,
            start + Duration::from_secs(30),
        );
        assert_ne!(at(RESERVATION_TTL), CapVerdict::Admit);
        // Forgetting the job's intent does not drop it; taking it back does.
        forget(witness);
        assert!(with_registry(|r| r.reserved.contains_key(&witness)));
        unreserve(witness);
        assert_eq!(check(inline, &lock, caps), CapVerdict::Admit);
    }

    /// A submitter's jobs hold room for at most `MAX_RESERVATION_HOLD` at a stretch, renewals
    /// included; then they wait without for `RESERVATION_COOL_OFF`, and may reserve again after.
    #[test]
    fn a_reservation_is_held_for_a_bounded_stretch_then_cools_off() {
        let _turn = registry_turn();
        let (inline, witness) = (B256::repeat_byte(0xe1), B256::repeat_byte(0xe2));
        let _cleared = Cleared::new(&[inline, witness]);
        let caps = jc(Some(150 * HEMI));
        let lock = job(1, 7, FLOOR);
        let start = Instant::now();
        // Renewed every 10 s: held all the way to the limit.
        let mut t = Duration::ZERO;
        while t < MAX_RESERVATION_HOLD {
            assert!(
                reserve_at(witness, lock, Shares::SUBMITTER, start + t),
                "renewal at {t:?}"
            );
            t += Duration::from_secs(10);
        }
        // Past it: dropped, and the room is free for others at once.
        assert!(!reserve_at(
            witness,
            lock,
            Shares::SUBMITTER,
            start + MAX_RESERVATION_HOLD
        ));
        assert_eq!(
            with_registry(|r| r.decide(inline, &lock, caps, start + MAX_RESERVATION_HOLD)),
            CapVerdict::Admit
        );
        // Cooling off: no reservation, however often it asks.
        let cool = start + MAX_RESERVATION_HOLD;
        assert!(!reserve_at(
            witness,
            lock,
            Shares::SUBMITTER,
            cool + RESERVATION_COOL_OFF - Duration::from_secs(1)
        ));
        // Then a new stretch, at the back of the line.
        assert!(reserve_at(
            witness,
            lock,
            Shares::SUBMITTER,
            cool + RESERVATION_COOL_OFF
        ));
        with_registry(|r| r.cooling.clear());
    }

    /// A reservation that lapsed for a moment (a retry queued past its lifetime) resumes its place in
    /// line and its stretch, so the hold limit still ends it; after a quiet spell longer than its
    /// lifetime a reservation is a new one.
    #[test]
    fn a_brief_lapse_keeps_the_place_and_the_stretch() {
        let _turn = registry_turn();
        let (first, second) = (B256::repeat_byte(0xe5), B256::repeat_byte(0xe6));
        let _cleared = Cleared::new(&[first, second]);
        let (lock, lock2) = (job(1, 7, FLOOR), job(2, 8, FLOOR));
        let start = Instant::now();
        assert!(reserve_at(first, lock, Shares::SUBMITTER, start));
        assert!(reserve_at(
            second,
            lock2,
            Shares::SUBMITTER,
            start + Duration::from_secs(1)
        ));
        // `second` stays renewed; `first` lapses (renewed 70 s later, 10 s after its lifetime) and
        // keeps its place ahead.
        assert!(reserve_at(
            second,
            lock2,
            Shares::SUBMITTER,
            start + Duration::from_secs(50)
        ));
        assert!(reserve_at(
            first,
            lock,
            Shares::SUBMITTER,
            start + Duration::from_secs(70)
        ));
        let seq = |j| with_registry(|r| r.reserved.get(&j).map(|v| v.seq));
        assert!(seq(first) < seq(second));
        // Renewed that way all along, it still reaches the hold limit.
        let mut t = Duration::from_secs(70);
        while t + Duration::from_secs(70) < MAX_RESERVATION_HOLD {
            t += Duration::from_secs(70);
            assert!(
                reserve_at(first, lock, Shares::SUBMITTER, start + t),
                "at {t:?}"
            );
        }
        assert!(!reserve_at(
            first,
            lock,
            Shares::SUBMITTER,
            start + MAX_RESERVATION_HOLD
        ));
        with_registry(|r| r.cooling.clear());
        // Quiet for longer than a lifetime past its last reservation: a new stretch, at the back.
        let later = start + MAX_RESERVATION_HOLD + RESERVATION_TTL * 3;
        assert!(reserve_at(second, lock2, Shares::SUBMITTER, later));
        assert!(reserve_at(
            first,
            lock,
            Shares::SUBMITTER,
            later + Duration::from_secs(1)
        ));
        assert!(seq(second) < seq(first));
    }

    /// `renew` extends a live reservation in one step, never past the stretch's end, and at that end
    /// (lapsed or not) its submitter cools off.
    #[test]
    fn renew_extends_only_a_live_reservation_within_its_stretch() {
        let _turn = registry_turn();
        let witness = B256::repeat_byte(0xe7);
        let _cleared = Cleared::new(&[witness]);
        let lock = job(1, 7, FLOOR);
        let start = Instant::now();
        renew_at(witness, start);
        assert!(
            !with_registry(|r| r.reserved.contains_key(&witness)),
            "renew makes no reservation"
        );
        assert!(reserve_at(witness, lock, Shares::SUBMITTER, start));
        renew_at(witness, start + Duration::from_secs(50));
        assert_eq!(
            with_registry(|r| r.reserved[&witness].until),
            start + Duration::from_secs(110)
        );
        // Renewed every 50 s up to close to the end: clamped to it.
        let mut t = Duration::from_secs(100);
        while t < MAX_RESERVATION_HOLD - Duration::from_secs(5) {
            renew_at(witness, start + t);
            t += Duration::from_secs(50);
        }
        renew_at(
            witness,
            start + MAX_RESERVATION_HOLD - Duration::from_secs(5),
        );
        assert_eq!(
            with_registry(|r| r.reserved[&witness].until),
            start + MAX_RESERVATION_HOLD
        );
        // At the end: dropped, and its submitter cools off.
        renew_at(
            witness,
            start + MAX_RESERVATION_HOLD + Duration::from_secs(120),
        );
        assert!(!with_registry(|r| r.reserved.contains_key(&witness)));
        assert!(with_registry(|r| r.cooling.contains_key(&lock.submitter)));
        with_registry(|r| r.cooling.clear());
    }

    /// A job held back by its own program's or submitter's share keeps nothing from other claims;
    /// only one job per submitter, and one job for the stake, holds room at a time; and a new job
    /// id of the same submitter continues its stretch and its cool-off, rather than starting over.
    #[test]
    fn reservations_are_scoped_and_one_per_submitter() {
        let _turn = registry_turn();
        let ids: Vec<B256> = (0xf1..=0xf6).map(B256::repeat_byte).collect();
        let _cleared = Cleared::new(&ids);
        let (a, b, c, inline, d, e) = (ids[0], ids[1], ids[2], ids[3], ids[4], ids[5]);
        let caps = Caps {
            job: Some(250 * HEMI),
            stake: Some(500 * HEMI),
            chain: None,
            stranger: None,
        };
        let start = Instant::now();
        // Submitter 7's share waits: another submitter's claim does not count it, its own do.
        assert!(reserve_at(
            a,
            job(1, 7, 200 * HEMI),
            Shares::SUBMITTER,
            start
        ));
        assert_eq!(
            with_registry(|r| r.decide(inline, &job(2, 8, 250 * HEMI), caps, start)),
            CapVerdict::Admit
        );
        assert_ne!(
            with_registry(|r| r.decide(inline, &job(3, 7, 100 * HEMI), caps, start)),
            CapVerdict::Admit
        );
        // One reservation per submitter: a second job of 7 waits without one.
        assert!(!reserve_at(
            b,
            job(4, 7, 100 * HEMI),
            Shares::SUBMITTER,
            start
        ));
        // One for the stake: a second stake-wide wait (another submitter) gets none.
        assert!(reserve_at(c, job(5, 9, 100 * HEMI), Shares::STAKE, start));
        assert!(!reserve_at(d, job(6, 10, 100 * HEMI), Shares::STAKE, start));
        // Rotating job ids does not start a new stretch: 7's next job continues a's.
        unreserve(a);
        assert!(reserve_at(
            e,
            job(7, 7, 200 * HEMI),
            Shares::SUBMITTER,
            start + Duration::from_secs(30)
        ));
        assert_eq!(with_registry(|r| r.reserved[&e].since), start);
        // Renewed as a waiting job is, it reaches the end of the stretch a began, and 7 cools off.
        let mut t = Duration::from_secs(80);
        while t < MAX_RESERVATION_HOLD {
            assert!(
                reserve_at(e, job(7, 7, 200 * HEMI), Shares::SUBMITTER, start + t),
                "at {t:?}"
            );
            t += Duration::from_secs(50);
        }
        assert!(!reserve_at(
            e,
            job(7, 7, 200 * HEMI),
            Shares::SUBMITTER,
            start + MAX_RESERVATION_HOLD
        ));
        assert!(!reserve_at(
            b,
            job(4, 7, 100 * HEMI),
            Shares::SUBMITTER,
            start + MAX_RESERVATION_HOLD + Duration::from_secs(1)
        ));
        with_registry(|r| r.cooling.clear());
    }

    /// A job its program's and its submitter's room both hold back reserves both: neither share is
    /// refilled by the claims of the other while it waits for one (it never saw both free at once).
    #[test]
    fn a_reservation_waits_for_every_share_that_refuses_it() {
        let _turn = registry_turn();
        let ids: Vec<B256> = (0xc1..=0xc5).map(B256::repeat_byte).collect();
        let _cleared = Cleared::new(&ids);
        let (p1_lock, s_lock, w, other_p1, s_other) = (ids[0], ids[1], ids[2], ids[3], ids[4]);
        let caps = Caps {
            job: Some(300 * HEMI),
            stake: None,
            chain: None,
            stranger: None,
        };
        // Program 1 is held by submitter 8, submitter 7 by its program 2 job.
        record(p1_lock, job(1, 8, 150 * HEMI));
        record(s_lock, job(2, 7, 150 * HEMI));
        let waiting = job(1, 7, 200 * HEMI);
        assert!(super::reserve(w, waiting, caps));
        assert_eq!(
            with_registry(|r| r.reserved[&w].shares),
            Shares::PROGRAM | Shares::SUBMITTER
        );
        // Program 1's room frees: another submitter's program 1 claim still counts the reservation,
        // and so does a claim of submitter 7's for another program.
        forget(p1_lock);
        assert_ne!(
            check(other_p1, &job(1, 9, 150 * HEMI), caps),
            CapVerdict::Admit
        );
        forget(s_lock);
        assert_ne!(
            check(s_other, &job(3, 7, 150 * HEMI), caps),
            CapVerdict::Admit
        );
        assert_eq!(check(w, &waiting, caps), CapVerdict::Admit);
    }

    /// A stretch given up before its end (the job dropped just short of the limit) costs its
    /// submitter a cool-off as long as it held room; a stretch that ends in a claim costs none.
    #[test]
    fn a_stretch_given_up_costs_a_cool_off_as_long_as_it_held() {
        let _turn = registry_turn();
        let ids: Vec<B256> = (0xc6..=0xc9).map(B256::repeat_byte).collect();
        let _cleared = Cleared::new(&ids);
        let (a, b, c, d) = (ids[0], ids[1], ids[2], ids[3]);
        let start = Instant::now();
        let held = Duration::from_secs(14 * 60);
        let mut t = Duration::ZERO;
        while t <= held {
            assert!(
                reserve_at(a, job(1, 7, FLOOR), Shares::SUBMITTER, start + t),
                "at {t:?}"
            );
            t += Duration::from_secs(50);
        }
        let last = start + t - Duration::from_secs(50);
        unreserve(a);
        // Its last reservation ran a TTL past its last renewal, and the stretch a TTL past that: then
        // it is gone, and 7 cools off for as long as it held.
        let after = last + 2 * RESERVATION_TTL + Duration::from_secs(1);
        assert!(!reserve_at(b, job(2, 7, FLOOR), Shares::SUBMITTER, after));
        let cooled = with_registry(|r| r.cooling[&job(1, 7, FLOOR).submitter]);
        assert!(
            cooled >= after + Duration::from_secs(13 * 60),
            "{:?}",
            cooled - after
        );
        assert!(reserve_at(b, job(2, 7, FLOOR), Shares::SUBMITTER, cooled));
        unreserve(b);
        with_registry(|r| {
            r.stretch.clear();
            r.cooling.clear();
        });
        // Admitted and claimed: no cool-off.
        let now = Instant::now();
        assert!(reserve_at(c, job(3, 8, FLOOR), Shares::SUBMITTER, now));
        assert_eq!(
            admit(c, job(3, 8, FLOOR), Caps::default()),
            CapVerdict::Admit
        );
        claimed(c, job(3, 8, FLOOR).submitter);
        forget(c);
        assert!(reserve_at(
            d,
            job(4, 8, FLOOR),
            Shares::SUBMITTER,
            now + Duration::from_secs(200)
        ));
        unreserve(d);
        with_registry(|r| {
            r.stretch.clear();
            r.cooling.clear();
        });
        // Admitted, but the claim never landed: the stretch goes on, and costs its cool-off once
        // dropped.
        let now = Instant::now();
        assert!(reserve_at(c, job(3, 8, FLOOR), Shares::SUBMITTER, now));
        assert_eq!(
            admit(c, job(3, 8, FLOOR), Caps::default()),
            CapVerdict::Admit
        );
        forget(c);
        assert!(with_registry(
            |r| !r.reserved.contains_key(&d) && r.stretch.contains_key(&job(4, 8, FLOOR).submitter)
        ));
        assert!(reserve_at(
            d,
            job(4, 8, FLOOR),
            Shares::SUBMITTER,
            now + Duration::from_secs(5)
        ));
        assert_eq!(
            with_registry(|r| r.reserved[&d].since),
            now,
            "the next job continues the stretch"
        );
    }

    /// A job that may not reserve again (another holds the stake's room it now waits for) loses
    /// the reservation it held: it is not renewed on until the stretch's end. A next job of the
    /// submitter goes to the back of the line, and one program's room is kept for one job.
    #[test]
    fn a_refused_reservation_is_dropped_and_a_next_job_queues_at_the_back() {
        let _turn = registry_turn();
        let ids: Vec<B256> = (0xca..=0xcf).map(B256::repeat_byte).collect();
        let _cleared = Cleared::new(&ids);
        let (w, x, y, z, q, n) = (ids[0], ids[1], ids[2], ids[3], ids[4], ids[5]);
        let start = Instant::now();
        // n first in line (it lapses below).
        assert!(reserve_at(n, job(3, 11, FLOOR), Shares::SUBMITTER, start));
        assert!(reserve_at(w, job(1, 7, FLOOR), Shares::SUBMITTER, start));
        assert!(reserve_at(x, job(2, 8, FLOOR), Shares::STAKE, start));
        assert!(!reserve_at(
            w,
            job(1, 7, FLOOR),
            Shares::STAKE,
            start + Duration::from_secs(5)
        ));
        assert!(!with_registry(|r| r.reserved.contains_key(&w)));
        // One per program's room.
        assert!(reserve_at(y, job(3, 9, FLOOR), Shares::PROGRAM, start));
        assert!(!reserve_at(z, job(3, 10, FLOOR), Shares::PROGRAM, start));
        // 7's next job keeps the stretch but not w's place: it is behind y.
        assert!(reserve_at(
            q,
            job(4, 7, FLOOR),
            Shares::SUBMITTER,
            start + Duration::from_secs(10)
        ));
        let seq = |j| with_registry(|r| r.reserved[&j].seq);
        assert!(seq(q) > seq(y));
        assert_eq!(with_registry(|r| r.reserved[&q].since), start);
        // A lapsed reservation keeps no place: n, deciding, counts y's though y is newer than its own.
        assert!(seq(n) < seq(y));
        with_registry(|r| r.reserved.get_mut(&n).unwrap().until = start + Duration::from_secs(1));
        let counted = with_registry(|r| {
            r.counted(n, &job(3, 11, FLOOR), start + Duration::from_secs(2))
                .contains_key(&y)
        });
        assert!(counted);
    }

    /// Many submitters taking turns (allowlisted addresses of one caller) hold room together for at
    /// most `MAX_ALL_RESERVATIONS_HOLD`, then none may reserve for the cool-off; a pause of a TTL
    /// with nothing reserved starts over.
    #[test]
    fn submitters_taking_turns_are_held_to_one_limit_together() {
        let _turn = registry_turn();
        let ids: Vec<B256> = (0xe1..=0xe6).map(B256::repeat_byte).collect();
        let _cleared = Cleared::new(&ids);
        let t0 = Instant::now();
        // Submitters 10..15 each hold room for under their own limit, back to back.
        let mut t = Duration::ZERO;
        let mut k = 0;
        while t < MAX_ALL_RESERVATIONS_HOLD {
            let (id, j) = (ids[k % ids.len()], job(1, 10 + k as u8, FLOOR));
            let start = t;
            while t < start + Duration::from_secs(10 * 60) && t < MAX_ALL_RESERVATIONS_HOLD {
                assert!(reserve_at(id, j, Shares::STAKE, t0 + t), "{t:?}");
                t += Duration::from_secs(50);
            }
            unreserve(id);
            with_registry(|r| {
                r.stretch.clear();
                r.cooling.clear();
            });
            k += 1;
        }
        assert!(!reserve_at(
            ids[5],
            job(9, 99, FLOOR),
            Shares::STAKE,
            t0 + t
        ));
        assert!(with_registry(|r| r.all_cooling.is_some()));
        assert!(!reserve_at(
            ids[5],
            job(9, 99, FLOOR),
            Shares::STAKE,
            t0 + t + RESERVATION_COOL_OFF - Duration::from_secs(1)
        ));
        assert!(reserve_at(
            ids[5],
            job(9, 99, FLOOR),
            Shares::STAKE,
            t0 + t + RESERVATION_COOL_OFF + Duration::from_secs(1)
        ));
    }

    /// The time an admitted claim takes to land is not hold time: a claim lost after a minute's
    /// reservation costs a minute's cool-off, not ten. A job admitted after its reservation lapsed
    /// still ends its stretch when the claim lands. And a landed claim ends the stretch even when
    /// another job of the submitter reserved while the claim was on its way (that job starts a
    /// stretch of its own).
    #[test]
    fn a_claim_on_its_way_is_not_hold_time_and_ends_its_stretch() {
        let _turn = registry_turn();
        let ids: Vec<B256> = (0xd1..=0xd4).map(B256::repeat_byte).collect();
        let _cleared = Cleared::new(&ids);
        let (j1, j2, j3, j4) = (ids[0], ids[1], ids[2], ids[3]);
        let sub = job(1, 7, FLOOR).submitter;
        // Lost after a minute: a minute's cool-off at most, reckoned from the reservation's end.
        let t0 = Instant::now();
        assert!(reserve_at(j1, job(1, 7, FLOOR), Shares::SUBMITTER, t0));
        assert_eq!(
            admit(j1, job(1, 7, FLOOR), Caps::default()),
            CapVerdict::Admit
        );
        forget(j1);
        let later = t0 + CLAIM_GRACE + 3 * RESERVATION_TTL;
        with_registry(|r| r.purge(later));
        let cooled = with_registry(|r| r.cooling.get(&sub).copied());
        assert!(
            cooled.is_none_or(|c| c <= t0 + 3 * RESERVATION_TTL),
            "{:?}",
            cooled.map(|c| c - t0)
        );
        with_registry(|r| {
            r.stretch.clear();
            r.cooling.clear();
            r.pending.clear();
        });
        // Admitted after its reservation lapsed (not purged yet): the landed claim ends it.
        let t0 = Instant::now();
        assert!(reserve_at(j2, job(2, 7, FLOOR), Shares::SUBMITTER, t0));
        with_registry(|r| r.reserved.get_mut(&j2).unwrap().until = t0);
        assert_eq!(
            admit(j2, job(2, 7, FLOOR), Caps::default()),
            CapVerdict::Admit
        );
        claimed_at(j2, sub, t0 + Duration::from_secs(5));
        assert!(!with_registry(|r| r.stretch.contains_key(&sub)));
        forget(j2);
        // Another job of the submitter reserved while j3's claim was on its way.
        let t0 = Instant::now();
        assert!(reserve_at(j3, job(3, 7, FLOOR), Shares::SUBMITTER, t0));
        assert_eq!(
            admit(j3, job(3, 7, FLOOR), Caps::default()),
            CapVerdict::Admit
        );
        assert!(reserve_at(
            j4,
            job(4, 7, FLOOR),
            Shares::SUBMITTER,
            t0 + Duration::from_secs(2)
        ));
        assert_eq!(
            with_registry(|r| r.reserved[&j4].since),
            t0,
            "inherited while the claim is on its way"
        );
        claimed_at(j3, sub, t0 + Duration::from_secs(4));
        assert_eq!(
            with_registry(|r| r.reserved[&j4].since),
            t0 + Duration::from_secs(4),
            "a stretch of its own"
        );
        assert_eq!(with_registry(|r| r.stretch[&sub].holder), j4);
        forget(j3);
    }

    /// A chain figure of no known block cannot say which held jobs it includes, so the stake-wide sum
    /// is the larger of the two; reservations are in neither, and go on top.
    #[test]
    fn a_reservation_counts_on_top_of_a_chain_figure_of_no_known_block() {
        let _turn = registry_turn();
        let (inline, witness) = (B256::repeat_byte(0xe3), B256::repeat_byte(0xe4));
        let _cleared = Cleared::new(&[inline, witness]);
        let caps = Caps {
            job: None,
            stake: Some(300 * HEMI),
            chain: Some(ChainLocked {
                locked: 150 * HEMI,
                read_block: None,
            }),
            stranger: None,
        };
        let other_submitter = job(2, 8, FLOOR);
        assert_eq!(check(inline, &other_submitter, caps), CapVerdict::Admit);
        reserve(witness, job(1, 7, FLOOR), Shares::STAKE);
        // 150 on chain + 100 reserved + 100 asked > 300 (before: max(100, 150) + 100 fit).
        assert!(matches!(
            check(inline, &other_submitter, caps),
            CapVerdict::OverStake { held, .. } if held == 250 * HEMI
        ));
    }

    /// A reservation counts toward the stake-wide sum as a claim not on chain yet: on top of a fresh
    /// chain figure, as a pending claim does.
    #[test]
    fn a_reservation_counts_toward_the_stake_as_a_pending_claim() {
        let _turn = registry_turn();
        let (inline, witness) = (B256::repeat_byte(0xd1), B256::repeat_byte(0xd2));
        let _cleared = Cleared::new(&[inline, witness]);
        let caps = Caps {
            job: None,
            stake: Some(300 * HEMI),
            chain: Some(ChainLocked {
                locked: 150 * HEMI,
                read_block: Some(10),
            }),
            stranger: None,
        };
        let other_submitter = job(2, 8, FLOOR);
        assert_eq!(check(inline, &other_submitter, caps), CapVerdict::Admit);
        reserve(witness, job(1, 7, FLOOR), Shares::STAKE);
        assert!(matches!(
            check(inline, &other_submitter, caps),
            CapVerdict::OverStake { held, .. } if held == 250 * HEMI
        ));
    }
}
