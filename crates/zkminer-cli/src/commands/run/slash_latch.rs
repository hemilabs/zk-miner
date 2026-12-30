//! The slash latch (review r6 M6-1): after a slash, no new claims until a human clears it.
//!
//! The collateral cap bounds what ONE isolation costs (one round), not an incident. The cap is
//! recomputed from the stake that is left, so a miner that went on claiming after a slash could be
//! lured and cut off again, round after round, until the stake is gone. This latch stops new claims
//! at the first sign of a slash and keeps them stopped across restarts until the operator clears it
//! with `zkminer resume-claims`. Locks already held are still driven: fulfils, releases, recovery and
//! the shutdown never look at it.
//!
//! It trips on:
//! - the prover's on-chain `jobsSlashed` rising (every slash of its locks, its own included);
//! - a lock of ours that ended past its deadline (`EndedPastDeadline`) unless the router's events say
//!   it was released (a release of ours that landed late), or that it slashed itself
//!   ([`classify_past_deadline`], review 7 LD-3);
//! - a fall in `totalStaked` that the chain's own events do not explain (`STAKE-DROP`, review r6
//!   N6-EM-1), or one they name as a slash (`StakeReduced` with `slashed`).
//!
//! A fall is not judged on the reading that sees it (review 7 LD-1): this miner's own releases,
//! withdrawals and stake commands lower the stake too, and the reading can land before the miner has
//! noted its release. A fall that a withdrawal (`unstakeAmount` falling by as much) does not explain
//! is held as a pending fall, persisted, while new claims wait (a soft hold: no page); the next
//! refresh reads the staking contract's `StakeReduced` and `Withdrawn` events over the fall's blocks
//! ([`explain_pending`]). Events that cover it clear it; a slash among them trips; a fall they still
//! do not cover after a few reads, or whose events cannot be read for [`PENDING_FALL_LIMIT_SECS`],
//! falls back to the release penalties this miner noted itself, and trips if those do not cover it.
//!
//! The record is `~/.zkminer/slash_latch.json`, one entry per chain and prover, written atomically
//! (tmp + rename) and, on Windows, labelled like the journal so a Low-integrity worker cannot clear
//! it. Losing the record resumes no claims a slash counted on chain stopped (a trip the chain
//! does not count, a `STAKE-DROP` or a lock lost past its deadline on a key with `jobsSlashed` 0, is
//! lost with the file):
//! - a file that cannot be read, or that a newer build wrote (`format_version`), counts as tripped
//!   for every chain and prover of the home and is never written over (it holds their latches too):
//!   a run keeps its latch in memory and reads the file again every few seconds, and `zkminer
//!   resume-claims` moves it aside, never deleting it, before it writes a clear record;
//! - a prover with no record in this home (a new home, a key moved from another account or PC, a
//!   record deleted) trips at its first reading when the chain already counts a slashed lock of it
//!   (`jobsSlashed` above zero): nothing here says whether that slash was ever looked into.
//!
//! A running miner sees a `resume-claims` from another terminal within seconds (it re-reads the file
//! when it changes).
//!
//! The same record keeps the penalty budgets: every penalised release of ours over the last 7 days
//! ([`ProverLatch::released`]). The latch does not count those (they are explained falls), and a
//! requester whose jobs measure clean and fail after the claim can force one release after
//! another, each up to 2.5% of the stake at the default collateral caps. Once the penalties of the
//! last 24 hours, with what the locks still held would cost, reach the daily budget
//! ([`BudgetPolicy`]: `[prover] daily_penalty_budget_fraction` of the stake, default 5%, at least
//! three floor releases, more with this miner's payouts within a cap), new claims wait until they
//! fall under it again or `zkminer resume-claims` lifts the hold; the first penalised release of a
//! day is paged, and so is the budget. Once the penalties of the last 7 days (strangers' jobs left
//! out: their own pool bounds them) reach the weekly budget, claiming stops until `zkminer
//! resume-claims`. Held locks are driven all the same. The
//! post-claim failure breaker's marks (`run.rs`, `DivergenceState`) are kept here too
//! ([`ProverLatch::breaker`]), so a restart does not clear them.
//!
//! A reading's block number is kept as a mark, so that a replica lagging behind is not read as a
//! fall or a slash; it is written only once a later reading confirms it, and readings far below it
//! (a reset test chain, a fork, a wrong answer) move it down rather than being skipped for good.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use alloy::primitives::{Address, B256};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// The file, in the miner's home.
pub(crate) const FILE_NAME: &str = "slash_latch.json";

/// The command that clears the latch, for every line that names it.
pub(crate) const RESUME_COMMAND: &str = "zkminer resume-claims";

/// A stake fall smaller than this is not reported: rounding in our own penalty figures, never a slash
/// (the smallest lock is the deployment's floor, 100 HEMI on 743111).
pub(crate) const STAKE_DROP_TOLERANCE: u128 = 1_000_000_000_000_000_000;

/// How long before a pending fall a release penalty of ours noted here can explain it, when the
/// chain's events cannot be read. A release mined but not yet seen by the refresh (a lagging
/// replica) is seen within minutes; one never seen (a penalty rounded to 0) must not explain a slash
/// days later.
pub(crate) const OWN_PENALTY_WINDOW_SECS: u64 = 3_600;

/// How long a pending fall waits for the chain's events before the noted penalties decide it.
pub(crate) const PENDING_FALL_LIMIT_SECS: u64 = 600;

/// How many event reads that came back but do not cover a pending fall it takes to decide it on the
/// noted penalties (a replica a block or two behind on logs is seen again on the next refresh).
const UNEXPLAINED_READS: u32 = 3;

/// The widest block range a fall's events are read over (a miner stopped for months reads them in
/// chunks at its start; wider than this, the noted penalties decide).
const MAX_EVENT_RANGE: u64 = 1_000_000;

/// How far back a lock's exit is looked for when its lock block was never recorded.
const PAST_END_LOOKBACK: u64 = 20_000;

/// The longest any one event read may take.
const EVENT_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Noted penalties older than this are dropped whatever happens (they can no longer explain anything).
const CREDIT_KEEP_SECS: u64 = 24 * 3_600;

/// How often a tripped latch is paged again while the miner runs.
pub(crate) const PAGE_REPEAT: Duration = Duration::from_secs(30 * 60);

/// The window of the daily penalty budget ([`ProverLatch::released`]).
pub(crate) const BUDGET_WINDOW_SECS: u64 = 24 * 3_600;

/// The window of the weekly penalty budget, which is also how long a release is kept.
pub(crate) const WEEKLY_WINDOW_SECS: u64 = 7 * BUDGET_WINDOW_SECS;

/// What a penalised release whose penalty could not be read counts for, in basis points of the
/// stake: the most one release costs at the default collateral caps (5% of a lock of half the
/// stake). Counting it as nothing would let unread penalties slip past the budget.
pub(crate) const UNKNOWN_PENALTY_BPS: u128 = 250;

/// How long a release whose penalty could not be read counts for nothing while the chain's events
/// are read for it ([`settle_unread_penalties`]); still unread after it, it counts as
/// [`UNKNOWN_PENALTY_BPS`] of the stake.
pub(crate) const UNREAD_SETTLE_SECS: u64 = 3_600;

/// How many days in a row, ending `today`, `days` (ascending) holds.
fn budget_days_in_a_row(days: &[u64], today: u64) -> u64 {
    let mut n = 0;
    let mut want = today;
    for d in days.iter().rev() {
        if *d != want {
            break;
        }
        n += 1;
        want = want.saturating_sub(1);
    }
    n
}

/// The trip's kind for a budget reached on too many days in a row.
pub(crate) const BUDGET_STOP: &str = "PENALTY-BUDGET";

/// `[prover] penalty_budget_days_before_stop`, set at the start of a run.
static BUDGET_DAYS_STOP: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(3);

/// Set [`BUDGET_DAYS_STOP`].
pub(crate) fn set_budget_days_before_stop(days: u32) {
    BUDGET_DAYS_STOP.store(days, std::sync::atomic::Ordering::SeqCst);
}

/// The budget's default share of the stake (`[prover] daily_penalty_budget_fraction`).
pub(crate) const DEFAULT_BUDGET_FRACTION: f64 = 0.05;

/// The penalty budgets' rules, beside the share of the stake (`[prover]`): the payout term and its
/// caps, the weekly budget, and what the floor collateral and the locks held come to now.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct BudgetPolicy {
    /// `daily_penalty_budget_fraction`.
    pub daily_fraction: f64,
    /// `daily_penalty_budget_revenue_share`: of the average daily payout over 7 days.
    pub revenue_share: f64,
    /// `daily_penalty_budget_cap_fraction`: the most of the stake the payout term brings the daily
    /// budget to.
    pub daily_cap_fraction: f64,
    /// `weekly_penalty_budget_fraction`.
    pub weekly_fraction: f64,
    /// `weekly_penalty_budget_cap_fraction`.
    pub weekly_cap_fraction: f64,
    /// The penalty of one release at the deployment's floor collateral: the daily budget is never
    /// under three of them, the weekly never under six.
    pub floor_penalty: u128,
    /// This miner's payouts of the last 7 days, over 7.
    pub avg_daily_payout: u128,
    /// What the locks held now would cost if each were released, counted against the daily budget
    /// once a release has been counted.
    pub in_flight_penalty: u128,
}

impl BudgetPolicy {
    /// The daily share `fraction` alone (no payout term, floor, locks held or weekly bound).
    pub(crate) fn fraction_only(fraction: f64) -> Self {
        Self {
            daily_fraction: fraction,
            revenue_share: 0.0,
            daily_cap_fraction: 0.0,
            weekly_fraction: 1.0,
            weekly_cap_fraction: 0.0,
            floor_penalty: 0,
            avg_daily_payout: 0,
            in_flight_penalty: 0,
        }
    }

    /// The daily budget at a stake of `stake`: `max(daily × stake, 3 × floor penalty,
    /// min(revenue share × average daily payout, cap × stake))`.
    pub(crate) fn daily_budget(&self, stake: u128) -> u128 {
        let revenue = ((self.avg_daily_payout as f64) * clamp01(self.revenue_share)) as u128;
        budget_of(stake, self.daily_fraction)
            .max(self.floor_penalty.saturating_mul(3))
            .max(revenue.min(budget_of(stake, self.daily_cap_fraction)))
    }

    /// The weekly budget at a stake of `stake`: `max(weekly × stake, 6 × floor penalty,
    /// min(revenue share × 7 days' payouts, cap × stake))`.
    pub(crate) fn weekly_budget(&self, stake: u128) -> u128 {
        let revenue = ((self.avg_daily_payout.saturating_mul(7) as f64)
            * clamp01(self.revenue_share)) as u128;
        budget_of(stake, self.weekly_fraction)
            .max(self.floor_penalty.saturating_mul(6))
            .max(revenue.min(budget_of(stake, self.weekly_cap_fraction)))
    }
}

fn clamp01(v: f64) -> f64 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// The config key of the budget, for every line that names it.
pub(crate) const BUDGET_KEY: &str = "[prover] daily_penalty_budget_fraction";

/// The config key of the weekly budget.
pub(crate) const WEEKLY_BUDGET_KEY: &str = "[prover] weekly_penalty_budget_fraction";

/// The most penalised releases kept; beyond it the two oldest are counted as one (at the later
/// time, so nothing leaves the window early).
const RELEASED_KEPT: usize = 4_096;

/// The most marks of each kind the breaker's record keeps (the newest).
pub(crate) const BREAKER_KEPT: usize = 4_096;

/// The least time between two looks at the file for a change (a `resume-claims` from elsewhere).
const RELOAD_EVERY: Duration = Duration::from_secs(2);

/// The format this build writes ([`LatchFile::format_version`]). A file of a later one is refused:
/// tripped, and never written over, since a later build may keep safety state this one cannot read.
pub(crate) const LATCH_FORMAT_VERSION: u32 = 1;

/// How far below the newest reading a reading's block may be and still come from a replica lagging
/// behind (about a day of 12-second blocks). Further below, the block seen before was wrong.
const MARK_LAG_BLOCKS: u64 = 7_200;

/// Amounts are kept as decimal strings: JSON numbers above 2^53 do not survive every reader.
mod dec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<u128>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(n) => s.serialize_some(&n.to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u128>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|t| t.parse::<u128>().map_err(serde::de::Error::custom))
            .transpose()
    }
}

/// Fields of a later build that this one does not know: kept as read and written back, so that a
/// rewrite by this build drops nothing.
type Unknown = BTreeMap<String, serde_json::Value>;

/// The whole file: one [`ProverLatch`] per `<chain id>:<prover>` ([`key`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LatchFile {
    /// The format it is written in ([`LATCH_FORMAT_VERSION`]); a file without it is of format 1.
    #[serde(default = "format_v1")]
    pub format_version: u32,
    #[serde(default)]
    pub provers: BTreeMap<String, ProverLatch>,
    #[serde(flatten)]
    pub unknown: Unknown,
}

fn format_v1() -> u32 {
    1
}

impl Default for LatchFile {
    fn default() -> Self {
        Self {
            format_version: LATCH_FORMAT_VERSION,
            provers: BTreeMap::new(),
            unknown: Unknown::new(),
        }
    }
}

/// A release penalty of ours not yet seen leave the stake: the fallback explanation of a fall when
/// the chain's events cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OwnPenalty {
    /// Unix seconds when it was noted (before its release was sent, when the penalty read in time).
    pub at: u64,
    #[serde(with = "dec")]
    pub wei: Option<u128>,
    /// The job whose release it is (absent in files written before review 7).
    #[serde(default)]
    pub job: Option<B256>,
    /// Unix seconds when its release was confirmed; `None` while it is being sent.
    #[serde(default)]
    pub confirmed_at: Option<u64>,
    #[serde(flatten)]
    pub unknown: Unknown,
}

/// A stake fall that a withdrawal does not explain, waiting for the chain's events (review 7 LD-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingFall {
    /// The block of the reading before the fall (`None`: not known; one chunk back is read).
    #[serde(default)]
    pub after_block: Option<u64>,
    /// The block of the reading that last saw it fall.
    #[serde(default)]
    pub to_block: Option<u64>,
    /// The stake before and after (for the page).
    #[serde(default, with = "dec")]
    pub before: Option<u128>,
    #[serde(default, with = "dec")]
    pub total: Option<u128>,
    /// What a withdrawal does not explain.
    #[serde(default, with = "dec")]
    pub left: Option<u128>,
    /// Unix seconds when first and last seen.
    #[serde(default)]
    pub first_seen: u64,
    #[serde(default)]
    pub last_seen: u64,
    /// Event reads that came back and did not cover it.
    #[serde(default)]
    pub unexplained_reads: u32,
    #[serde(flatten)]
    pub unknown: Unknown,
}

impl PendingFall {
    fn left(&self) -> u128 {
        self.left.unwrap_or(0)
    }
}

/// What tripped the latch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Trip {
    /// Unix seconds.
    pub at_unix: u64,
    /// `SLASHED` or `STAKE-DROP`.
    pub kind: String,
    pub reason: String,
    /// What was seen after it, while it stayed tripped (the last few).
    #[serde(default)]
    pub later: Vec<String>,
    #[serde(flatten)]
    pub unknown: Unknown,
}

/// The most later events a trip keeps.
const LATER_KEPT: usize = 8;

/// An SP1 job that passed every pre-claim check and then failed its proof for a reason of its own
/// (a typed `job/*` cause after the claim): a check missed something.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PreclaimMiss {
    /// Unix seconds.
    pub at: u64,
    /// Its submitter had no paid history here.
    pub stranger: bool,
    /// The worker build whose check passed it (a new build is another check).
    pub build: String,
    /// The job.
    #[serde(default)]
    pub job: Option<B256>,
    #[serde(flatten)]
    pub unknown: Unknown,
}

/// How long a pre-claim miss counts ([`ProverLatch::preclaim_breaker`]).
pub(crate) const PRECLAIM_MISS_WINDOW_SECS: u64 = 7 * 24 * 3_600;

/// What the pre-claim-miss breaker holds now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct PreclaimBreaker {
    /// No SP1 job of a stranger is claimed: a stranger's job got past the checks in the last 7
    /// days.
    pub strangers: bool,
    /// No SP1 job is claimed: two jobs got past the checks within 7 days, until `resume-claims`.
    pub all: bool,
}

/// A penalised release of ours, for the daily penalty budget ([`ProverLatch::released`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Penalised {
    /// Unix seconds when it was noted.
    pub at: u64,
    /// Its penalty; `None` when it could not be read: it then counts as [`UNKNOWN_PENALTY_BPS`] of
    /// the stake.
    #[serde(default, with = "dec")]
    pub wei: Option<u128>,
    /// The job whose lock it released.
    #[serde(default)]
    pub job: Option<B256>,
    #[serde(flatten)]
    pub unknown: Unknown,
}

/// A program held by the post-claim failure breaker: `(program, backend)`, its strikes and until
/// when (unix seconds).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProgramMark {
    pub program: B256,
    pub backend: String,
    pub strikes: u32,
    pub until: u64,
}

/// A submitter held by the breaker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SubmitterMark {
    pub submitter: Address,
    pub strikes: u32,
    pub until: u64,
}

/// A failure after a clean measurement: of `program` (under `backend`) from `submitter`, at `at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Failure {
    pub program: B256,
    pub backend: String,
    pub submitter: Address,
    pub at: u64,
}

/// The post-claim failure breaker's state as kept across restarts (`run.rs`, `DivergenceState`):
/// its marks, the failures that decide a program's mark, and the recent failures behind its hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BreakerRecord {
    #[serde(default)]
    pub programs: Vec<ProgramMark>,
    #[serde(default)]
    pub submitters: Vec<SubmitterMark>,
    /// Per program, the submitters whose jobs failed on it (the last 24 hours).
    #[serde(default)]
    pub failers: Vec<Failure>,
    /// The failures of the last hour (the hold counts their distinct programs).
    #[serde(default)]
    pub recent: Vec<Failure>,
    #[serde(flatten)]
    pub unknown: Unknown,
}

/// Where the daily penalty budget stands ([`ProverLatch::budget`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Budget {
    /// The penalties counted (the last 24 hours, since the last `resume-claims`).
    pub spent: u128,
    /// How many releases they are.
    pub releases: usize,
    /// The budget; `None` while the stake has not been read.
    pub budget: Option<u128>,
    /// New claims wait.
    pub held: bool,
    /// When the hold lifts by itself (unix seconds), while held and known.
    pub lifts_at: Option<u64>,
}

/// `fraction` of `stake`, rounded down.
pub(crate) fn budget_of(stake: u128, fraction: f64) -> u128 {
    let f = if fraction.is_finite() {
        fraction.clamp(0.0, 1.0)
    } else {
        DEFAULT_BUDGET_FRACTION
    };
    ((stake as f64) * f).floor() as u128
}

/// One prover's baseline and latch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProverLatch {
    /// The on-chain `jobsSlashed` last read.
    #[serde(default)]
    pub jobs_slashed_seen: Option<u64>,
    /// `totalStaked` and `unstakeAmount` last read, and the block they were read at.
    #[serde(default, with = "dec")]
    pub total_staked_seen: Option<u128>,
    #[serde(default, with = "dec")]
    pub unstake_seen: Option<u128>,
    /// The newest reading's block that a later reading confirmed (one at or above it): an answer
    /// from far ahead (another chain, a lie) is never written here ([`Marks`]).
    #[serde(default)]
    pub block_seen: Option<u64>,
    /// Release penalties of ours that a stake fall has not yet used up.
    #[serde(default)]
    pub own_penalties: Vec<OwnPenalty>,
    /// A fall waiting for the chain's events; new claims wait while it is set.
    #[serde(default)]
    pub pending_fall: Option<PendingFall>,
    /// Set by a trip; cleared only by [`ProverLatch::clear`] (`zkminer resume-claims`).
    #[serde(default)]
    pub tripped: Option<Trip>,
    /// Penalised releases of ours of the last [`BUDGET_WINDOW_SECS`]: the daily penalty budget.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub released: Vec<Penalised>,
    /// When `resume-claims` last lifted the budget's hold (unix seconds): releases noted before it
    /// no longer count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_cleared_at: Option<u64>,
    /// The post-claim failure breaker's marks, so a restart does not clear them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breaker: Option<BreakerRecord>,
    /// SP1 jobs that passed every pre-claim check and then failed their proof for a reason of
    /// their own ([`ProverLatch::preclaim_breaker`]), until `resume-claims`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preclaim_misses: Vec<PreclaimMiss>,
    /// The UTC days (unix seconds / 86,400) on which the daily penalty budget held claims.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub budget_days: Vec<u64>,
    #[serde(flatten)]
    pub unknown: Unknown,
    #[serde(skip)]
    pub marks: Marks,
}

/// What this run has seen of the readings' block numbers, in memory only (the block written is
/// [`ProverLatch::block_seen`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct Marks {
    /// The newest reading's block, until a later reading at or above it confirms it.
    newest: Option<u64>,
    /// Readings far below the confirmed block ([`MARK_LAG_BLOCKS`]) with none near or above it
    /// between them: when they last [`MOVE_DOWN_AFTER_SECS`] over [`MOVE_DOWN_READINGS`] readings,
    /// the mark moves down.
    far_below: Option<FarBelow>,
    /// Readings an unconfirmed newest block held back (skipped as older): its block is then asked
    /// of the node ([`confirm_newest`]).
    held_back: u32,
    /// What to page for a mark moved down, until the run pages it.
    moved_down: Option<String>,
}

/// A run of readings far below the confirmed block: since when (unix seconds) and how many.
#[derive(Debug, Clone, Copy)]
struct FarBelow {
    since: u64,
    readings: u32,
}

/// How long, and over how many readings, readings must stay far below the confirmed block before
/// the mark moves down: a pool with one backend far behind serves current readings in between,
/// which keep the mark; a reset chain or a mark from a wrong answer never does.
const MOVE_DOWN_AFTER_SECS: u64 = 600;
const MOVE_DOWN_READINGS: u32 = 4;

/// Two latches that differ only in what a run has seen of block numbers hold the same record: a
/// change there alone is never a reason to write the file.
impl PartialEq for Marks {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Marks {}

/// Where a reading's block puts it ([`ProverLatch::place`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placed {
    /// A reading to judge; `after`: the block of the reading it follows, when known.
    Use { after: Option<u64> },
    /// Older than one already judged (a replica behind): nothing in it is taken.
    Older,
}

/// One refresh's reading. Each field is `None` when its read failed.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Observation {
    pub jobs_slashed: Option<u64>,
    pub total_staked: Option<u128>,
    pub unstake: Option<u128>,
    pub block: Option<u64>,
}

/// Something that trips the latch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Event {
    /// `SLASHED` or `STAKE-DROP`.
    pub kind: &'static str,
    pub detail: String,
}

fn hemi(wei: u128) -> String {
    super::fmt_hemi(wei)
}

impl ProverLatch {
    /// Take one reading. Returns the event it trips on, if any (the latch is then tripped). The
    /// first reading of a field only records it: a missing baseline is never a slash.
    pub(crate) fn observe(&mut self, obs: &Observation, now: u64) -> Option<Event> {
        let mut event = None;
        // A replica behind the last reading would show an older stake, and then the newer one
        // again as a fall; and an older `jobsSlashed`, and then the newer one again as a slash.
        let after = match obs.block {
            Some(b) => match self.place(b, now) {
                Placed::Use { after } => after,
                Placed::Older => return None,
            },
            None => self.marks.newest.or(self.block_seen),
        };
        // A reading at a block, with no block before it to place it against while a baseline is
        // kept (the first after `resume-claims`, which forgets the block), may come from a replica
        // behind the baseline: it only trips on a rise in `jobsSlashed` (no replica shows one) and
        // sets the mark; the reading after it is placed, and judged in full. (One without a block
        // cannot be placed at all, and is judged as it comes.)
        let unplaced = obs.block.is_some()
            && after.is_none()
            && (self.jobs_slashed_seen.is_some() || self.total_staked_seen.is_some());
        if let Some(n) = obs.jobs_slashed {
            if let Some(seen) = self.jobs_slashed_seen {
                if n > seen {
                    event = Some(Event {
                        kind: "SLASHED",
                        detail: format!(
                            "{} lock(s) of this prover slashed on chain (jobsSlashed {seen} -> {n})",
                            n - seen
                        ),
                    });
                }
            }
            if !unplaced || self.jobs_slashed_seen.is_none_or(|seen| n > seen) {
                self.jobs_slashed_seen = Some(n);
            }
        }
        if let (Some(total), Some(unstake), false) = (obs.total_staked, obs.unstake, unplaced) {
            self.own_penalties
                .retain(|p| now.saturating_sub(p.at) <= CREDIT_KEEP_SECS);
            if let (Some(before), Some(unstake_before)) =
                (self.total_staked_seen, self.unstake_seen)
            {
                if total < before {
                    let fall = before - total;
                    // `withdrawUnstaked` takes the pending amount out of the stake. (A slash that
                    // caps a pending unstake lowers it too, but `jobsSlashed` counts that.)
                    let withdrawn = unstake_before.saturating_sub(unstake);
                    let left = fall.saturating_sub(withdrawn);
                    if left > STAKE_DROP_TOLERANCE {
                        // Not judged here: the chain's events say whose it is (`explain_pending`).
                        self.note_fall(before, total, left, after, obs.block, now);
                    }
                }
            }
            self.total_staked_seen = Some(total);
            self.unstake_seen = Some(unstake);
        }
        if let Some(e) = &event {
            self.trip(e, now);
        }
        event
    }

    /// Place a reading at block `b` against the blocks seen before, moving the marks: at or above
    /// the newest it is judged, and confirms the newest (the one written from then on); a little
    /// below (a replica lagging behind, [`MARK_LAG_BLOCKS`]) it is skipped. Far below an unconfirmed
    /// newest, that one was a single answer from far ahead (another chain's, a lie): forgotten.
    /// Far below the confirmed block for [`MOVE_DOWN_AFTER_SECS`] and [`MOVE_DOWN_READINGS`] with no
    /// reading near or above it between, the confirmed block was wrong (a reset test chain, a local
    /// fork mined ahead, a wrong answer): the mark moves down, said in [`Marks::moved_down`], rather
    /// than every later reading being skipped for good. The reading that moves it is not judged
    /// (`after: None`: it lowers no count and takes no stake); the readings after it are.
    fn place(&mut self, b: u64, now: u64) -> Placed {
        let unconfirmed = self.marks.newest.filter(|n| Some(*n) > self.block_seen);
        let Some(newest) = unconfirmed.or(self.block_seen) else {
            self.marks.newest = Some(b);
            return Placed::Use { after: None };
        };
        if b >= newest {
            self.block_seen = Some(newest);
            self.marks.newest = Some(b);
            self.marks.far_below = None;
            self.marks.held_back = 0;
            return Placed::Use {
                after: Some(newest),
            };
        }
        if newest - b <= MARK_LAG_BLOCKS {
            if unconfirmed.is_some() {
                self.marks.held_back = self.marks.held_back.saturating_add(1);
            }
            self.marks.far_below = None;
            return Placed::Older;
        }
        if unconfirmed.is_some() {
            self.marks.newest = None;
            self.marks.held_back = 0;
            return self.place(b, now);
        }
        let run = self.marks.far_below.get_or_insert(FarBelow {
            since: now,
            readings: 0,
        });
        run.readings = run.readings.saturating_add(1);
        if run.readings < MOVE_DOWN_READINGS || now.saturating_sub(run.since) < MOVE_DOWN_AFTER_SECS
        {
            return Placed::Older;
        }
        let minutes = now.saturating_sub(run.since) / 60;
        self.marks.moved_down = Some(format!(
            "the readings of the last {minutes} min (now block {b}) are all far below block \
             {newest}, the newest the slash latch had seen for this prover: the chain was reset, a \
             local fork was mined ahead of it, or that block came from a wrong answer. The latch now \
             counts from block {b}; check that `[chain] rpc_url` serves the configured chain"
        ));
        self.block_seen = None;
        self.marks.newest = Some(b);
        self.marks.far_below = None;
        Placed::Use { after: None }
    }

    /// The newest reading's block when no later reading confirmed it and it has held readings
    /// back: the block to ask the node for ([`confirm_newest`]).
    fn newest_holding_back(&self) -> Option<u64> {
        self.marks
            .newest
            .filter(|n| Some(*n) > self.block_seen && self.marks.held_back > 0)
    }

    /// The node answered for block `n` (`exists`): a block it has is confirmed; one it has not came
    /// from a wrong answer and is forgotten, so it holds no reading back.
    fn newest_checked(&mut self, n: u64, exists: bool) {
        if self.marks.newest != Some(n) {
            return;
        }
        self.marks.held_back = 0;
        if exists {
            self.block_seen = Some(n);
        } else {
            self.marks.newest = None;
        }
    }

    /// Hold a fall of `left` (the stake `before` -> `total`, seen at `block`, the reading before it
    /// at `after`) for the chain's events. A second fall before the first is decided widens it.
    fn note_fall(
        &mut self,
        before: u128,
        total: u128,
        left: u128,
        after: Option<u64>,
        block: Option<u64>,
        now: u64,
    ) {
        match &mut self.pending_fall {
            Some(p) => {
                p.left = Some(p.left().saturating_add(left));
                p.total = Some(total);
                if block.is_some() {
                    p.to_block = block;
                }
                p.last_seen = now;
                p.unexplained_reads = 0;
            }
            None => {
                self.pending_fall = Some(PendingFall {
                    after_block: after,
                    to_block: block,
                    before: Some(before),
                    total: Some(total),
                    left: Some(left),
                    first_seen: now,
                    last_seen: now,
                    unexplained_reads: 0,
                    unknown: Unknown::new(),
                })
            }
        }
    }

    /// Record a release penalty of ours (`job`, when known), so the stake fall it causes is not read
    /// as a slash when the chain's events cannot be read. `confirmed`: its release was confirmed.
    /// A second note for the same job replaces the first.
    pub(crate) fn note_own_penalty(
        &mut self,
        job: Option<B256>,
        wei: u128,
        now: u64,
        confirmed: bool,
    ) {
        if job.is_some() {
            self.own_penalties.retain(|p| p.job != job);
        }
        if wei > 0 {
            self.own_penalties.push(OwnPenalty {
                at: now,
                wei: Some(wei),
                job,
                confirmed_at: confirmed.then_some(now),
                unknown: Unknown::new(),
            });
        }
    }

    /// The release of `job` was confirmed: its noted penalty (if any) is now confirmed. `false` when
    /// none was noted.
    fn confirm_own_penalty(&mut self, job: B256, now: u64) -> bool {
        let mut found = false;
        for p in self.own_penalties.iter_mut().filter(|p| p.job == Some(job)) {
            p.confirmed_at = Some(now);
            found = true;
        }
        found
    }

    /// The release of `job` took nothing (its fulfil landed first): forget its penalty.
    fn withdraw_own_penalty(&mut self, job: B256) {
        self.own_penalties.retain(|p| p.job != Some(job));
    }

    /// The range of blocks whose events explain the pending fall, `(after, to]`, if one is pending
    /// and its block is known.
    fn pending_range(&self) -> Option<(u64, u64)> {
        let p = self.pending_fall.as_ref()?;
        let to = p.to_block?;
        let after = p
            .after_block
            .filter(|a| *a <= to)
            .unwrap_or(to.saturating_sub(zkminer_chain::stake_logs::LOG_CHUNK));
        Some((after, to))
    }

    /// The chain's stake events over the range of `queried` (the pending fall when the read began)
    /// came back as `moves`. A slash among them trips; events that cover the fall clear it (and the
    /// noted penalties of releases confirmed by then); events that still do not
    /// cover it after [`UNEXPLAINED_READS`] reads leave it to the noted penalties.
    pub(crate) fn apply_moves(
        &mut self,
        queried: &PendingFall,
        moves: &zkminer_chain::stake_logs::StakeMoves,
        now: u64,
    ) -> Option<Event> {
        if let Some(&(block, amount)) = moves.slashes.first() {
            let more = moves.slashes.len() - 1;
            let e = Event {
                kind: "SLASHED",
                detail: format!(
                    "the staking contract reduced this prover's stake by {} HEMI as a slash at \
                     block {block}{}",
                    hemi(amount),
                    if more > 0 {
                        format!(" (and {more} more slash(es) in the same range)")
                    } else {
                        String::new()
                    }
                ),
            };
            if self.pending_fall.as_ref() == Some(queried) {
                self.pending_fall = None;
            }
            self.trip(&e, now);
            return Some(e);
        }
        // A fall seen meanwhile widened it: the next read covers the new range.
        if self.pending_fall.as_ref() != Some(queried) {
            return None;
        }
        let explained = moves.explained();
        if explained.saturating_add(STAKE_DROP_TOLERANCE) >= queried.left() {
            self.pending_fall = None;
            // The events explained it, so the noted penalties were not needed: a confirmed one is
            // this fall's or one the events explain next, and one noted long ago and never
            // confirmed is stale. Neither may absorb a later, unrelated fall (review 7 VLA-2). Only a
            // release still being sent keeps its note.
            self.own_penalties.retain(|p| {
                p.confirmed_at.is_none() && now.saturating_sub(p.at) <= PENDING_FALL_LIMIT_SECS
            });
            return None;
        }
        if let Some(p) = &mut self.pending_fall {
            p.unexplained_reads += 1;
            if p.unexplained_reads < UNEXPLAINED_READS {
                return None;
            }
        }
        self.decide_on_credits(Some(explained), now)
    }

    /// The chain's events could not be read for the pending fall: once it has waited
    /// [`PENDING_FALL_LIMIT_SECS`], the noted penalties decide it.
    pub(crate) fn moves_unread(&mut self, now: u64) -> Option<Event> {
        let p = self.pending_fall.as_ref()?;
        if now.saturating_sub(p.first_seen) < PENDING_FALL_LIMIT_SECS {
            return None;
        }
        self.decide_on_credits(None, now)
    }

    /// Decide the pending fall on the release penalties noted here (those noted within
    /// [`OWN_PENALTY_WINDOW_SECS`] before it was first seen, oldest first): trip `STAKE-DROP` on what
    /// they do not cover beyond the tolerance. `by_events`: what the chain's events explained, when
    /// they were read.
    fn decide_on_credits(&mut self, by_events: Option<u128>, now: u64) -> Option<Event> {
        let p = self.pending_fall.take()?;
        let since = p.first_seen.saturating_sub(OWN_PENALTY_WINDOW_SECS);
        let mut left = p.left().saturating_sub(by_events.unwrap_or(0));
        for c in self.own_penalties.iter_mut().filter(|c| c.at >= since) {
            let have = c.wei.unwrap_or(0);
            let take = have.min(left);
            c.wei = Some(have - take);
            left -= take;
        }
        self.own_penalties
            .retain(|c| c.wei.unwrap_or(0) > 0 && c.at >= since);
        if left <= STAKE_DROP_TOLERANCE {
            return None;
        }
        let fall = p.before.unwrap_or(0).saturating_sub(p.total.unwrap_or(0));
        let events = match by_events {
            Some(x) => format!(
                "the chain's release and withdrawal events ({} HEMI)",
                hemi(x)
            ),
            None => "the chain's stake events (unreadable)".to_string(),
        };
        let e = Event {
            kind: "STAKE-DROP",
            detail: format!(
                "the stake fell by {} HEMI ({} -> {}, blocks {}..{}) with no slash counted on \
                 chain; a withdrawal, {events} and this miner's noted release penalties leave {} \
                 HEMI unexplained",
                hemi(fall),
                hemi(p.before.unwrap_or(0)),
                hemi(p.total.unwrap_or(0)),
                p.after_block
                    .map_or_else(|| "?".to_string(), |b| b.to_string()),
                p.to_block
                    .map_or_else(|| "?".to_string(), |b| b.to_string()),
                hemi(left)
            ),
        };
        self.trip(&e, now);
        Some(e)
    }

    /// Trip on `e`. An event while already tripped is kept beside the first.
    pub(crate) fn trip(&mut self, e: &Event, now: u64) {
        match &mut self.tripped {
            None => {
                self.tripped = Some(Trip {
                    at_unix: now,
                    kind: e.kind.to_string(),
                    reason: e.detail.clone(),
                    later: Vec::new(),
                    unknown: Unknown::new(),
                })
            }
            Some(t) => {
                if t.later.len() >= LATER_KEPT {
                    t.later.remove(0);
                }
                t.later.push(format!("{}: {}", e.kind, e.detail));
            }
        }
    }

    /// What a noted release counts for in the budget: its penalty, or [`UNKNOWN_PENALTY_BPS`] of the
    /// stake last read when it could not be read.
    fn penalty_value(&self, p: &Penalised, now: u64) -> u128 {
        match p.wei {
            Some(w) => w,
            // Being read again from the chain's events ([`settle_unread_penalties`]): nothing yet.
            None if now.saturating_sub(p.at) < UNREAD_SETTLE_SECS => 0,
            None => {
                self.total_staked_seen
                    .unwrap_or(0)
                    .saturating_mul(UNKNOWN_PENALTY_BPS)
                    / 10_000
            }
        }
    }

    /// Note that the budget held claims at `now` (its UTC day, in [`Self::budget_days`]): `true` when
    /// that makes `days_before_stop` days in a row, judged on the day's first note.
    fn note_budget_day(&mut self, now: u64, days_before_stop: u32) -> bool {
        let day = now / 86_400;
        if self.budget_days.last() == Some(&day) {
            // Judged once a day: the day it is first seen.
            return false;
        }
        self.budget_days.push(day);
        if self.budget_days.len() > 32 {
            self.budget_days.remove(0);
        }
        budget_days_in_a_row(&self.budget_days, day) >= u64::from(days_before_stop)
            && days_before_stop > 0
    }

    /// Drop releases out of the window. One stamped ahead of `now` (the clock stepped back) is
    /// taken as of `now`: it still counts, for a whole window, and no longer.
    fn prune_released(&mut self, now: u64) {
        for p in &mut self.released {
            p.at = p.at.min(now);
        }
        self.released
            .retain(|p| now.saturating_sub(p.at) < WEEKLY_WINDOW_SECS);
        while self.released.len() > RELEASED_KEPT {
            let oldest = self.released.remove(0);
            let sum = self
                .penalty_value(&oldest, now)
                .saturating_add(self.penalty_value(&self.released[0], now));
            let next = &mut self.released[0];
            next.wei = Some(sum);
            next.job = None;
        }
    }

    /// A penalised release of ours on `job` at `wei` (`None`: not read). A second note for the same
    /// job counts once (a known penalty replaces an unknown one). Returns whether it is the first
    /// penalised release in [`BUDGET_WINDOW_SECS`].
    pub(crate) fn note_penalised(
        &mut self,
        job: Option<B256>,
        wei: Option<u128>,
        now: u64,
    ) -> bool {
        self.prune_released(now);
        if let Some(j) = job {
            if let Some(e) = self.released.iter_mut().find(|p| p.job == Some(j)) {
                if wei.is_some() {
                    e.wei = wei;
                }
                return false;
            }
        }
        if wei == Some(0) {
            return false;
        }
        let first = !self
            .released
            .iter()
            .any(|p| now.saturating_sub(p.at.min(now)) < BUDGET_WINDOW_SECS);
        self.released.push(Penalised {
            at: now,
            wei,
            job,
            unknown: Unknown::new(),
        });
        self.prune_released(now);
        first
    }

    /// Notes a pre-claim miss at `now`. Kept bounded: the newest 64.
    pub(crate) fn note_preclaim_miss(&mut self, miss: PreclaimMiss) {
        self.preclaim_misses.push(miss);
        if self.preclaim_misses.len() > 64 {
            self.preclaim_misses.remove(0);
        }
    }

    /// The pre-claim-miss breaker at `now`, for checks of `build` (misses of another build count
    /// for nothing: it is another check). One stranger's miss in the last 7 days pauses strangers'
    /// jobs; two misses within 7 days of each other, from anyone, pause every job until
    /// `resume-claims` clears them.
    pub(crate) fn preclaim_breaker(&self, build: &str, now: u64) -> PreclaimBreaker {
        let mine: Vec<&PreclaimMiss> = self
            .preclaim_misses
            .iter()
            .filter(|m| m.build == build)
            .collect();
        let strangers = mine
            .iter()
            .any(|m| m.stranger && now.saturating_sub(m.at.min(now)) < PRECLAIM_MISS_WINDOW_SECS);
        let all = mine
            .windows(2)
            .any(|w| w[1].at.max(w[0].at) - w[1].at.min(w[0].at) < PRECLAIM_MISS_WINDOW_SECS);
        PreclaimBreaker { strangers, all }
    }

    /// The release of `job` took nothing after all (its fulfil landed first): it does not count.
    fn withdraw_penalised(&mut self, job: B256) {
        self.released.retain(|p| p.job != Some(job));
    }

    /// Where the budget stands at `now` for `fraction` of the stake last read. With the stake not
    /// read yet, any counted release holds (fail closed).
    pub(crate) fn budget(&self, fraction: f64, now: u64) -> Budget {
        self.budget_with(&BudgetPolicy::fraction_only(fraction), now)
    }

    /// Where the weekly budget stands at `now` under `policy`: the penalties of the last 7 days
    /// since the last `resume-claims`, those of jobs `excluded` names (strangers' jobs, which
    /// their own pool bounds) left out. `held`: claiming stops.
    pub(crate) fn weekly(
        &self,
        policy: &BudgetPolicy,
        excluded: &dyn Fn(B256) -> bool,
        now: u64,
    ) -> Budget {
        let counted: Vec<u128> = self
            .released
            .iter()
            .filter(|p| {
                now.saturating_sub(p.at.min(now)) < WEEKLY_WINDOW_SECS
                    && self.budget_cleared_at.is_none_or(|c| p.at > c)
                    && !p.job.is_some_and(excluded)
            })
            .map(|p| self.penalty_value(p, now))
            .collect();
        let spent = counted.iter().fold(0u128, |a, v| a.saturating_add(*v));
        let budget = self.total_staked_seen.map(|s| policy.weekly_budget(s));
        Budget {
            spent,
            releases: counted.len(),
            budget,
            held: spent > 0 && budget.is_some_and(|b| spent >= b),
            lifts_at: None,
        }
    }

    /// [`ProverLatch::budget`] under `policy`: its daily budget, and, once a release is counted,
    /// what the locks held would cost on top of the penalties.
    pub(crate) fn budget_with(&self, policy: &BudgetPolicy, now: u64) -> Budget {
        let counted: Vec<u128> = self
            .released
            .iter()
            .filter(|p| {
                now.saturating_sub(p.at.min(now)) < BUDGET_WINDOW_SECS
                    && self.budget_cleared_at.is_none_or(|c| p.at > c)
            })
            .map(|p| self.penalty_value(p, now))
            .collect();
        let at: Vec<u64> = self
            .released
            .iter()
            .filter(|p| {
                now.saturating_sub(p.at.min(now)) < BUDGET_WINDOW_SECS
                    && self.budget_cleared_at.is_none_or(|c| p.at > c)
            })
            .map(|p| p.at.min(now))
            .collect();
        let spent = counted.iter().fold(0u128, |a, v| a.saturating_add(*v));
        let budget = self.total_staked_seen.map(|s| policy.daily_budget(s));
        let in_flight = policy.in_flight_penalty;
        let held =
            !counted.is_empty() && budget.is_none_or(|b| spent.saturating_add(in_flight) >= b);
        let lifts_at = match (held, budget.map(|b| b.saturating_sub(in_flight))) {
            (true, Some(b)) => {
                let mut left = spent;
                let mut lifts = None;
                for (v, t) in counted.iter().zip(&at) {
                    left = left.saturating_sub(*v);
                    if left < b || left == 0 {
                        lifts = Some(t.saturating_add(BUDGET_WINDOW_SECS));
                        break;
                    }
                }
                lifts
            }
            _ => None,
        };
        Budget {
            spent,
            releases: counted.len(),
            budget,
            held,
            lifts_at,
        }
    }

    /// Lift the budget's hold (`resume-claims`): the releases noted so far no longer count.
    pub(crate) fn clear_budget(&mut self, now: u64) {
        self.budget_cleared_at = Some(now);
    }

    /// Clear the latch, keeping the baseline (a slash seen is not seen again) but not the block
    /// it was read at: a block from a wrong answer must not outlive a clear. Returns what it held.
    pub(crate) fn clear(&mut self) -> Option<Trip> {
        self.forget_block();
        self.tripped.take()
    }

    /// Forget the block the baseline was read at (`resume-claims`). The first reading after it
    /// only sets the mark (see [`Self::observe`]).
    pub(crate) fn forget_block(&mut self) {
        self.block_seen = None;
        self.marks = Marks::default();
    }
}

impl Trip {
    /// One line: what, and when.
    pub(crate) fn summary(&self) -> String {
        let more = if self.later.is_empty() {
            String::new()
        } else {
            format!(" (+{} later)", self.later.len())
        };
        format!(
            "{}: {} at {}{more}",
            self.kind,
            self.reason,
            zkminer_chain::exit::fmt_unix(self.at_unix)
        )
    }
}

/// The key of one chain and prover in [`LatchFile::provers`].
pub(crate) fn key(chain_id: u64, prover: Address) -> String {
    format!("{chain_id}:{prover}")
}

/// `~/.zkminer/slash_latch.json`.
pub(crate) fn path() -> PathBuf {
    super::zkminer_home().join(FILE_NAME)
}

/// A latch file of a later format than this build's ([`LATCH_FORMAT_VERSION`]).
#[derive(Debug)]
pub(crate) struct NewerFormat(pub u32);

impl std::fmt::Display for NewerFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "it is format {}, newer than this build's {LATCH_FORMAT_VERSION}: a newer zkminer wrote \
             it, and it may hold a latch this build cannot read",
            self.0
        )
    }
}

impl std::error::Error for NewerFormat {}

/// Read the file. Missing is an empty file (`Ok`); unreadable, unparsable or of a later format is
/// `Err`.
pub(crate) fn load(path: &Path) -> Result<LatchFile> {
    load_present(path).map(Option::unwrap_or_default)
}

/// Read the file: `None` when there is none (and the folder that would hold it is there: behind a
/// junction or link whose target is gone the record is out of reach, not missing); `Err` when it
/// cannot be read or does not parse, or is of a later format ([`NewerFormat`], read before the
/// rest: a later format may change the shape too).
pub(crate) fn load_present(path: &Path) -> Result<Option<LatchFile>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && crate::journal::absent(path) => {
            return Ok(None)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| {
                format!(
                    "read {}: its folder is out of reach (a junction or link whose target is \
                     gone, or a drive that is not there)",
                    path.display()
                )
            })
        }
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("{} does not parse", path.display()))?;
    match value.get("format_version").map(serde_json::Value::as_u64) {
        Some(Some(found)) if found > u64::from(LATCH_FORMAT_VERSION) => {
            return Err(anyhow::Error::new(NewerFormat(
                u32::try_from(found).unwrap_or(u32::MAX),
            )))
            .with_context(|| format!("{}", path.display()));
        }
        Some(None) => anyhow::bail!("{}: format_version is not a number", path.display()),
        _ => {}
    }
    serde_json::from_value(value)
        .map(Some)
        .with_context(|| format!("{} does not parse", path.display()))
}

/// Write the file atomically (tmp + rename); on Windows labelled from its creation, like the journal,
/// so a Low-integrity worker can neither change nor clear it.
pub(crate) fn save(path: &Path, file: &LatchFile) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let content = serde_json::to_string_pretty(file).context("serialize the slash latch")?;
    // Flushed before the rename, and the rename after it: a power loss (a laptop's battery) leaves
    // the old file or the new one, never an empty one. On Windows a scanner or indexer holding either
    // file for a moment is waited out (`replace_file`).
    zkminer_config::replace::replace_file(path, &tmp, |tmp| {
        #[cfg(windows)]
        {
            zkminer_prover::windows_sandbox::write_secret_file(tmp, content.as_bytes())
        }
        #[cfg(not(windows))]
        {
            std::fs::write(tmp, content.as_bytes())
        }
    })
    .map_err(|e| {
        e.context(
            || format!("write {}", tmp.display()),
            || format!("rename {} to {}", tmp.display(), path.display()),
        )
    })
}

/// Why a file that cannot be used stands for a trip: claims stop, for every chain and prover of the
/// home, until a human looks.
fn unusable_reason(path: &Path, e: &anyhow::Error) -> String {
    format!(
        "the slash latch at {} cannot be used ({e:#}): every chain and prover of this home counts as \
         tripped, and the file is not written over (it holds their latches too); `{RESUME_COMMAND}` \
         moves it aside and writes a clear record",
        path.display()
    )
}

/// The trip an unusable file stands for ([`unusable_reason`]).
fn unreadable_trip(path: &Path, e: &anyhow::Error, now: u64) -> Trip {
    Trip {
        at_unix: now,
        kind: "SLASHED".into(),
        reason: unusable_reason(path, e),
        later: Vec::new(),
        unknown: Unknown::new(),
    }
}

/// The trip for a prover with no record in this home whose first reading counts `n` slashed locks.
fn no_record_event(n: u64) -> Event {
    Event {
        kind: "SLASHED",
        detail: format!(
            "this home has no slash-latch record of this prover, and the chain already counts {n} \
             slashed lock(s) of it (jobsSlashed): a key moved here from another account, PC or home, \
             or a record deleted. Find out when and why it was slashed before resuming"
        ),
    }
}

/// An event a trip kept in its `later` list (`"<kind>: <detail>"`), for a trip made again.
fn event_of(later: &str) -> Event {
    for kind in ["SLASHED", "STAKE-DROP", SECOND_SENDER, BUDGET_STOP] {
        if let Some(detail) = later.strip_prefix(kind).and_then(|r| r.strip_prefix(": ")) {
            return Event {
                kind,
                detail: detail.to_string(),
            };
        }
    }
    Event {
        kind: "SLASHED",
        detail: later.to_string(),
    }
}

/// `<path>.unusable-<unix seconds>`: where `resume-claims` moves a file it cannot use.
fn aside_path(path: &Path, stamp: u64) -> PathBuf {
    let mut aside = path.as_os_str().to_owned();
    aside.push(format!(".unusable-{stamp}"));
    PathBuf::from(aside)
}

fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// What tells the miner the file changed: its modification time and a hash of its content. The time
/// alone misses a write in the same tick of the clock that stamps it (Windows steps it by up to some
/// 16 ms): a `resume-claims` just after the miner's own save went unseen, and the miner's next save
/// wrote the trip back over the clear.
fn modified(path: &Path) -> Option<(SystemTime, u64)> {
    use std::hash::{Hash, Hasher};
    let time = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    let content = std::fs::read(path).ok()?;
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    content.hash(&mut hash);
    Some((time, hash.finish()))
}

/// The running miner's latch.
struct Live {
    path: PathBuf,
    key: String,
    latch: ProverLatch,
    /// The rest of the file (other chains and provers), written back as read. `None` while the file
    /// cannot be used (unreadable, or of a later format): it is then never written, since a rewrite
    /// with this prover's entry alone would drop every other chain's and prover's latch, a tripped
    /// one included.
    file: Option<LatchFile>,
    /// The file had no entry for this prover when read: its first `jobsSlashed` above zero trips.
    no_record: bool,
    /// The file's modification time and content hash when last read or written here ([`modified`]).
    stamp: Option<(SystemTime, u64)>,
    checked: Instant,
    /// False for a watch-only run: it never writes the file.
    persist: bool,
    last_page: Option<Instant>,
    /// When the budget's hold was last paged, while it holds.
    budget_paged: Option<Instant>,
}

/// The share of the stake the daily penalty budget allows (`[prover] daily_penalty_budget_fraction`),
/// as `f64` bits; [`set_budget_fraction`] sets it at the start of a run.
static BUDGET_FRACTION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0x3FA9_9999_9999_999A); // 0.05

/// Set the daily penalty budget's share of the stake for this run.
pub(crate) fn set_budget_fraction(fraction: f64) {
    BUDGET_FRACTION.store(fraction.to_bits(), std::sync::atomic::Ordering::SeqCst);
}

fn budget_fraction() -> f64 {
    f64::from_bits(BUDGET_FRACTION.load(std::sync::atomic::Ordering::SeqCst))
}

/// The budgets' other rules for this run (`[prover]`): the payout term, its caps, the weekly
/// budget; and where the figures they need now come from.
struct BudgetRules {
    revenue_share: f64,
    daily_cap_fraction: f64,
    weekly_fraction: f64,
    weekly_cap_fraction: f64,
    /// This miner's payouts of the last 7 days.
    payouts_7d: fn() -> u128,
    /// What the locks held now would cost if each were released.
    in_flight_penalty: fn() -> u128,
    /// The penalty of one release at the floor collateral.
    floor_penalty: fn() -> u128,
    /// Whether a job's lock was a stranger's (left out of the weekly budget).
    stranger_job: fn(B256) -> bool,
}

static BUDGET_RULES: Mutex<Option<BudgetRules>> = Mutex::new(None);

/// Set the budgets' other rules for this run (`[prover] daily_penalty_budget_revenue_share`,
/// `daily_penalty_budget_cap_fraction`, `weekly_penalty_budget_fraction`,
/// `weekly_penalty_budget_cap_fraction`), and the readers of the figures they need.
#[allow(clippy::too_many_arguments)]
pub(crate) fn set_budget_rules(
    revenue_share: f64,
    daily_cap_fraction: f64,
    weekly_fraction: f64,
    weekly_cap_fraction: f64,
    payouts_7d: fn() -> u128,
    in_flight_penalty: fn() -> u128,
    floor_penalty: fn() -> u128,
    stranger_job: fn(B256) -> bool,
) {
    *BUDGET_RULES.lock().unwrap_or_else(|p| p.into_inner()) = Some(BudgetRules {
        revenue_share,
        daily_cap_fraction,
        weekly_fraction,
        weekly_cap_fraction,
        payouts_7d,
        in_flight_penalty,
        floor_penalty,
        stranger_job,
    });
}

/// This run's budget policy, now. Before [`set_budget_rules`]: the daily share alone, no weekly
/// bound.
fn budget_policy() -> BudgetPolicy {
    let mut p = BudgetPolicy::fraction_only(budget_fraction());
    if let Some(r) = BUDGET_RULES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
    {
        p.revenue_share = r.revenue_share;
        p.daily_cap_fraction = r.daily_cap_fraction;
        p.weekly_fraction = r.weekly_fraction;
        p.weekly_cap_fraction = r.weekly_cap_fraction;
        p.avg_daily_payout = (r.payouts_7d)() / 7;
        p.in_flight_penalty = (r.in_flight_penalty)();
        p.floor_penalty = (r.floor_penalty)();
    }
    p
}

/// Whether a released lock was a stranger's job, by this run's reader.
fn stranger_job(job: B256) -> bool {
    BUDGET_RULES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .is_some_and(|r| (r.stranger_job)(job))
}

/// `fraction` as a percentage for the operator (`10%`, `2.5%`).
fn percent(fraction: f64) -> String {
    let p = (fraction * 1000.0).round() / 10.0;
    format!("{p}%")
}

/// The page's text for a budget that holds claims.
fn budget_page(b: &Budget, fraction: f64) -> String {
    format!(
        "PAGE: PENALTY-BUDGET — this miner's release penalties of the last 24 h come to {} HEMI over \
         {} release(s), with what the locks still held would cost at or over its daily budget of {} \
         (at least {} of the stake, `{BUDGET_KEY}`): not claiming new work until they fall under \
         it{} or `{RESUME_COMMAND}`; held locks are still \
         driven. The log says why each lock was released (POST-CLAIM FAILURE, HOST-RELEASE): a \
         requester whose jobs fail after the claim, or this host's cards or memory failing",
        hemi(b.spent),
        b.releases,
        b.budget
            .map_or_else(|| "? (the stake is not read yet)".to_string(), |v| format!("{} HEMI", hemi(v))),
        percent(fraction),
        b.lifts_at.map_or_else(String::new, |t| format!(
            " (by {} at the latest)",
            zkminer_chain::exit::fmt_unix(t)
        )),
    )
}

static LIVE: Mutex<Option<Live>> = Mutex::new(None);

impl Live {
    /// Re-read the file if it changed since we last read or wrote it (a `resume-claims` from another
    /// terminal) or, while it cannot be used, every time (a scanner or a program that held it at
    /// the start lets go). A file gone or unreadable keeps what is in memory; one a later build
    /// wrote meanwhile is no longer written, and trips.
    fn reload_if_changed(&mut self, force: bool) {
        if !force && self.checked.elapsed() < RELOAD_EVERY {
            return;
        }
        self.checked = Instant::now();
        let now_stamp = modified(&self.path);
        if self.file.is_some() && (now_stamp.is_none() || now_stamp == self.stamp) {
            return;
        }
        let file = match load_present(&self.path) {
            Ok(Some(file)) => file,
            Ok(None) => return,
            Err(e) => {
                if self.file.is_some() && e.downcast_ref::<NewerFormat>().is_some() {
                    self.file = None;
                    let event = Event {
                        kind: "SLASHED",
                        detail: unusable_reason(&self.path, &e),
                    };
                    self.latch.trip(&event, unix_now());
                    self.page(&event);
                }
                return;
            }
        };
        let was = self.latch.tripped.is_some();
        let mut latch = file.provers.get(&self.key).cloned().unwrap_or_default();
        let unusable_until_now = self.file.is_none();
        let mut merged = false;
        if unusable_until_now {
            // There after all: its record for this prover holds, with what this run saw meanwhile
            // (the trips after the one that stood for the unusable file, the penalties it noted).
            self.no_record = !file.provers.contains_key(&self.key);
            let now = unix_now();
            for later in self.latch.tripped.iter().flat_map(|t| t.later.iter()) {
                latch.trip(&event_of(later), now);
                merged = true;
            }
            for p in &self.latch.own_penalties {
                latch.note_own_penalty(p.job, p.wei.unwrap_or(0), p.at, p.confirmed_at.is_some());
                merged = true;
            }
        }
        if self.latch.breaker.is_some() && latch.breaker.is_none() {
            BREAKER_CLEARED.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        self.latch = latch;
        self.file = Some(file);
        self.stamp = now_stamp;
        if merged {
            self.persist();
        }
        if unusable_until_now {
            tracing::warn!(
                "the slash latch at {} can be read again: its record for this prover is used ({})",
                self.path.display(),
                if self.latch.tripped.is_some() {
                    "tripped: claims stay stopped"
                } else if self.no_record {
                    "none for it: its next reading trips if the chain counts a slashed lock of it, \
                     else claiming resumes"
                } else {
                    "not tripped: claiming resumes"
                }
            );
            if self.latch.tripped.is_none() {
                self.last_page = None;
            }
        } else if was && self.latch.tripped.is_none() {
            tracing::warn!(
                "slash latch cleared ({RESUME_COMMAND}): claiming resumes. Each further \
                 isolation can again take up to {} of the stake that is left.",
                super::collateral::STAKE_FRACTION_KEY
            );
            self.last_page = None;
        }
    }

    /// Write the file. Callers re-read it first (`reload_if_changed(true)`) and change it after, all
    /// under the lock, so a clear written by another process is never written over. Never over a
    /// file that cannot be used (see [`Live::file`]).
    fn persist(&mut self) {
        if !self.persist {
            return;
        }
        let Some(file) = self.file.as_mut() else {
            return;
        };
        file.provers.insert(self.key.clone(), self.latch.clone());
        match save(&self.path, file) {
            Ok(()) => self.stamp = modified(&self.path),
            Err(e) => tracing::warn!(
                "could not save the slash latch ({e:#}); it holds in memory for this run"
            ),
        }
    }

    fn page(&mut self, e: &Event) {
        page_event(e);
        self.last_page = Some(Instant::now());
    }
}

/// Log the page for `e`.
fn page_event(e: &Event) {
    tracing::error!(
        "PAGE: {} — {}; not claiming new work until `{RESUME_COMMAND}`; held locks are still driven",
        e.kind,
        e.detail
    );
}

impl Live {
    /// The latch for `key` in the file at `path`. A file that cannot be used is a tripped latch,
    /// and is not written (see [`Live::file`]).
    fn open(path: PathBuf, key: String, persist: bool) -> Live {
        let (file, latch, no_record) = match load_present(&path) {
            Ok(Some(file)) => {
                let latch = file.provers.get(&key).cloned();
                let no_record = latch.is_none();
                (Some(file), latch.unwrap_or_default(), no_record)
            }
            Ok(None) => (Some(LatchFile::default()), ProverLatch::default(), true),
            Err(e) => {
                let latch = ProverLatch {
                    tripped: Some(unreadable_trip(&path, &e, unix_now())),
                    ..ProverLatch::default()
                };
                (None, latch, false)
            }
        };
        Live {
            stamp: modified(&path),
            path,
            key,
            latch,
            file,
            no_record,
            checked: Instant::now(),
            persist,
            last_page: None,
            budget_paged: None,
        }
    }

    /// The budget now, for this run's share.
    fn budget_now(&self) -> Budget {
        self.latch.budget_with(&budget_policy(), unix_now())
    }

    /// The weekly budget now (strangers' jobs left out).
    fn weekly_now(&self) -> Budget {
        self.latch
            .weekly(&budget_policy(), &stranger_job, unix_now())
    }

    /// A penalised release of ours on `job` at `wei`: noted, persisted, and paged when it is the first
    /// of a day or brings the budget to its limit.
    fn note_penalised(&mut self, job: Option<B256>, wei: Option<u128>) {
        self.reload_if_changed(true);
        let before = self.latch.clone();
        let held_before = self.budget_now().held;
        let first = self.latch.note_penalised(job, wei, unix_now());
        if self.latch != before {
            self.persist();
        }
        let b = self.budget_now();
        let fraction = budget_fraction();
        if first {
            tracing::error!(
                "PAGE: RELEASE-PENALTY — lock {} was released at a penalty of {}, the first \
                 penalised release in 24 h ({} of the daily budget of {} HEMI spent); the log says \
                 why it was released. Claims stop for the day once the penalties reach {} of the \
                 stake (`{BUDGET_KEY}`)",
                job.map_or_else(|| "?".to_string(), super::short_id),
                wei.map_or_else(
                    || "not read yet (read again from the chain's events; 2.5% of the stake if still \
                        unread in an hour)"
                        .to_string(),
                    |w| format!("{} HEMI", hemi(w))
                ),
                hemi(b.spent),
                b.budget.map_or_else(|| "?".to_string(), hemi),
                percent(fraction),
            );
        }
        if b.held && !held_before {
            tracing::error!("{}", budget_page(&b, fraction));
            self.budget_paged = Some(Instant::now());
        }
        if b.held {
            self.note_budget_day();
        }
        self.note_weekly();
    }

    /// The weekly budget reached: the latch trips (claims stop until `resume-claims`).
    fn note_weekly(&mut self) {
        let w = self.weekly_now();
        let already = self
            .latch
            .tripped
            .as_ref()
            .is_some_and(|t| t.kind == BUDGET_STOP);
        if !w.held || already {
            return;
        }
        let before = self.latch.clone();
        let e = Event {
            kind: BUDGET_STOP,
            detail: format!(
                "this miner's release penalties of the last 7 days come to {} HEMI over {} \
                 release(s), at or over its weekly budget of {} (`{WEEKLY_BUDGET_KEY}`; jobs of \
                 submitters with no paid history left out): penalties at that rate are a requester \
                 forcing releases, or this host failing",
                hemi(w.spent),
                w.releases,
                w.budget
                    .map_or_else(|| "?".to_string(), |v| format!("{} HEMI", hemi(v))),
            ),
        };
        self.latch.trip(&e, unix_now());
        self.page(&e);
        if self.latch != before {
            self.persist();
        }
    }

    /// The budget holds today: noted, and on `penalty_budget_days_before_stop` days in a row the
    /// latch trips (claims stop until `resume-claims`).
    fn note_budget_day(&mut self) {
        let days = BUDGET_DAYS_STOP.load(std::sync::atomic::Ordering::SeqCst);
        let before = self.latch.clone();
        let stop = self.latch.note_budget_day(unix_now(), days);
        let already = self
            .latch
            .tripped
            .as_ref()
            .is_some_and(|t| t.kind == BUDGET_STOP);
        if stop && !already {
            let e = Event {
                kind: BUDGET_STOP,
                detail: format!(
                    "the daily penalty budget was reached on {days} days in a row \
                     (`[prover] penalty_budget_days_before_stop`): release penalties every day are \
                     a requester forcing releases, or this host failing, and the budget alone would \
                     let it take that share of the stake again each day"
                ),
            };
            self.latch.trip(&e, unix_now());
            self.page(&e);
        }
        if self.latch != before {
            self.persist();
        }
    }

    /// One refresh's reading: page and persist a trip, persist a changed baseline.
    fn observe(&mut self, obs: &Observation) {
        self.reload_if_changed(true);
        let before = self.latch.clone();
        let now = unix_now();
        // No record of this prover here, and the chain already counts a slashed lock of it: the
        // trip may have stayed in the home it came from (a watch-only run only looks).
        if let Some(n) = obs.jobs_slashed.filter(|_| self.no_record) {
            self.no_record = false;
            if n > 0 && self.persist {
                let e = no_record_event(n);
                self.latch.trip(&e, now);
                self.page(&e);
            }
        }
        if let Some(e) = self.latch.observe(obs, now) {
            self.page(&e);
        }
        if let Some(msg) = self.latch.marks.moved_down.take() {
            tracing::error!("PAGE: LATCH-MARK-MOVED — {msg}");
        }
        // Not for the block alone, which moves on every refresh: that would rewrite the file every
        // 15 s. A restart that reads an older block back loses nothing.
        let moved = ProverLatch {
            block_seen: before.block_seen,
            ..self.latch.clone()
        };
        if moved != before {
            self.persist();
        }
    }

    /// Trip on `e` at once, page it and persist it.
    fn trip_now(&mut self, e: &Event) {
        self.reload_if_changed(true);
        self.latch.trip(e, unix_now());
        self.page(e);
        self.persist();
    }

    /// Change the latch with `f` (after a re-read) and persist it if it changed.
    fn update(&mut self, f: impl FnOnce(&mut ProverLatch, u64)) {
        self.reload_if_changed(true);
        let before = self.latch.clone();
        f(&mut self.latch, unix_now());
        if self.latch != before {
            self.persist();
        }
    }

    /// The events read for `queried` (the pending fall when the read began) came back as `read`.
    fn explained(
        &mut self,
        queried: &PendingFall,
        read: Result<zkminer_chain::stake_logs::StakeMoves>,
    ) {
        self.reload_if_changed(true);
        let before = self.latch.clone();
        let now = unix_now();
        let e = match read {
            Ok(moves) => self.latch.apply_moves(queried, &moves, now),
            Err(err) => {
                tracing::debug!("slash latch: the stake events could not be read ({err:#})");
                self.latch.moves_unread(now)
            }
        };
        if let Some(e) = &e {
            self.page(e);
        } else if before.pending_fall.is_some() && self.latch.pending_fall.is_none() {
            tracing::info!("slash latch: the stake fall is explained by the chain's events");
        }
        if self.latch != before {
            self.persist();
        }
    }
}

/// Load the latch for this chain and prover at the start of a run. `persist` false (a watch-only
/// run) never writes the file. A latch already tripped is paged now.
pub(crate) fn init(chain_id: u64, prover: Address, persist: bool) {
    let mut live = Live::open(path(), key(chain_id, prover), persist);
    if let Some(t) = live.latch.tripped.clone() {
        let e = Event {
            kind: page_kind(&t),
            detail: format!("tripped since {}", t.summary()),
        };
        live.page(&e);
    }
    let b = live.budget_now();
    if b.held {
        tracing::error!("{}", budget_page(&b, budget_fraction()));
        live.budget_paged = Some(Instant::now());
    }
    *LIVE.lock().unwrap_or_else(|p| p.into_inner()) = Some(live);
}

/// Whether the daily penalty budget holds new claims now, and where it stands.
pub(crate) fn budget_holds() -> Option<Budget> {
    with_live(|live| {
        live.reload_if_changed(false);
        live.budget_now()
    })
    .filter(|b| b.held)
}

/// Notes an SP1 job (`job`, a stranger's or not) that passed every pre-claim check of `build` and
/// then failed its proof for a reason of its own: paged, and kept for the breaker.
pub(crate) fn note_preclaim_miss(job: B256, stranger: bool, build: &str) {
    let now = unix_now();
    let b = with_live(|live| {
        live.update(|l, _| {
            l.note_preclaim_miss(PreclaimMiss {
                at: now,
                stranger,
                build: build.to_string(),
                job: Some(job),
                unknown: Unknown::new(),
            })
        });
        live.latch.preclaim_breaker(build, now)
    })
    .unwrap_or_default();
    tracing::error!(
        "PAGE: PRECLAIM-MISS — SP1 job {} passed every pre-claim check and its proof failed for a \
         reason of its own; {}. Update the miner when a fix is out; `{RESUME_COMMAND}` clears the \
         pause",
        super::short_id(job),
        if b.all {
            "two such jobs within 7 days: no SP1 job is claimed until then"
        } else if b.strangers {
            "no SP1 job of a submitter with no paid history is claimed for 7 days"
        } else {
            "claims continue"
        }
    );
}

/// What the pre-claim-miss breaker holds now for checks of `build`.
pub(crate) fn preclaim_breaker(build: &str) -> PreclaimBreaker {
    with_live(|live| {
        live.reload_if_changed(false);
        live.latch.preclaim_breaker(build, unix_now())
    })
    .unwrap_or_default()
}

/// The post-claim failure breaker's record kept in this run's latch, if any.
pub(crate) fn breaker_record() -> Option<BreakerRecord> {
    with_live(|live| live.latch.breaker.clone()).flatten()
}

/// Keep `record` as the breaker's state (written when it changed; never over a file that cannot be
/// used).
pub(crate) fn save_breaker(record: BreakerRecord) {
    with_live(|live| live.update(|l, _| l.breaker = Some(record)));
}

fn with_live<R>(f: impl FnOnce(&mut Live) -> R) -> Option<R> {
    let mut g = LIVE.lock().unwrap_or_else(|p| p.into_inner());
    g.as_mut().map(f)
}

/// Feed one state refresh (its prover statistics and stake, each `None` when not read). Pages and
/// persists a trip.
pub(crate) fn observe(
    stats: Option<&zkminer_chain::staking::ProverStatistics>,
    stake: Option<&zkminer_chain::staking::StakeInfo>,
) {
    let obs = Observation {
        jobs_slashed: stats.map(|s| s.jobs_slashed),
        total_staked: stake.map(|s| s.total_staked),
        unstake: stake.map(|s| s.unstake_amount),
        block: stake.and_then(|s| s.read_block),
    };
    with_live(|live| live.observe(&obs));
}

/// The event for a lock of ours lost `how`.
fn lock_lost(job_id: B256, how: &str) -> Event {
    Event {
        kind: "SLASHED",
        detail: format!("lock {} {how}", super::short_id(job_id)),
    }
}

/// The kind of a trip for another miner seen using this key.
pub(crate) const SECOND_SENDER: &str = "SECOND-SENDER";

/// Another miner is using this key (a lock of it that this miner did not claim, or a copy of this
/// home): trip at once, page `SECOND-SENDER` with `detail`, persisted until `resume-claims`. Two
/// miners on one key release and re-prove each other's locks.
pub(crate) fn note_second_sender(detail: String) {
    let e = Event {
        kind: SECOND_SENDER,
        detail,
    };
    with_live(|live| live.trip_now(&e));
}

/// The page code a standing trip repeats under: `SECOND-SENDER` for another miner on the key,
/// `SLASHED` for the rest.
fn page_kind(t: &Trip) -> &'static str {
    if t.kind == SECOND_SENDER {
        SECOND_SENDER
    } else if t.kind == BUDGET_STOP {
        BUDGET_STOP
    } else {
        "SLASHED"
    }
}

/// `resume-claims` cleared the breaker's record: the running miner drops its holds too.
static BREAKER_CLEARED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether `resume-claims` cleared the post-claim failure holds since the last call (the running
/// miner then forgets its own; `run.rs`, `divergence_blocks_claim`).
pub(crate) fn take_breaker_cleared() -> bool {
    with_live(|live| live.reload_if_changed(false));
    BREAKER_CLEARED.swap(false, std::sync::atomic::Ordering::SeqCst)
}

/// This run holds a copy of the home (a job journal written on another machine): no new claims
/// until it is taken as this machine's (`run.rs`, `after_recovery_pass`) or a start with `--adopt`.
static COPY_HOLD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set or lift [`COPY_HOLD`].
pub(crate) fn set_copy_hold(on: bool) {
    COPY_HOLD.store(on, std::sync::atomic::Ordering::SeqCst);
}

fn copy_hold() -> bool {
    COPY_HOLD.load(std::sync::atomic::Ordering::SeqCst)
}

/// The copy hold's reason ([`COPY_HOLD`]).
pub(crate) const COPY_SHORT: &str = "this home's job journal was written on another machine: no \
     claims until recovery finds it records every lock of the key, or a start with `--adopt`";

/// Whether the latch holds a trip for another miner on this key (the first trip or a later one).
pub(crate) fn second_sender_seen() -> bool {
    tripped().is_some_and(|t| {
        t.kind == SECOND_SENDER || t.later.iter().any(|l| l.starts_with(SECOND_SENDER))
    })
}

/// A lock of ours ended past its deadline, or this miner slashed it itself: trip at once (the next
/// refresh's `jobsSlashed` would too, if the chain counts it).
pub(crate) fn note_lock_lost(job_id: B256, how: &str) {
    let e = lock_lost(job_id, how);
    with_live(|live| live.trip_now(&e));
}

/// Read the chain's stake events for a pending fall and decide it (review 7 LD-1): a slash among
/// them trips, events that cover it clear it, and one left unexplained falls back to the noted
/// release penalties (see the module docs). Call after [`observe`], outside any lock; it returns at
/// once when nothing is pending, so the common cost is one small `eth_getLogs` per fall.
pub(crate) async fn explain_pending(client: &zkminer_chain::client::ChainClient) {
    let Some((queried, range)) = with_live(|live| {
        live.reload_if_changed(false);
        live.latch
            .pending_fall
            .clone()
            .map(|p| (p, live.latch.pending_range()))
    })
    .flatten() else {
        return;
    };
    let read = match range {
        Some((after, to)) if to.saturating_sub(after) <= MAX_EVENT_RANGE => {
            match tokio::time::timeout(EVENT_READ_TIMEOUT, client.stake_moves_in(after, to)).await {
                Ok(r) => r,
                Err(_) => Err(anyhow::anyhow!("timed out")),
            }
        }
        Some((after, to)) => Err(anyhow::anyhow!(
            "blocks {after}..{to} are too many to read the events of"
        )),
        None => Err(anyhow::anyhow!("the block of the fall is not known")),
    };
    with_live(|live| live.explained(&queried, read));
}

/// Ask the node for the newest reading's block when no later reading confirmed it and it holds
/// readings back as older (W7-PR-1): a block the node has is confirmed; one it does not have came
/// from a wrong answer (up to [`MARK_LAG_BLOCKS`] ahead, which would otherwise keep every honest
/// reading out for up to a day) and is forgotten. Call after [`observe`], outside any lock; it
/// returns at once unless a reading was held back, so the common cost is nothing. A read that fails
/// or times out decides nothing.
pub(crate) async fn confirm_newest(client: &zkminer_chain::client::ChainClient) {
    use alloy::providers::Provider;
    let Some(n) = with_live(|live| live.latch.newest_holding_back()).flatten() else {
        return;
    };
    let read = client
        .provider
        .get_block_by_number(alloy::eips::BlockNumberOrTag::Number(n));
    let exists = match tokio::time::timeout(EVENT_READ_TIMEOUT, read).await {
        Ok(Ok(block)) => block.is_some(),
        _ => return,
    };
    if !exists {
        tracing::warn!(
            "slash latch: the node has no block {n}, which one reading came with: that reading's \
             block is forgotten, and the readings after it are judged"
        );
    }
    with_live(|live| live.latch.newest_checked(n, exists));
}

/// When [`settle_unread_penalties`] last ran.
static LAST_SETTLE: Mutex<Option<Instant>> = Mutex::new(None);

/// Read the router's events for the releases of ours whose penalty could not be read, and settle
/// them ([`UNREAD_SETTLE_SECS`]): at most every five minutes, a few each time. Call beside
/// [`explain_pending`].
pub(crate) async fn settle_unread_penalties(client: &zkminer_chain::client::ChainClient) {
    {
        let mut last = LAST_SETTLE.lock().unwrap_or_else(|p| p.into_inner());
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(300)) {
            return;
        }
        *last = Some(Instant::now());
    }
    let unread: Vec<B256> = with_live(|live| {
        live.latch
            .released
            .iter()
            .filter(|p| p.wei.is_none())
            .filter_map(|p| p.job)
            .take(4)
            .collect()
    })
    .unwrap_or_default();
    for job in unread {
        let read = async {
            let head = client.get_block_number().await?;
            client
                .lock_exits_in(job, head.saturating_sub(PAST_END_LOOKBACK), head)
                .await
        };
        if let Ok(Ok(exits)) = tokio::time::timeout(EVENT_READ_TIMEOUT, read).await {
            if let PastEnd::Released { penalty } = past_end_of(&exits) {
                with_live(|live| live.note_penalised(Some(job), Some(penalty)));
            }
        }
    }
}

/// A release of ours on `job_id` is about to be sent, at `penalty` wei (its job's snapshotted
/// `releasePenaltyBps` of its locked collateral): noted before the send, so a refresh that sees its
/// fall first can fall back on it.
pub(crate) fn note_release_sending(job_id: B256, penalty: u128) {
    with_live(|live| live.update(|l, now| l.note_own_penalty(Some(job_id), penalty, now, false)));
}

/// The penalty noted for a release of ours on `job_id` ([`note_release_sending`] or
/// [`note_own_release`]), while it is still kept: what the history shows for a release this process
/// sent whose end a later pass records.
pub(crate) fn noted_release_penalty(job_id: B256) -> Option<u128> {
    with_live(|live| noted_penalty_in(&live.latch, job_id)).flatten()
}

/// [`noted_release_penalty`] in `latch`.
fn noted_penalty_in(latch: &ProverLatch, job_id: B256) -> Option<u128> {
    latch
        .own_penalties
        .iter()
        .rev()
        .find(|p| p.job == Some(job_id))
        .and_then(|p| p.wei)
}

/// A release of ours on `job_id` took nothing (its fulfil landed first): forget its penalty.
pub(crate) fn withdraw_own_release(job_id: B256) {
    with_live(|live| {
        live.update(|l, _| {
            l.withdraw_own_penalty(job_id);
            l.withdraw_penalised(job_id);
        })
    });
}

/// A lock of ours on `job_id` was found released at `penalty` (`None`: not known) after the fact (a
/// release that landed though its send was not confirmed, or landed late): it counts toward the daily
/// penalty budget like one confirmed at once. A release already counted is not counted again.
pub(crate) fn note_release_found(job_id: B256, penalty: Option<u128>) {
    with_live(|live| live.note_penalised(Some(job_id), penalty));
}

/// What releasing `collateral` costs at `penalty_bps`: the router's `releasePenaltyBps ×
/// lockedCollateral / 10,000`, rounded down as it rounds.
pub(crate) fn penalty_of(collateral: u128, penalty_bps: u128) -> u128 {
    collateral.saturating_mul(penalty_bps) / 10_000
}

/// The release penalty of our lock on `job_id`, read while the lock is still on record (its
/// `lockedCollateral` and its snapshotted `releasePenaltyBps`). `None` when either read fails, the
/// record is not ours any more, or it takes too long. The release waits for it 2 s at most.
pub(crate) async fn release_penalty(
    client: zkminer_chain::client::ChainClient,
    job_id: B256,
) -> Option<u128> {
    let read = async {
        let (rec, _) = client.read_job_record(job_id, None).await.ok()?;
        if rec.prover != client.address || rec.locked_collateral == 0 {
            return None;
        }
        let snaps = client.get_job_snapshots_batch(&[job_id]).await.ok()?;
        let (bps, _, _) = snaps.into_iter().next()?.1?;
        Some(penalty_of(rec.locked_collateral, bps))
    };
    tokio::time::timeout(Duration::from_secs(30), read)
        .await
        .ok()
        .flatten()
}

/// A release of ours on `job_id` was confirmed, at `penalty` (`None`: not read). An unread penalty
/// is not guessed: the chain's events explain the fall it causes; only if they cannot be read either
/// may it trip the latch as `STAKE-DROP`, which says so.
pub(crate) fn note_own_release(job_id: B256, penalty: Option<u128>) {
    let noted = with_live(|live| {
        let mut noted = false;
        live.update(|l, now| {
            noted = l.confirm_own_penalty(job_id, now);
            if let Some(p) = penalty {
                l.note_own_penalty(Some(job_id), p, now, true);
                noted = true;
            }
        });
        noted
    })
    .unwrap_or(false);
    // Every penalised release counts toward the daily penalty budget, whatever its cause.
    with_live(|live| live.note_penalised(Some(job_id), penalty));
    if !noted {
        tracing::warn!(
            "release of {}: its penalty could not be read; the chain's events explain the stake \
             fall it causes, and if they cannot be read and the slash latch trips (STAKE-DROP), \
             that fall is this release",
            super::short_id(job_id)
        );
    }
}

/// How a lock of ours that ended past its recorded deadline really ended, by the router's events
/// (review 7 LD-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PastEnd {
    /// A release (or grace release) of ours landed: no slash.
    Released { penalty: u128 },
    /// It was slashed.
    Slashed,
    /// The events could not be read, or name neither: treated as a slash (fail closed).
    Unknown,
}

/// [`PastEnd`] from a lock's exits ([`zkminer_chain::stake_logs::LockExit`]): a slash wins, then a
/// release of ours, else unknown.
pub(crate) fn past_end_of(exits: &[zkminer_chain::stake_logs::LockExit]) -> PastEnd {
    use zkminer_chain::stake_logs::LockExit;
    if exits.iter().any(|e| matches!(e, LockExit::Slashed { .. })) {
        return PastEnd::Slashed;
    }
    match exits.last() {
        Some(LockExit::Released { penalty }) => PastEnd::Released { penalty: *penalty },
        Some(LockExit::GraceReleased) => PastEnd::Released { penalty: 0 },
        _ => PastEnd::Unknown,
    }
}

/// Classify a lock of ours on `job_id` (read locked at `lock_block`, 0 when not recorded) that ended
/// past its recorded deadline, from the router's events since. One classifier for every
/// `EndedPastDeadline` site (review 7 LD-3, VLA-1).
pub(crate) async fn classify_past_deadline(
    client: &zkminer_chain::client::ChainClient,
    job_id: B256,
    lock_block: u64,
) -> PastEnd {
    let read = async {
        let head = client.get_block_number().await?;
        let from = if lock_block != 0 && lock_block <= head {
            lock_block
        } else {
            head.saturating_sub(PAST_END_LOOKBACK)
        };
        if head - from > MAX_EVENT_RANGE {
            anyhow::bail!("blocks {from}..{head} are too many to read the events of");
        }
        client.lock_exits_in(job_id, from, head).await
    };
    match tokio::time::timeout(EVENT_READ_TIMEOUT, read).await {
        Ok(Ok(exits)) => {
            let end = past_end_of(&exits);
            if let PastEnd::Released { penalty } = end {
                // A late release of ours costs its penalty like any other (0: a grace release).
                note_release_found(job_id, Some(penalty));
            }
            end
        }
        Ok(Err(e)) => {
            tracing::warn!(
                "{}: how its lock ended could not be read ({e:#}); counted as a slash",
                super::short_id(job_id)
            );
            PastEnd::Unknown
        }
        Err(_) => PastEnd::Unknown,
    }
}

/// After a stake command's own confirmed transaction (`stake`, `requestUnstake`, `cancelUnstake`,
/// `withdrawUnstaked`): move this prover's baseline to `after` (its stake and pending unstake, read
/// after the transaction, at `block`), but only when the baseline is the reading `before` the
/// transaction, it is not tripped and no fall is pending. Anything else moved since the miner last
/// looked, and the miner's next start explains that from the chain's events. The miner is not
/// running (the command holds the miner lock), so nothing else writes the file meanwhile.
pub(crate) fn rebaseline_after_own_tx(
    chain_id: u64,
    prover: Address,
    before: (u128, u128),
    after: (u128, u128),
    block: Option<u64>,
) {
    let path = path();
    let Ok(mut file) = load(&path) else {
        return;
    };
    let Some(l) = file.provers.get_mut(&key(chain_id, prover)) else {
        return;
    };
    if !rebaseline(l, before, after, block) {
        return;
    }
    if let Err(e) = save(&path, &file) {
        tracing::warn!("could not update the slash latch baseline ({e:#})");
    }
}

/// [`rebaseline_after_own_tx`] on one entry; `true` when it moved.
fn rebaseline(
    l: &mut ProverLatch,
    before: (u128, u128),
    after: (u128, u128),
    block: Option<u64>,
) -> bool {
    if l.tripped.is_some()
        || l.pending_fall.is_some()
        || l.total_staked_seen != Some(before.0)
        || l.unstake_seen != Some(before.1)
        || before == after
    {
        return false;
    }
    l.total_staked_seen = Some(after.0);
    l.unstake_seen = Some(after.1);
    if block.is_some() {
        l.block_seen = block;
    }
    true
}

/// The trip holding claims now, if any. Cheap: the file is looked at most every few seconds.
pub(crate) fn tripped() -> Option<Trip> {
    with_live(|live| {
        live.reload_if_changed(false);
        live.latch.tripped.clone()
    })
    .flatten()
}

/// Whether a stake fall is waiting for the chain's events (new claims wait meanwhile).
pub(crate) fn fall_pending() -> bool {
    with_live(|live| {
        live.reload_if_changed(false);
        live.latch.pending_fall.is_some()
    })
    .unwrap_or(false)
}

/// The claim hold's reason while tripped, or while a stake fall is being checked.
pub(crate) fn hold_reason() -> Option<String> {
    if copy_hold() {
        return Some(COPY_SHORT.to_string());
    }
    if let Some(t) = tripped().filter(|t| t.kind == BUDGET_STOP) {
        return Some(format!(
            "a penalty budget stopped claiming ({}): claims stop until `{RESUME_COMMAND}`; held \
             locks continue",
            t.summary()
        ));
    }
    if let Some(t) = tripped().filter(|t| t.kind == SECOND_SENDER) {
        return Some(format!(
            "another miner was seen using this key ({}): claims stop until `{RESUME_COMMAND}`; \
             held locks continue",
            t.summary()
        ));
    }
    if let Some(t) = tripped() {
        return Some(format!(
            "a lock of this prover was slashed ({}): claims stop until `{RESUME_COMMAND}`; held \
             locks continue",
            t.summary()
        ));
    }
    if let Some(b) = budget_holds() {
        return Some(format!(
            "release penalties of the last 24 h ({} HEMI, {} release(s)) reached the daily budget \
             ({}): claims wait until they fall under it{} or `{RESUME_COMMAND}`; held locks continue",
            hemi(b.spent),
            b.releases,
            BUDGET_KEY,
            b.lifts_at.map_or_else(String::new, |t| format!(
                " ({})",
                zkminer_chain::exit::fmt_unix(t)
            ))
        ));
    }
    fall_pending().then(|| PENDING_SHORT.to_string())
}

/// The hold for another miner on this key, in a word ([`hold_short`]).
pub(crate) const SECOND_SENDER_SHORT: &str =
    "another miner was seen using this key: claims stop until `zkminer resume-claims`";

/// The budget's hold in a word ([`hold_short`]).
pub(crate) const BUDGET_SHORT: &str =
    "release penalties of the last 24 h reached the daily budget: \
     claims wait until they fall under it or `zkminer resume-claims`";

/// The claim hold's reason in a word, for callers that take a static string.
pub(crate) const HOLD_SHORT: &str =
    "a lock of this prover was slashed: claims stop until `zkminer resume-claims`";

/// The soft hold's reason: a stake fall is being checked against the chain's events.
pub(crate) const PENDING_SHORT: &str =
    "a stake fall is being checked against the chain's events: new claims wait for it";

/// [`hold_reason`] for callers that take a static string: tripped, or a fall being checked.
pub(crate) fn hold_short() -> Option<&'static str> {
    if let Some(t) = tripped() {
        Some(if t.kind == SECOND_SENDER {
            SECOND_SENDER_SHORT
        } else if t.kind == BUDGET_STOP {
            BUDGET_SHORT
        } else {
            HOLD_SHORT
        })
    } else if copy_hold() {
        Some(COPY_SHORT)
    } else if budget_holds().is_some() {
        Some(BUDGET_SHORT)
    } else if fall_pending() {
        Some(PENDING_SHORT)
    } else {
        None
    }
}

/// Page again while tripped, every [`PAGE_REPEAT`].
pub(crate) fn page_again_if_due() {
    with_live(|live| {
        let b = live.budget_now();
        if b.held {
            live.note_budget_day();
            if live.budget_paged.is_none_or(|p| p.elapsed() >= PAGE_REPEAT) {
                tracing::error!("{}", budget_page(&b, budget_fraction()));
                live.budget_paged = Some(Instant::now());
            }
        } else if live.budget_paged.take().is_some() {
            tracing::warn!(
                "daily penalty budget: the release penalties of the last 24 h ({} HEMI) are under \
                 it again: claiming resumes",
                hemi(b.spent)
            );
        }
        let Some(t) = live.latch.tripped.clone() else {
            return;
        };
        if live.last_page.is_none_or(|p| p.elapsed() >= PAGE_REPEAT) {
            let e = Event {
                kind: page_kind(&t),
                detail: format!("still tripped: {}", t.summary()),
            };
            live.page(&e);
        }
    });
}

/// What `status` and `doctor` print for `chain_id` and `prover`: whether it is tripped, and the lines
/// (the daily penalty budget at `budget_fraction` of the stake included).
pub(crate) fn describe(
    chain_id: u64,
    prover: Address,
    budget_fraction: f64,
) -> (bool, Vec<String>) {
    let (latched, mut lines) = describe_latch(chain_id, prover);
    if let Ok(file) = load(&path()) {
        if let Some(l) = file.provers.get(&key(chain_id, prover)) {
            lines.extend(describe_budget(l, budget_fraction, unix_now()));
        }
    }
    (latched, lines)
}

/// The daily penalty budget's line, when a release counts.
fn describe_budget(l: &ProverLatch, fraction: f64, now: u64) -> Option<String> {
    let b = l.budget(fraction, now);
    if b.releases == 0 {
        return None;
    }
    let of = b
        .budget
        .map_or_else(|| "?".to_string(), |v| format!("{} HEMI", hemi(v)));
    Some(if b.held {
        format!(
            "daily penalty budget SPENT: {} HEMI over {} release(s) in 24 h, budget {of} \
             ({BUDGET_KEY}): no new claims until they fall under it{} or `{RESUME_COMMAND}`",
            hemi(b.spent),
            b.releases,
            b.lifts_at.map_or_else(String::new, |t| format!(
                " ({})",
                zkminer_chain::exit::fmt_unix(t)
            ))
        )
    } else {
        format!(
            "daily penalty budget: {} HEMI over {} release(s) in 24 h of {of}",
            hemi(b.spent),
            b.releases
        )
    })
}

/// [`describe`] for the latch alone.
fn describe_latch(chain_id: u64, prover: Address) -> (bool, Vec<String>) {
    match load(&path()) {
        Err(e) => (
            true,
            vec![format!(
                "cannot be used ({e:#}): `zkminer run` treats it as tripped for every chain and \
                 prover of this home and does not write over it; `{RESUME_COMMAND}` moves it \
                 aside and writes a clear record"
            )],
        ),
        Ok(file) => match file.provers.get(&key(chain_id, prover)) {
            Some(ProverLatch {
                tripped: Some(t), ..
            }) => {
                let mut lines = vec![format!(
                    "TRIPPED, not claiming new work: {}. Clear it with `{RESUME_COMMAND}` once \
                     you know why",
                    t.summary()
                )];
                lines.extend(t.later.iter().map(|l| format!("  later: {l}")));
                (true, lines)
            }
            Some(ProverLatch {
                pending_fall: Some(p),
                ..
            }) => (
                false,
                vec![format!(
                    "clear; a stake fall of {} HEMI seen at {} is being checked against the \
                     chain's events (new claims wait for it)",
                    hemi(p.left()),
                    zkminer_chain::exit::fmt_unix(p.first_seen)
                )],
            ),
            Some(_) => (false, vec!["clear (claims allowed)".into()]),
            None => (
                false,
                vec![
                    "clear (no record of this prover in this home yet: the next `zkminer run` \
                     records one, and trips if the chain already counts a slashed lock of it)"
                        .into(),
                ],
            ),
        },
    }
}

/// `zkminer resume-claims`: show every tripped latch in this home and clear it, keeping the baseline
/// (each entry's block mark is forgotten, see [`ProverLatch::clear`]). A file that cannot be used is
/// moved aside, never deleted, and a clear record written in its place.
pub fn resume(yes: bool) -> Result<()> {
    resume_at(&path(), yes)
}

/// [`resume`] on the file at `path`.
fn resume_at(path: &Path, yes: bool) -> Result<()> {
    let path = path.to_path_buf();
    let mut file = match load(&path) {
        Ok(f) => f,
        Err(e) => {
            let aside = aside_path(&path, unix_now());
            println!(
                "{} cannot be used ({e:#}). It holds the slash latch of every chain and prover of \
                 this home, any of them tripped; it will be moved to {} as it is, and a clear \
                 record written. The clear record knows no key: a key whose chain counts a \
                 slashed lock of it trips again at its next reading (\"no slash-latch record\"), \
                 and needs `{RESUME_COMMAND}` once more after you have checked it.",
                path.display(),
                aside.display()
            );
            crate::commands::signer_guard::confirm(
                "Move it aside and allow claims again for every chain and prover of this home?",
                yes,
            )?;
            std::fs::rename(&path, &aside).with_context(|| {
                format!(
                    "move {} to {} (nothing was written)",
                    path.display(),
                    aside.display()
                )
            })?;
            save(&path, &LatchFile::default())?;
            println!(
                "Moved to {}; a clear record is written, and the next refresh records a new \
                 baseline. A key whose chain counts a slashed lock of it trips again then (no \
                 record of it here): run `{RESUME_COMMAND}` a second time once checked. Look at \
                 the old file before starting a miner of another chain or key of this home: its \
                 latch there is cleared too.",
                aside.display()
            );
            return Ok(());
        }
    };
    let tripped: Vec<(String, Trip)> = file
        .provers
        .iter()
        .filter_map(|(k, p)| p.tripped.clone().map(|t| (k.clone(), t)))
        .collect();
    let now = unix_now();
    // Penalties a budget still counts (at any share of the stake: this command does not read the
    // config), shown and no longer counted after the resume.
    let counted: Vec<(String, Budget)> = file
        .provers
        .iter()
        .map(|(k, p)| (k.clone(), p.budget(1.0, now)))
        .filter(|(_, b)| b.releases > 0)
        .collect();
    // The post-claim failure breaker's holds kept across restarts: cleared too (they may stand for
    // this host's own cards failing, after which an honest restart claimed nothing for an hour).
    let breakers: Vec<String> = file
        .provers
        .iter()
        .filter(|(_, p)| {
            !p.preclaim_misses.is_empty()
                || p.breaker.as_ref().is_some_and(|b| {
                    !b.programs.is_empty() || !b.submitters.is_empty() || !b.recent.is_empty()
                })
        })
        .map(|(k, _)| k.clone())
        .collect();
    for k in &breakers {
        println!(
            "{k}: post-claim failure holds (submitters, programs, the hour's hold, jobs that got \
             past the SP1 pre-claim checks) are kept"
        );
    }
    if !counted.is_empty() || !breakers.is_empty() {
        for (k, b) in &counted {
            println!(
                "{k}: release penalties of the last 24 h: {} HEMI over {} release(s) (the daily \
                 penalty budget, {BUDGET_KEY})",
                hemi(b.spent),
                b.releases
            );
        }
        if tripped.is_empty() {
            crate::commands::signer_guard::confirm(
                "Stop counting these toward the daily penalty budget, clear the holds, and allow \
                 new claims?",
                yes,
            )?;
        }
    }
    let lift_budgets = |file: &mut LatchFile| {
        for (k, _) in &counted {
            if let Some(p) = file.provers.get_mut(k) {
                p.clear_budget(now);
            }
        }
        for k in &breakers {
            if let Some(p) = file.provers.get_mut(k) {
                p.breaker = None;
                p.preclaim_misses.clear();
            }
        }
    };
    if tripped.is_empty() {
        lift_budgets(&mut file);
        // The block marks are forgotten all the same (a wrong one must not outlive a resume), and
        // the record written: a running miner whose file could not be used reads it again.
        for p in file.provers.values_mut() {
            p.forget_block();
        }
        save(&path, &file)?;
        println!(
            "No slash latch is tripped in {}: claims are allowed.",
            path.display()
        );
        if !counted.is_empty() {
            println!("The daily penalty budget counts again from now.");
        }
        return Ok(());
    }
    for (k, t) in &tripped {
        println!("{k}: {}", t.summary());
        for l in &t.later {
            println!("    later: {l}");
        }
    }
    println!(
        "\nClaims stopped because a lock of this prover was slashed or its stake fell unexplained. \
         The collateral cap ({}) bounds what ONE isolation costs, of the stake that is left: \
         every further one can take that share again. Check `zkminer status` (the stake now) and \
         why the lock was lost (the RPC link, the card) before resuming.",
        super::collateral::STAKE_FRACTION_KEY
    );
    crate::commands::signer_guard::confirm("Clear the latch and allow new claims?", yes)?;
    for (k, _) in &tripped {
        if let Some(p) = file.provers.get_mut(k) {
            p.clear();
        }
    }
    lift_budgets(&mut file);
    for p in file.provers.values_mut() {
        p.forget_block();
    }
    save(&path, &file)?;
    if !counted.is_empty() {
        println!("The daily penalty budget counts again from now.");
    }
    println!("Cleared. A running miner resumes claiming within seconds.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u128 = 1_000_000_000_000_000_000;

    fn reading(slashed: u64, total: u128, unstake: u128, block: u64) -> Observation {
        Observation {
            jobs_slashed: Some(slashed),
            total_staked: Some(total),
            unstake: Some(unstake),
            block: Some(block),
        }
    }

    #[test]
    fn the_first_reading_is_a_baseline_not_a_trip() {
        let mut l = ProverLatch::default();
        assert_eq!(l.observe(&reading(3, 1_000 * H, 0, 10), 100), None);
        assert!(l.tripped.is_none());
        assert_eq!(l.jobs_slashed_seen, Some(3));
        assert_eq!(l.total_staked_seen, Some(1_000 * H));
    }

    #[test]
    fn a_rise_in_jobs_slashed_trips() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 10), 100);
        let e = l.observe(&reading(1, 500 * H, 0, 11), 115).expect("a trip");
        assert_eq!(e.kind, "SLASHED");
        assert!(l.tripped.is_some());
        // Still tripped on the next quiet reading; only a clear lifts it.
        assert_eq!(l.observe(&reading(1, 500 * H, 0, 12), 130), None);
        assert!(l.tripped.is_some());
    }

    #[test]
    fn a_trip_survives_a_save_and_a_reload_and_a_clear_keeps_the_baseline() {
        let dir = std::env::temp_dir().join(format!("zkminer-latch-{}", std::process::id()));
        let path = dir.join(FILE_NAME);
        let k = key(743111, Address::repeat_byte(0x11));
        let mut l = ProverLatch::default();
        l.observe(&reading(0, u128::MAX - 7, 0, 10), 100);
        l.observe(&reading(2, u128::MAX - 7, 0, 11), 115);
        let mut file = LatchFile::default();
        file.provers.insert(k.clone(), l.clone());
        save(&path, &file).unwrap();
        let back = load(&path).unwrap();
        assert_eq!(back, file);
        let mut again = back.provers[&k].clone();
        assert!(again.tripped.is_some());
        assert!(again.clear().is_some());
        assert_eq!(again.jobs_slashed_seen, Some(2));
        assert_eq!(again.total_staked_seen, Some(u128::MAX - 7));
        // A missing file is an empty baseline; a corrupt one is an error (read as tripped).
        assert_eq!(
            load(&dir.join("absent.json")).unwrap(),
            LatchFile::default()
        );
        std::fs::write(&path, b"{not json").unwrap();
        assert!(load(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_withdrawal_is_not_a_stake_drop() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 400 * H, 10), 100);
        assert_eq!(l.observe(&reading(0, 600 * H, 0, 11), 115), None);
        assert!(l.tripped.is_none());
    }

    use zkminer_chain::stake_logs::{LockExit, StakeMoves};

    fn moves(reduced: u128, withdrawn: u128) -> StakeMoves {
        StakeMoves {
            reduced,
            withdrawn,
            slashes: Vec::new(),
        }
    }

    /// Review 7 LD-1: the refresh sees our release's fall before the release is noted. It is held,
    /// not tripped, and the chain's `StakeReduced{slashed: false}` of the same amount clears it.
    #[test]
    fn a_fall_seen_before_its_credit_is_held_and_the_chain_explains_it() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 10), 100);
        assert_eq!(l.observe(&reading(0, 995 * H, 0, 12), 115), None);
        assert!(l.tripped.is_none());
        let p = l.pending_fall.clone().expect("held");
        assert_eq!(l.pending_range(), Some((10, 12)));
        assert_eq!(p.left, Some(5 * H));
        // The credit lands only now, after the reading.
        l.note_own_penalty(Some(B256::repeat_byte(1)), 5 * H, 120, true);
        assert_eq!(l.apply_moves(&p, &moves(5 * H, 0), 125), None);
        assert!(l.pending_fall.is_none() && l.tripped.is_none());
        // The credit it covered is dropped: it must not absorb a later fall (VLA-2).
        assert!(l.own_penalties.is_empty());
    }

    #[test]
    fn a_slash_event_trips_even_without_jobs_slashed() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 10), 100);
        // jobsSlashed not read on this refresh.
        let obs = Observation {
            jobs_slashed: None,
            ..reading(0, 900 * H, 0, 11)
        };
        assert_eq!(l.observe(&obs, 115), None);
        let p = l.pending_fall.clone().unwrap();
        let m = StakeMoves {
            reduced: 0,
            withdrawn: 0,
            slashes: vec![(11, 100 * H)],
        };
        let e = l.apply_moves(&p, &m, 120).expect("a trip");
        assert_eq!(e.kind, "SLASHED");
        assert!(e.detail.contains("block 11"), "{}", e.detail);
        assert!(l.tripped.is_some() && l.pending_fall.is_none());
    }

    /// Events that come back and do not cover the fall: a few reads (a replica behind on logs),
    /// then the noted penalties decide, and what they leave trips STAKE-DROP.
    #[test]
    fn an_unexplained_stake_fall_trips_after_a_few_reads() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 10), 100);
        l.note_own_penalty(None, 5 * H, 105, true);
        l.observe(&reading(0, 895 * H, 0, 11), 115);
        let p = l.pending_fall.clone().unwrap();
        assert_eq!(l.apply_moves(&p, &moves(0, 0), 120), None);
        let p = l.pending_fall.clone().unwrap();
        assert_eq!(l.apply_moves(&p, &moves(0, 0), 135), None);
        let p = l.pending_fall.clone().unwrap();
        let e = l.apply_moves(&p, &moves(0, 0), 150).expect("a trip");
        assert_eq!(e.kind, "STAKE-DROP");
        assert!(e.detail.contains("105.00"), "{}", e.detail);
        assert!(e.detail.contains("100.00 HEMI unexplained"), "{}", e.detail);
        assert!(l.tripped.is_some() && l.pending_fall.is_none());
    }

    /// Events unreadable: nothing is decided before PENDING_FALL_LIMIT_SECS; then the noted
    /// penalties do. A fall they cover clears; one they do not, trips.
    #[test]
    fn unreadable_events_fall_back_to_the_noted_penalties_after_the_limit() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 10), 100);
        l.note_own_penalty(Some(B256::repeat_byte(1)), 10 * H, 105, false);
        l.observe(&reading(0, 990 * H, 0, 11), 115);
        assert_eq!(l.moves_unread(115 + PENDING_FALL_LIMIT_SECS - 1), None);
        assert!(l.pending_fall.is_some(), "still held, not tripped");
        assert_eq!(l.moves_unread(115 + PENDING_FALL_LIMIT_SECS), None);
        assert!(l.pending_fall.is_none() && l.tripped.is_none());
        assert!(l.own_penalties.is_empty(), "used up");
        // A fall no penalty covers trips at the limit.
        l.observe(&reading(0, 900 * H, 0, 12), 2_000);
        assert_eq!(l.moves_unread(2_000 + 60), None);
        let e = l
            .moves_unread(2_000 + PENDING_FALL_LIMIT_SECS)
            .expect("a trip");
        assert_eq!(e.kind, "STAKE-DROP");
        assert!(e.detail.contains("unreadable"), "{}", e.detail);
    }

    #[test]
    fn a_penalty_too_old_explains_nothing_and_rounding_is_tolerated() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 10), 100);
        l.note_own_penalty(None, 100 * H, 100, true);
        let later = 100 + OWN_PENALTY_WINDOW_SECS + 1;
        l.observe(&reading(0, 900 * H, 0, 11), later);
        assert!(l.moves_unread(later + PENDING_FALL_LIMIT_SECS).is_some());
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 10), 100);
        assert_eq!(l.observe(&reading(0, 1_000 * H - H / 2, 0, 11), 115), None);
        assert!(l.pending_fall.is_none());
    }

    /// EC-1 path 2: an abandon's release confirmed and persisted, then a restart more than an hour
    /// later. The hydration reading sees the fall; the chain's events explain it, so no trip.
    #[test]
    fn a_restart_long_after_an_abandon_is_explained_by_the_events() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 10), 100);
        l.note_own_penalty(Some(B256::repeat_byte(7)), 5 * H, 110, true);
        let restart = 100 + 5 * OWN_PENALTY_WINDOW_SECS;
        assert_eq!(l.observe(&reading(0, 995 * H, 0, 900), restart), None);
        let p = l.pending_fall.clone().unwrap();
        assert_eq!(l.pending_range(), Some((10, 900)));
        assert_eq!(l.apply_moves(&p, &moves(5 * H, 0), restart + 15), None);
        assert!(l.tripped.is_none() && l.pending_fall.is_none());
    }

    /// EC-1 path 5: `withdraw` then `unstake` while the miner was stopped. The pending unstake rose
    /// again, so the withdrawal arithmetic does not cover the fall; the `Withdrawn` event does.
    #[test]
    fn a_withdraw_then_request_while_stopped_is_explained_by_withdrawn() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 400 * H, 10), 100);
        assert_eq!(l.observe(&reading(0, 600 * H, 200 * H, 50), 5_000), None);
        let p = l.pending_fall.clone().expect("held");
        assert_eq!(p.left, Some(200 * H));
        assert_eq!(l.apply_moves(&p, &moves(0, 400 * H), 5_015), None);
        assert!(l.tripped.is_none() && l.pending_fall.is_none());
    }

    /// VLA-2: a credit left over after an explained fall is dropped and does not absorb a later,
    /// unrelated fall.
    #[test]
    fn a_leftover_credit_does_not_absorb_a_later_fall() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 10), 100);
        l.note_own_penalty(Some(B256::repeat_byte(1)), 50 * H, 101, true);
        l.observe(&reading(0, 995 * H, 0, 11), 115);
        let p = l.pending_fall.clone().unwrap();
        assert_eq!(l.apply_moves(&p, &moves(5 * H, 0), 120), None);
        assert!(l.own_penalties.is_empty());
        // A later fall with the events unreadable: nothing left to explain it.
        l.observe(&reading(0, 950 * H, 0, 12), 130);
        let e = l
            .moves_unread(130 + PENDING_FALL_LIMIT_SECS)
            .expect("a trip");
        assert_eq!(e.kind, "STAKE-DROP");
    }

    /// A second fall before the first is decided widens it; a read for the narrower range does not
    /// clear the wider one.
    #[test]
    fn a_second_fall_widens_the_pending_one() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 10), 100);
        l.observe(&reading(0, 995 * H, 0, 11), 115);
        let first = l.pending_fall.clone().unwrap();
        l.observe(&reading(0, 990 * H, 0, 12), 130);
        assert_eq!(l.pending_range(), Some((10, 12)));
        assert_eq!(l.pending_fall.as_ref().unwrap().left, Some(10 * H));
        assert_eq!(l.apply_moves(&first, &moves(5 * H, 0), 131), None);
        assert!(
            l.pending_fall.is_some(),
            "the wider fall waits for its own read"
        );
        let wide = l.pending_fall.clone().unwrap();
        assert_eq!(l.apply_moves(&wide, &moves(10 * H, 0), 145), None);
        assert!(l.pending_fall.is_none() && l.tripped.is_none());
    }

    /// A release whose fulfil landed first takes nothing: its noted penalty is withdrawn; a
    /// confirmed one is marked so.
    #[test]
    fn noted_penalties_are_keyed_by_job() {
        let mut l = ProverLatch::default();
        let a = B256::repeat_byte(1);
        let b = B256::repeat_byte(2);
        l.note_own_penalty(Some(a), 5 * H, 100, false);
        l.note_own_penalty(Some(b), 7 * H, 100, false);
        l.note_own_penalty(Some(a), 6 * H, 101, false);
        assert_eq!(l.own_penalties.len(), 2, "one per job");
        assert!(l.confirm_own_penalty(a, 110));
        l.withdraw_own_penalty(b);
        assert_eq!(l.own_penalties.len(), 1);
        assert_eq!(l.own_penalties[0].wei, Some(6 * H));
        assert_eq!(l.own_penalties[0].confirmed_at, Some(110));
        assert!(!l.confirm_own_penalty(b, 111));
    }

    /// H23: the history of a release this process sent shows the penalty noted before its send.
    #[test]
    fn the_history_reads_the_noted_penalty_by_job() {
        let mut l = ProverLatch::default();
        let a = B256::repeat_byte(1);
        assert_eq!(noted_penalty_in(&l, a), None);
        l.note_own_penalty(Some(a), 5 * H, 100, false);
        l.note_own_penalty(Some(B256::repeat_byte(2)), 7 * H, 100, false);
        assert_eq!(noted_penalty_in(&l, a), Some(5 * H));
        l.withdraw_own_penalty(a);
        assert_eq!(noted_penalty_in(&l, a), None);
    }

    /// LD-3: a lock that ended past its deadline is a release when the router says one of ours
    /// landed, a slash when it says slashed (whatever else), and unknown (a trip) otherwise.
    #[test]
    fn a_past_deadline_end_is_classified_from_the_lock_exits() {
        assert_eq!(
            past_end_of(&[LockExit::Released { penalty: 5 * H }]),
            PastEnd::Released { penalty: 5 * H }
        );
        assert_eq!(
            past_end_of(&[LockExit::GraceReleased]),
            PastEnd::Released { penalty: 0 }
        );
        assert_eq!(
            past_end_of(&[
                LockExit::Released { penalty: 5 * H },
                LockExit::Slashed { amount: 100 * H }
            ]),
            PastEnd::Slashed
        );
        assert_eq!(past_end_of(&[]), PastEnd::Unknown);
    }

    /// The stake commands move the baseline only from the reading before their own transaction,
    /// never over a trip or a pending fall.
    #[test]
    fn a_stake_command_rebaselines_only_from_its_own_before_reading() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 400 * H, 10), 100);
        // withdrawUnstaked then requestUnstake, each rebaselined.
        assert!(rebaseline(
            &mut l,
            (1_000 * H, 400 * H),
            (600 * H, 0),
            Some(20)
        ));
        assert!(rebaseline(
            &mut l,
            (600 * H, 0),
            (600 * H, 200 * H),
            Some(21)
        ));
        assert_eq!(l.block_seen, Some(21));
        assert_eq!(l.observe(&reading(0, 600 * H, 200 * H, 22), 200), None);
        assert!(l.pending_fall.is_none());
        // A baseline that moved since (a release the miner made after its last reading): left alone.
        assert!(!rebaseline(
            &mut l,
            (590 * H, 200 * H),
            (590 * H, 0),
            Some(30)
        ));
        // Tripped or pending: left alone.
        l.observe(&reading(0, 500 * H, 200 * H, 23), 210);
        assert!(l.pending_fall.is_some());
        assert!(!rebaseline(
            &mut l,
            (500 * H, 200 * H),
            (500 * H, 0),
            Some(31)
        ));
    }

    /// Files written before review 7 (no `pending_fall`, penalties without a job) load; a file with
    /// a pending fall round-trips.
    #[test]
    fn the_latch_file_loads_old_entries_and_round_trips_a_pending_fall() {
        let old = r#"{"provers":{"743111:0x1111111111111111111111111111111111111111":{
            "jobs_slashed_seen":0,"total_staked_seen":"1000","unstake_seen":"0","block_seen":10,
            "own_penalties":[{"at":5,"wei":"7"}],"tripped":null}}}"#;
        let f: LatchFile = serde_json::from_str(old).unwrap();
        let l = f.provers.values().next().unwrap();
        assert!(l.pending_fall.is_none());
        assert_eq!(l.own_penalties[0].job, None);
        assert_eq!(l.own_penalties[0].wei, Some(7));
        let mut l = l.clone();
        l.observe(&reading(0, 500, 0, 11), 100);
        assert!(l.pending_fall.is_none(), "inside the tolerance");
        l.observe(&reading(0, 0, 0, 12), 100);
        let mut l2 = ProverLatch::default();
        l2.observe(&reading(0, 1_000 * H, 0, 10), 100);
        l2.observe(&reading(0, 900 * H, 0, 11), 115);
        l2.note_own_penalty(Some(B256::repeat_byte(3)), 5 * H, 116, true);
        let mut file = LatchFile::default();
        file.provers.insert("k".into(), l2.clone());
        let text = serde_json::to_string(&file).unwrap();
        let back: LatchFile = serde_json::from_str(&text).unwrap();
        assert_eq!(back.provers["k"], l2);
        assert!(back.provers["k"].pending_fall.is_some());
    }

    #[test]
    fn an_older_block_is_not_read_as_a_fall_and_a_stake_rise_rebaselines() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 900 * H, 0, 20), 100);
        // A lagging replica at block 19 still shows the stake before a fall we already saw.
        assert_eq!(l.observe(&reading(0, 1_000 * H, 0, 19), 115), None);
        assert_eq!(l.total_staked_seen, Some(900 * H));
        // A stake added (`zkminer stake` between runs) is the new baseline.
        assert_eq!(l.observe(&reading(0, 1_400 * H, 0, 21), 130), None);
        assert_eq!(l.total_staked_seen, Some(1_400 * H));
    }

    /// A slash seen, tripped and cleared is not seen again because a lagging replica answered once
    /// from before it: the older `jobsSlashed` is not taken as the baseline.
    #[test]
    fn an_older_block_does_not_rewind_jobs_slashed_into_a_second_trip() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 20), 100);
        assert!(l.observe(&reading(1, 1_000 * H, 0, 21), 115).is_some());
        assert!(l.clear().is_some());
        assert_eq!(l.observe(&reading(0, 1_000 * H, 0, 20), 130), None);
        assert_eq!(l.jobs_slashed_seen, Some(1));
        assert_eq!(l.observe(&reading(1, 1_000 * H, 0, 22), 145), None);
        assert!(l.tripped.is_none());
    }

    #[test]
    fn a_lost_lock_trips_and_later_events_are_kept_beside_the_first() {
        let mut l = ProverLatch::default();
        let first = Event {
            kind: "SLASHED",
            detail: "lock 0xab ended past its deadline".into(),
        };
        l.trip(&first, 100);
        l.trip(
            &Event {
                kind: "STAKE-DROP",
                detail: "x".into(),
            },
            200,
        );
        let t = l.tripped.clone().unwrap();
        assert_eq!(t.reason, first.detail);
        assert_eq!(t.later, vec!["STAKE-DROP: x".to_string()]);
        assert!(t.summary().contains("(+1 later)"));
    }

    #[test]
    fn a_trip_holds_across_a_restart_until_resume_claims_clears_it() {
        let dir = std::env::temp_dir().join(format!("zkminer-latch-live-{}", std::process::id()));
        let p = dir.join(FILE_NAME);
        let k = key(743111, Address::repeat_byte(0x22));
        let mut live = Live::open(p.clone(), k.clone(), true);
        assert!(live.latch.tripped.is_none());
        live.observe(&reading(0, 1_000 * H, 0, 10));
        live.trip_now(&lock_lost(
            B256::repeat_byte(0xab),
            "ended past its deadline",
        ));
        assert!(live.latch.tripped.is_some());
        // A restart reads it back tripped.
        let mut again = Live::open(p.clone(), k.clone(), true);
        assert!(again.latch.tripped.is_some());
        assert_eq!(again.latch.total_staked_seen, Some(1_000 * H));
        // `zkminer resume-claims` in another terminal: the running miner sees it, baseline kept.
        let mut f = load(&p).unwrap();
        f.provers.get_mut(&k).unwrap().clear();
        std::thread::sleep(Duration::from_millis(20));
        save(&p, &f).unwrap();
        again.reload_if_changed(true);
        assert!(again.latch.tripped.is_none());
        assert_eq!(again.latch.total_staked_seen, Some(1_000 * H));
        // A watch-only run never writes the file.
        let mut watch = Live::open(p.clone(), k.clone(), false);
        watch.trip_now(&lock_lost(B256::repeat_byte(0xcd), "x"));
        assert!(load(&p).unwrap().provers[&k].tripped.is_none());
        // An unreadable file is a tripped latch.
        std::fs::write(&p, b"garbage").unwrap();
        assert!(Live::open(p.clone(), k.clone(), true)
            .latch
            .tripped
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A requester's day (two fresh programs x two addresses an hour, each forced release 5% of a
    /// lock of half a 1,000 HEMI stake): nothing bounded it; at a budget of a tenth claims wait from
    /// the fourth release, before a tenth of the stake is gone, and resume when the first ages out.
    #[test]
    fn forced_releases_stop_claims_at_the_daily_budget_and_lift_when_they_age_out() {
        let mut l = ProverLatch {
            total_staked_seen: Some(1_000 * H),
            ..ProverLatch::default()
        };
        let t0 = 1_700_000_000;
        let mut held_at = None;
        for i in 0..96u64 {
            let at = t0 + i * 900;
            let first = l.note_penalised(Some(B256::with_last_byte(i as u8)), Some(25 * H), at);
            assert_eq!(first, i == 0, "only the first of a day is the first");
            if held_at.is_none() && l.budget(0.1, at).held {
                held_at = Some(i);
            }
        }
        assert_eq!(
            held_at,
            Some(3),
            "held at the fourth release (100 HEMI = 10%)"
        );
        let mut l = ProverLatch {
            total_staked_seen: Some(1_000 * H),
            ..ProverLatch::default()
        };
        for i in 0..4u64 {
            l.note_penalised(
                Some(B256::with_last_byte(i as u8)),
                Some(25 * H),
                t0 + i * 900,
            );
        }
        let b = l.budget(0.1, t0 + 3_600);
        assert!(b.held);
        assert_eq!((b.spent, b.releases, b.budget), (100 * H, 4, Some(100 * H)));
        assert_eq!(b.lifts_at, Some(t0 + BUDGET_WINDOW_SECS));
        assert!(l.budget(0.1, t0 + BUDGET_WINDOW_SECS - 1).held);
        assert!(!l.budget(0.1, t0 + BUDGET_WINDOW_SECS).held);
        // A day later the next release is a day's first again.
        assert!(l.note_penalised(
            Some(B256::repeat_byte(0xee)),
            Some(H),
            t0 + 3 * BUDGET_WINDOW_SECS
        ));
    }

    /// An unread penalty counts as 2.5% of the stake; with no stake read yet any release holds; a
    /// job counts once; a release whose fulfil landed first counts nothing; 0 holds at the first
    /// release and 1 at the whole stake; `resume-claims` stops counting what came before it.
    #[test]
    fn the_budget_counts_unread_penalties_each_job_once_and_resume_claims_lifts_it() {
        let t = 1_700_000_000;
        let job = B256::repeat_byte(0x01);
        let mut l = ProverLatch::default();
        l.note_penalised(Some(job), None, t);
        assert!(l.budget(0.1, t).held, "no stake read: fail closed");
        l.total_staked_seen = Some(1_000 * H);
        // Unread: nothing while the chain's events are read for it, 2.5% of the stake after.
        assert_eq!(l.budget(0.1, t).spent, 0);
        assert_eq!(l.budget(0.1, t + UNREAD_SETTLE_SECS).spent, 25 * H);
        assert!(!l.budget(0.1, t).held);
        // The penalty read later replaces the guess, and does not count twice.
        assert!(!l.note_penalised(Some(job), Some(5 * H), t + 1));
        let b = l.budget(0.1, t + 1);
        assert_eq!((b.spent, b.releases), (5 * H, 1));
        assert!(
            l.budget(0.0, t + 1).held,
            "0: the first penalised release holds"
        );
        assert!(!l.budget(1.0, t + 1).held);
        l.withdraw_penalised(job);
        assert_eq!(l.budget(0.0, t + 1).releases, 0);
        // A grace release (penalty 0) costs nothing.
        assert!(!l.note_penalised(Some(B256::repeat_byte(2)), Some(0), t + 2));
        assert!(l.released.is_empty());
        for i in 0..5u8 {
            l.note_penalised(Some(B256::repeat_byte(10 + i)), Some(25 * H), t + 10);
        }
        assert!(l.budget(0.1, t + 10).held);
        l.clear_budget(t + 10);
        assert!(!l.budget(0.1, t + 10).held);
        assert_eq!(l.budget(0.1, t + 10).releases, 0);
        l.note_penalised(Some(B256::repeat_byte(30)), Some(25 * H), t + 11);
        assert_eq!(
            l.budget(0.1, t + 11).releases,
            1,
            "releases after the resume count"
        );
    }

    /// The default daily budget is 5% of the stake, never under three floor releases, and grows
    /// with the payouts of the last 7 days up to its cap; once a release is counted, what the locks
    /// still held would cost counts too.
    #[test]
    fn the_daily_budget_has_a_floor_a_capped_payout_term_and_counts_locks_held() {
        assert_eq!(DEFAULT_BUDGET_FRACTION, 0.05);
        let policy = |avg: u128, in_flight: u128| BudgetPolicy {
            daily_fraction: 0.05,
            revenue_share: 0.25,
            daily_cap_fraction: 0.15,
            weekly_fraction: 0.1,
            weekly_cap_fraction: 0.3,
            floor_penalty: 5 * H,
            avg_daily_payout: avg,
            in_flight_penalty: in_flight,
        };
        // 200 HEMI stake: 5% is 10 HEMI, under three floor releases (15 HEMI).
        assert_eq!(policy(0, 0).daily_budget(200 * H), 15 * H);
        // 3,000 HEMI a day of payouts: a quarter is 750, capped at 15% of the stake.
        assert_eq!(policy(3_000 * H, 0).daily_budget(200 * H), 30 * H);
        assert_eq!(policy(100 * H, 0).daily_budget(1_000 * H), 50 * H);
        // The weekly: 10%, at least six floor releases, payouts capped at 30%.
        assert_eq!(policy(0, 0).weekly_budget(200 * H), 30 * H);
        assert_eq!(policy(3_000 * H, 0).weekly_budget(200 * H), 60 * H);
        let t = 1_700_000_000;
        let mut l = ProverLatch {
            total_staked_seen: Some(1_000 * H),
            ..ProverLatch::default()
        };
        // Nothing counted: locks held alone never hold claims.
        assert!(!l.budget_with(&policy(0, 500 * H), t).held);
        l.note_penalised(Some(B256::repeat_byte(1)), Some(10 * H), t);
        assert!(!l.budget_with(&policy(0, 0), t).held);
        // 10 HEMI spent and 40 HEMI the locks held would cost: at the 50 HEMI budget.
        assert!(l.budget_with(&policy(0, 40 * H), t).held);
        assert!(!l.budget_with(&policy(0, 39 * H), t).held);
    }

    /// The weekly budget counts 7 days of releases, strangers' jobs left out, and is cleared by
    /// `resume-claims`; a release older than a day still counts there, not in the daily one.
    #[test]
    fn the_weekly_budget_counts_a_week_and_leaves_strangers_jobs_out() {
        let policy = BudgetPolicy {
            weekly_fraction: 0.1,
            ..BudgetPolicy::fraction_only(0.05)
        };
        let day = 86_400u64;
        let t = 1_700_000_000;
        let mut l = ProverLatch {
            total_staked_seen: Some(1_000 * H),
            ..ProverLatch::default()
        };
        let stranger = B256::repeat_byte(0x5a);
        for d in 0..4u64 {
            l.note_penalised(
                Some(B256::with_last_byte(d as u8)),
                Some(25 * H),
                t + d * day,
            );
        }
        l.note_penalised(Some(stranger), Some(500 * H), t + 4 * day);
        let none = |_: B256| false;
        let strangers = |j: B256| j == stranger;
        // Four payers' releases of 25: 100 HEMI, the weekly 10%; the stranger's is left out.
        let w = l.weekly(&policy, &strangers, t + 4 * day + 1);
        assert_eq!((w.spent, w.releases), (100 * H, 4));
        assert!(w.held);
        assert!(l.weekly(&policy, &none, t + 4 * day + 1).spent > 100 * H);
        // Kept for the week: the daily budget counts only the last day.
        assert_eq!(l.budget(0.05, t + 4 * day + 1).releases, 1);
        // A week on, the first has aged out.
        assert!(!l.weekly(&policy, &strangers, t + 7 * day + 1).held);
        l.clear_budget(t + 4 * day + 2);
        assert!(!l.weekly(&policy, &strangers, t + 4 * day + 3).held);
        // A first release of a day is a first though earlier ones are kept.
        assert!(l.note_penalised(Some(B256::repeat_byte(0x77)), Some(H), t + 9 * day));
    }

    /// One stranger's job past the checks pauses strangers' jobs for 7 days; two jobs within 7 days
    /// pause every job until `resume-claims`; a miss of another build (a fixed check) counts for
    /// nothing.
    #[test]
    fn the_preclaim_miss_breaker_pauses_strangers_then_everyone() {
        let day = 86_400u64;
        let t = 1_700_000_000;
        let miss = |at, stranger: bool, build: &str| PreclaimMiss {
            at,
            stranger,
            build: build.into(),
            job: None,
            unknown: Unknown::new(),
        };
        let mut l = ProverLatch::default();
        assert_eq!(l.preclaim_breaker("b1", t), PreclaimBreaker::default());
        l.note_preclaim_miss(miss(t, true, "b1"));
        let b = l.preclaim_breaker("b1", t + 1);
        assert!(b.strangers && !b.all);
        assert!(
            !l.preclaim_breaker("b1", t + 7 * day).strangers,
            "7 days on"
        );
        assert_eq!(l.preclaim_breaker("b2", t + 1), PreclaimBreaker::default());
        l.note_preclaim_miss(miss(t + 3 * day, false, "b1"));
        assert!(
            l.preclaim_breaker("b1", t + 30 * day).all,
            "until resume-claims"
        );
        // A payer's miss alone pauses nothing; two far apart pause nothing for good.
        let mut far = ProverLatch::default();
        far.note_preclaim_miss(miss(t, false, "b1"));
        assert_eq!(
            far.preclaim_breaker("b1", t + 1),
            PreclaimBreaker::default()
        );
        far.note_preclaim_miss(miss(t + 8 * day, false, "b1"));
        assert!(!far.preclaim_breaker("b1", t + 8 * day).all);
        // Kept in the file.
        let round: ProverLatch = serde_json::from_str(&serde_json::to_string(&l).unwrap()).unwrap();
        assert_eq!(round.preclaim_misses, l.preclaim_misses);
    }

    /// The budget reached on `penalty_budget_days_before_stop` days in a row stops claiming for good
    /// (a latch trip, until `resume-claims`); a day off resets the count; 0 never stops.
    #[test]
    fn the_budget_reached_days_in_a_row_stops_claiming_until_resume() {
        let day = 86_400u64;
        let t = 1_700_000_000 / day * day;
        let mut l = ProverLatch::default();
        assert!(!l.note_budget_day(t, 3));
        assert!(!l.note_budget_day(t + 100, 3), "the same day counts once");
        assert!(!l.note_budget_day(t + day, 3));
        assert!(l.note_budget_day(t + 2 * day, 3));
        let mut gap = ProverLatch::default();
        for d in [0, 1, 3, 4] {
            assert!(!gap.note_budget_day(t + d * day, 3), "day {d}");
        }
        assert!(!ProverLatch::default().note_budget_day(t, 0));
        assert_eq!(event_of(&format!("{BUDGET_STOP}: x")).kind, BUDGET_STOP);
    }

    /// The record is bounded: beyond its size the oldest are counted together, nothing lost; one
    /// stamped ahead of the clock counts for one window from now.
    #[test]
    fn the_budget_record_is_bounded_without_losing_penalties() {
        let t = 1_700_000_000;
        let mut l = ProverLatch {
            total_staked_seen: Some(1_000_000 * H),
            ..ProverLatch::default()
        };
        let n = RELEASED_KEPT as u64 + 50;
        for i in 0..n {
            l.note_penalised(None, Some(H), t + i);
        }
        assert_eq!(l.released.len(), RELEASED_KEPT);
        assert_eq!(l.budget(0.1, t + n).spent, u128::from(n) * H);
        let mut l = ProverLatch::default();
        l.note_penalised(
            Some(B256::repeat_byte(1)),
            Some(H),
            t + 10 * BUDGET_WINDOW_SECS,
        );
        l.note_penalised(Some(B256::repeat_byte(2)), Some(H), t);
        assert_eq!(l.released.len(), 2);
        assert!(l.released.iter().all(|p| p.at == t));
    }

    /// The budget and the breaker's marks survive a restart (the file), and a running miner pages
    /// the first release and the budget.
    #[test]
    fn the_budget_and_the_breaker_marks_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("zkminer-latch-budget-{}", std::process::id()));
        let p = dir.join(FILE_NAME);
        let k = key(743111, Address::repeat_byte(0x33));
        let mut live = Live::open(p.clone(), k.clone(), true);
        live.observe(&reading(0, 1_000 * H, 0, 10));
        for i in 0..4u8 {
            live.note_penalised(Some(B256::repeat_byte(i)), Some(25 * H));
        }
        assert!(live.budget_now().held);
        assert!(live.budget_paged.is_some(), "the budget was paged");
        live.update(|l, _| {
            l.breaker = Some(BreakerRecord {
                submitters: vec![SubmitterMark {
                    submitter: Address::repeat_byte(0x44),
                    strikes: 2,
                    until: unix_now() + 7_200,
                }],
                ..BreakerRecord::default()
            })
        });
        live.update(|l, now| {
            l.note_preclaim_miss(PreclaimMiss {
                at: now,
                stranger: false,
                build: "b".into(),
                job: None,
                unknown: Unknown::new(),
            })
        });
        let again = Live::open(p.clone(), k.clone(), true);
        assert!(again.budget_now().held);
        assert_eq!(again.latch.breaker.as_ref().unwrap().submitters.len(), 1);
        assert_eq!(again.latch.preclaim_misses.len(), 1);
        // `resume-claims` lifts it, and clears the pre-claim misses.
        resume_at(&p, true).unwrap();
        let again = Live::open(p.clone(), k.clone(), true);
        assert!(!again.budget_now().held);
        assert!(again.latch.preclaim_misses.is_empty());
        assert_eq!(
            again.latch.released.len(),
            4,
            "kept for the day's first-release page"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The budget holds through the same gates as the latch (`hold_reason`, `hold_short`), so
    /// nothing that drives a held lock sees it; every penalised release is counted where it is
    /// confirmed or found.
    #[test]
    fn the_budget_holds_new_claims_through_the_latch_gates_and_counts_every_release() {
        let src = include_str!("slash_latch.rs");
        let short = &src[src.find("pub(crate) fn hold_short()").unwrap()..];
        assert!(short[..short.find("\n}\n").unwrap()].contains("budget_holds().is_some()"));
        let reason = &src[src.find("pub(crate) fn hold_reason()").unwrap()..];
        assert!(reason[..reason.find("\n}\n").unwrap()].contains("budget_holds()"));
        let own = &src[src.find("pub(crate) fn note_own_release(").unwrap()..];
        assert!(own[..own.find("\n}\n").unwrap()].contains("live.note_penalised("));
        let past = &src[src
            .find("pub(crate) async fn classify_past_deadline(")
            .unwrap()..];
        assert!(past[..past.find("\n}\n").unwrap()].contains("note_release_found("));
        let run = include_str!("../run.rs");
        let end = &run[run.find("\nfn lock_end(").unwrap()..];
        assert!(end[..end.find("\n}\n").unwrap()].contains("slash_latch::note_release_found("));
        assert!(run.contains(
            "slash_latch::set_budget_fraction(config.prover.daily_penalty_budget_fraction);"
        ));
    }

    /// Another miner seen on the key trips the latch as SECOND-SENDER: persisted, paged under its
    /// own code, held with its own reason, cleared by `resume-claims` like a slash.
    #[test]
    fn a_second_miner_on_the_key_trips_the_latch_under_its_own_code() {
        let dir = std::env::temp_dir().join(format!("zkminer-latch-second-{}", std::process::id()));
        let p = dir.join(FILE_NAME);
        let k = key(743111, Address::repeat_byte(0x55));
        let mut live = Live::open(p.clone(), k.clone(), true);
        live.trip_now(&Event {
            kind: SECOND_SENDER,
            detail: "lock 0x12 was claimed while this miner ran".into(),
        });
        let t = Live::open(p.clone(), k.clone(), true)
            .latch
            .tripped
            .unwrap();
        assert_eq!(t.kind, SECOND_SENDER);
        assert_eq!(page_kind(&t), SECOND_SENDER);
        assert_eq!(event_of(&format!("{SECOND_SENDER}: x")).kind, SECOND_SENDER);
        assert!(SECOND_SENDER_SHORT.contains(RESUME_COMMAND));
        assert_eq!(crate::logging::event_id(SECOND_SENDER), 146);
        resume_at(&p, true).unwrap();
        assert!(Live::open(p.clone(), k, true).latch.tripped.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The latch holds every way to a NEW lock (the brain's pass, the per-job last-moment checks,
    /// witness claims) and nothing that drives a held one (fulfil, release, recovery, shutdown).
    #[test]
    fn the_latch_holds_new_claims_and_never_held_locks() {
        let run = include_str!("../run.rs");
        let held_for = &run[run.find("fn claims_held_for(").unwrap()..];
        let held_for = &held_for[..held_for.find("\n}\n").unwrap()];
        assert!(held_for.contains("slash_latch::hold_short().is_some()"));
        let brain = run
            .find("if let Some(why) = slash_latch::hold_reason() {")
            .unwrap();
        let jam = run.find("if client.signer_is_jammed() {").unwrap();
        assert!(jam < brain);
        let witness = include_str!("witness/runtime.rs");
        assert_eq!(
            witness
                .matches("if let Some(why) = run::slash_latch::hold_short() {")
                .count(),
            2
        );
        let release = &run[run
            .find("\nasync fn release_and_clean_with_nonce(")
            .unwrap()..];
        let release = &release[..release.find("\n}\n").unwrap()];
        assert!(
            !release.contains("slash_latch::tripped")
                && !release.contains("hold_reason")
                && !release.contains("hold_short")
        );
        assert_eq!(
            run.matches("slash_latch::tripped()").count(),
            1,
            "the badge"
        );
        assert_eq!(
            run.matches("slash_latch::hold_short()").count(),
            1,
            "the gate"
        );
    }

    /// Review 7 LD-1 path 3, LD-3: both entry points load the latch and keep it current, and every
    /// site that sees a lock end past its deadline asks the one classifier.
    #[test]
    fn both_entry_points_keep_the_latch_and_past_deadline_ends_are_classified() {
        let run = include_str!("../run.rs");
        let refused = include_str!("refused.rs");
        let hold = &refused[refused.find("async fn hold_and_release(").unwrap()..];
        for src in [run, hold] {
            assert!(src.contains("slash_latch::init("));
            assert!(src.contains("slash_latch::observe("));
            assert!(src.contains("slash_latch::explain_pending("));
        }
        assert_eq!(
            run.matches("slash_latch::note_lock_lost(").count(),
            2,
            "the classifier's trip and slash_own_expired_lock's"
        );
        assert_eq!(run.matches("past_deadline_end(").count(), 4, "fn + 3 sites");
    }

    #[test]
    fn the_page_names_the_kind_and_the_way_out() {
        // The page is a `tracing::error!` whose text starts `PAGE: <kind>`, so it reaches the log
        // file, journald, stderr and the dashboard (`PageToDashboard`).
        let src = include_str!("slash_latch.rs");
        assert!(src.contains(
            "\"PAGE: {} — {}; not claiming new work until `{RESUME_COMMAND}`; held locks are still driven\""
        ));
        assert_eq!(RESUME_COMMAND, "zkminer resume-claims");
        assert!(HOLD_SHORT.contains(RESUME_COMMAND));
    }

    /// A file of two provers: `1:a` tripped, `2:b` with a baseline.
    fn two_provers() -> (LatchFile, String, String) {
        let (a, b) = (
            key(1, Address::repeat_byte(0xaa)),
            key(2, Address::repeat_byte(0xbb)),
        );
        let mut tripped = ProverLatch::default();
        tripped.observe(&reading(0, 1_000 * H, 0, 10), 100);
        tripped.trip(
            &lock_lost(B256::repeat_byte(1), "ended past its deadline"),
            110,
        );
        let mut clear = ProverLatch::default();
        clear.observe(&reading(0, 500 * H, 0, 10), 100);
        let mut file = LatchFile::default();
        file.provers.insert(a.clone(), tripped);
        file.provers.insert(b.clone(), clear);
        (file, a, b)
    }

    /// W6-XS-1: a file that cannot be read is never written over by a run, which holds its own
    /// latch tripped in memory (another chain's or prover's tripped latch in it survives); once it
    /// reads again its record is used, with what the run saw meanwhile; `resume-claims` moves an
    /// unusable file aside before writing a clear one.
    #[test]
    fn a_latch_file_that_cannot_be_read_is_never_written_over() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(FILE_NAME);
        let (file, a, b) = two_provers();
        save(&p, &file).unwrap();
        let good = std::fs::read(&p).unwrap();
        let mut damaged = good.clone();
        damaged.truncate(good.len() / 2);
        std::fs::write(&p, &damaged).unwrap();

        let mut live = Live::open(p.clone(), b.clone(), true);
        let t = live.latch.tripped.clone().expect("tripped");
        assert!(
            t.reason.contains("every chain and prover") && t.reason.contains(RESUME_COMMAND),
            "{}",
            t.reason
        );
        // Every writer of the run: the first reading, a trip, a noted penalty.
        live.observe(&reading(0, 500 * H, 0, 11));
        live.trip_now(&lock_lost(B256::repeat_byte(2), "x"));
        live.update(|l, now| l.note_own_penalty(Some(B256::repeat_byte(3)), 5 * H, now, false));
        assert_eq!(std::fs::read(&p).unwrap(), damaged, "never written over");

        // Readable again (a program that held it let go): its record is used, the other entry is
        // kept, and this run's own trip and penalty are added.
        std::fs::write(&p, &good).unwrap();
        live.reload_if_changed(true);
        let back = load(&p).unwrap();
        assert!(
            back.provers[&a].tripped.is_some(),
            "the other tripped latch survives"
        );
        let ours = &back.provers[&b];
        assert!(ours
            .tripped
            .as_ref()
            .unwrap()
            .reason
            .contains("lock 0x0202"));
        assert_eq!(ours.own_penalties.len(), 1);
        assert_eq!(ours.total_staked_seen, Some(500 * H), "the file's baseline");

        // `resume-claims` on an unusable file: moved aside as it is, a clear one written.
        std::fs::write(&p, &damaged).unwrap();
        resume_at(&p, true).unwrap();
        assert_eq!(load(&p).unwrap(), LatchFile::default());
        let aside: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".unusable-"))
            .collect();
        assert_eq!(aside.len(), 1);
        assert_eq!(std::fs::read(aside[0].path()).unwrap(), damaged);
    }

    /// A file a newer build wrote (a later format, whatever its shape) is refused like an unreadable
    /// one: tripped and never written; fields this build does not know are written back as read; a
    /// file with no format is format 1.
    #[test]
    fn a_newer_latch_format_is_refused_and_unknown_fields_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(FILE_NAME);
        let text = r#"{"budget":{"x":1},"provers":{"k":{"jobs_slashed_seen":1,"future":[1,2],
            "tripped":{"at_unix":5,"kind":"SLASHED","reason":"r","why":"w"},
            "own_penalties":[{"at":1,"wei":"7","more":true}],
            "pending_fall":{"left":"9","extra":null}}}}"#;
        std::fs::write(&p, text).unwrap();
        let f = load(&p).unwrap();
        assert_eq!(f.format_version, 1);
        save(&p, &f).unwrap();
        let back: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(back["format_version"], 1);
        assert_eq!(back["budget"]["x"], 1);
        let k = &back["provers"]["k"];
        assert_eq!(k["future"], serde_json::json!([1, 2]));
        assert_eq!(k["tripped"]["why"], "w");
        assert_eq!(k["own_penalties"][0]["more"], true);
        assert!(k["pending_fall"].as_object().unwrap().contains_key("extra"));

        for newer in [
            r#"{"format_version":2,"provers":{}}"#,
            r#"{"format_version":2,"provers":[]}"#,
        ] {
            std::fs::write(&p, newer).unwrap();
            let e = load(&p).unwrap_err();
            assert!(
                matches!(e.downcast_ref::<NewerFormat>(), Some(NewerFormat(2))),
                "{e:#}"
            );
            let mut live = Live::open(p.clone(), "k".into(), true);
            assert!(live.latch.tripped.is_some());
            live.observe(&reading(0, H, 0, 1));
            live.trip_now(&lock_lost(B256::repeat_byte(2), "x"));
            assert_eq!(std::fs::read_to_string(&p).unwrap(), newer, "never written");
        }
        std::fs::write(&p, r#"{"format_version":"two"}"#).unwrap();
        assert!(load(&p).is_err());
    }

    /// W7-PS-2: a prover with no record in this home (no file, or none for it in the file) trips at
    /// its first reading when the chain already counts a slashed lock of it, and the trip is
    /// written; a count of 0, a record kept here, or a watch-only run does not.
    #[test]
    fn a_prover_with_no_record_here_and_slashes_on_chain_trips() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(FILE_NAME);
        let (file, a, b) = two_provers();
        let other = key(3, Address::repeat_byte(0xcc));

        // No file at all.
        let mut live = Live::open(p.clone(), other.clone(), true);
        assert!(live.latch.tripped.is_none());
        live.observe(&reading(3, 1_000 * H, 0, 10));
        let t = live.latch.tripped.clone().expect("tripped");
        assert!(t.reason.contains("no slash-latch record") && t.reason.contains('3'));
        assert!(
            load(&p).unwrap().provers[&other].tripped.is_some(),
            "written"
        );

        // A file without this prover: the same; with it (a baseline of 1), no trip.
        save(&p, &file).unwrap();
        let fresh = key(4, Address::repeat_byte(0xdd));
        let mut live = Live::open(p.clone(), fresh.clone(), true);
        live.observe(&reading(1, H, 0, 10));
        assert!(live.latch.tripped.is_some());
        assert!(
            load(&p).unwrap().provers[&a].tripped.is_some(),
            "the others kept"
        );
        let mut file = file;
        file.provers.get_mut(&b).unwrap().jobs_slashed_seen = Some(1);
        save(&p, &file).unwrap();
        let mut live = Live::open(p.clone(), b.clone(), true);
        live.observe(&reading(1, 500 * H, 0, 11));
        assert!(live.latch.tripped.is_none());

        // Never slashed: no trip; a watch-only run only looks.
        let mut live = Live::open(p.clone(), key(5, Address::ZERO), true);
        live.observe(&reading(0, H, 0, 10));
        assert!(live.latch.tripped.is_none());
        let mut watch = Live::open(p.clone(), key(6, Address::ZERO), false);
        watch.observe(&reading(9, H, 0, 10));
        assert!(watch.latch.tripped.is_none());
    }

    /// W7-PR-1: one answer from far ahead is never written as the mark and blinds nothing: the
    /// honest readings after it are judged.
    #[test]
    fn one_answer_from_far_ahead_blinds_nothing() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 7_500_000), 100);
        l.observe(&reading(0, 1_000 * H, 0, 7_500_001), 115);
        assert_eq!(
            l.block_seen,
            Some(7_500_000),
            "confirmed by the reading after it"
        );
        assert_eq!(
            l.observe(&reading(0, 1_000 * H, 0, 10u64.pow(12)), 130),
            None
        );
        assert_eq!(l.block_seen, Some(7_500_001), "the far one is not");
        let e = l
            .observe(&reading(1, 900 * H, 0, 7_500_002), 145)
            .expect("a slash");
        assert_eq!(e.kind, "SLASHED");
        assert!(l.pending_fall.is_some(), "and the fall is held");
        assert!(l.marks.moved_down.is_none(), "nothing to page");
        // A replica a few blocks behind is still skipped.
        assert_eq!(l.observe(&reading(0, 2_000 * H, 0, 7_499_990), 160), None);
        assert_eq!(
            (l.jobs_slashed_seen, l.total_staked_seen),
            (Some(1), Some(900 * H))
        );
    }

    /// W7-PR-1, review F1: a mark far ahead of the chain (written by a build before the
    /// confirmation, or a reset test chain) moves down only once readings have stayed far below it
    /// for ten minutes and four readings, and says so; the reading that moves it is not judged (it
    /// lowers no count and takes no stake), the ones after it are.
    #[test]
    fn a_mark_far_ahead_of_the_chain_moves_down_once_readings_stay_below_it() {
        let mut l = ProverLatch {
            jobs_slashed_seen: Some(1),
            total_staked_seen: Some(1_000 * H),
            unstake_seen: Some(0),
            block_seen: Some(10u64.pow(12)),
            ..ProverLatch::default()
        };
        for (i, at) in [100, 300, 500, 650].into_iter().enumerate() {
            assert_eq!(
                l.observe(&reading(0, 900 * H, 0, 7_500_000 + i as u64), at),
                None
            );
            assert!(l.marks.moved_down.is_none(), "not yet at {at}");
        }
        assert_eq!(l.observe(&reading(0, 900 * H, 0, 7_500_010), 700), None);
        let msg = l.marks.moved_down.take().expect("said");
        assert!(msg.contains("7500010") && msg.contains("rpc_url"), "{msg}");
        assert_eq!(
            (
                l.jobs_slashed_seen,
                l.total_staked_seen,
                l.pending_fall.is_none()
            ),
            (Some(1), Some(1_000 * H), true),
            "the reading that moved it is not judged"
        );
        // The next one is placed and judged: a slash trips.
        let e = l
            .observe(&reading(2, 1_000 * H, 0, 7_500_011), 715)
            .expect("a slash");
        assert_eq!(e.kind, "SLASHED");
        assert_eq!(l.block_seen, Some(7_500_010));
    }

    /// Review F1: a pool with one backend a day behind, serving readings between current ones,
    /// never moves the mark and trips on nothing: neither a stake topped up since nor a slash
    /// already resumed is seen again.
    #[test]
    fn a_backend_a_day_behind_in_a_pool_trips_nothing() {
        let mut l = ProverLatch::default();
        l.observe(&reading(1, 1_100 * H, 0, 10_000_000), 100);
        l.observe(&reading(1, 1_100 * H, 0, 10_000_001), 115);
        let mut at = 130;
        for _ in 0..40 {
            for obs in [
                reading(0, 1_000 * H, 0, 9_990_000),
                reading(0, 1_000 * H, 0, 9_990_001),
                reading(1, 1_100 * H, 0, 10_000_010),
            ] {
                assert_eq!(l.observe(&obs, at), None);
                at += 15;
            }
        }
        assert!(l.tripped.is_none() && l.pending_fall.is_none());
        assert!(l.marks.moved_down.is_none());
        assert_eq!(l.jobs_slashed_seen, Some(1));
    }

    /// W7-PR-1: one answer just under the lag window ahead holds readings back only until the node
    /// is asked for its block: one it does not have is forgotten (the readings after it are judged);
    /// one it has is confirmed.
    #[test]
    fn a_block_the_node_does_not_have_is_forgotten() {
        let mut l = ProverLatch::default();
        l.observe(&reading(0, 1_000 * H, 0, 1_000), 100);
        l.observe(&reading(0, 1_000 * H, 0, 1_001), 115);
        assert_eq!(l.observe(&reading(0, 1_000 * H, 0, 8_000), 130), None);
        assert_eq!(l.newest_holding_back(), None, "nothing held back yet");
        assert_eq!(l.observe(&reading(1, 1_000 * H, 0, 1_002), 145), None);
        assert_eq!(l.newest_holding_back(), Some(8_000));
        l.newest_checked(8_000, false);
        assert_eq!(l.newest_holding_back(), None);
        let e = l
            .observe(&reading(1, 1_000 * H, 0, 1_003), 160)
            .expect("judged again");
        assert_eq!(e.kind, "SLASHED");
        // A block the node has: confirmed, and a reading below it is a replica behind.
        l.observe(&reading(1, 1_000 * H, 0, 1_010), 175);
        l.observe(&reading(1, 1_000 * H, 0, 1_005), 190);
        assert_eq!(l.newest_holding_back(), Some(1_010));
        l.newest_checked(1_010, true);
        assert_eq!(l.block_seen, Some(1_010));
        assert_eq!(l.observe(&reading(0, 2_000 * H, 0, 1_006), 205), None);
        assert_eq!(l.jobs_slashed_seen, Some(1));
    }

    /// A reading that carries no block number cannot be placed and is judged as it comes, whatever
    /// the marks: its fall is held for the chain's events.
    #[test]
    fn a_reading_without_a_block_is_judged_as_it_comes() {
        let mut l = ProverLatch {
            jobs_slashed_seen: Some(0),
            total_staked_seen: Some(1_000 * H),
            unstake_seen: Some(0),
            ..ProverLatch::default()
        };
        let obs = Observation {
            block: None,
            ..reading(0, 900 * H, 0, 0)
        };
        assert_eq!(l.observe(&obs, 100), None);
        assert!(l.pending_fall.is_some());
        assert_eq!(l.total_staked_seen, Some(900 * H));
    }

    /// W7-PR-1: `resume-claims` forgets the mark (a wrong one must not outlive it), and the first
    /// reading after it, which nothing places, lowers no count and takes no stake: a replica behind
    /// the slash just cleared does not make it trip again.
    #[test]
    fn resume_claims_forgets_the_mark_without_tripping_again_on_a_lagging_reading() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(FILE_NAME);
        let k = key(743111, Address::repeat_byte(0x33));
        let mut live = Live::open(p.clone(), k.clone(), true);
        live.observe(&reading(0, 1_000 * H, 0, 10));
        live.observe(&reading(0, 1_000 * H, 0, 11));
        assert!(live
            .latch
            .observe(&reading(1, 500 * H, 0, 12), 100)
            .is_some());
        // The fall is the slash's (its events would say so); only the trip is left to clear.
        live.latch.pending_fall = None;
        live.persist();
        resume_at(&p, true).unwrap();
        let cleared = &load(&p).unwrap().provers[&k];
        assert!(cleared.tripped.is_none());
        assert_eq!(cleared.block_seen, None, "the mark is forgotten");
        // The miner reads the clear; a replica from before the slash answers first.
        std::thread::sleep(Duration::from_millis(20));
        live.reload_if_changed(true);
        live.observe(&reading(0, 1_000 * H, 0, 11));
        live.observe(&reading(1, 500 * H, 0, 13));
        assert!(live.latch.tripped.is_none(), "not tripped again");
        assert!(live.latch.pending_fall.is_none());
    }
}
