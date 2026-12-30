//! SP1's pre-claim gating policy (`[prover.sp1_preclaim]`): how deep each job's provability check
//! runs, what it may cost and who pays for it, and what a job gets when its full check does not
//! fit.
//!
//! - **Depth** ([`plan_request`]): every SP1 measurement runs the fork's integrated check (the
//!   executor's notes, completeness, the shape pass at every tier the host's cards may step down
//!   to, the final-state memory check, the precompile check up to an event cap priced by CPU and
//!   memory, never by gas). The full check (every shard traced on the CPU and checked against the
//!   whole circuit) runs too when its predicted cost fits the submitter's band: the free band for
//!   listed and paying submitters, the trust band for strangers on a host with the threads for it,
//!   both lowered to what fits in `check_wall_secs_max` on this host's threads.
//! - **Cost** ([`CpuBudget`]): checks run on the measure pool below the proofs' priority, on every
//!   logical CPU; submitters with no paid history share a quarter of the pool's CPU and each has an
//!   hourly allowance, which also lowers their band; a check's CPU is charged against the job's
//!   price in the claim decision ([`check_cost_wei`]).
//! - **Routing** ([`claim_route`]): a job whose full check did not run (above its band) or whose
//!   precompile events passed the layer's cap is proven before its claim once the miner can
//!   ([`PROVE_FIRST_SUPPORTED`]); until then a listed or paying submitter's such job is claimed
//!   with less collateral, and a stranger's is not claimed. A job that got past every check and
//!   still failed for a reason of its own pauses claims (`slash_latch::preclaim_breaker`).
//! - **Cache** ([`VerdictCache`]): what a check found is kept by the worker build and check
//!   options that found it (`Sp1CheckSummary::identity`), the program, its ELF and the input: the
//!   claim decision reads it, and a full check that passed is not run again for the same work.
//!
//! The prove-first route table ([`route`]) is kept and tested here for the lifecycle that proves
//! before a claim; this miner claims, then proves.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use alloy::primitives::{Address, B256};
use zkminer_config::preclaim::{AboveCap, FullCheck, PrecompileCodes, Sp1PreclaimConfig};
use zkminer_prover_protocol::sp1_check::{
    full_check_peak_bytes, precompile_event_cap, Sp1CheckRequest, Sp1CheckSummary, SP1_ALL_TIERS,
};

use super::standing::Standing;

/// Whether this miner can prove a job before claiming it. Not yet: the lifecycle claims, then
/// proves. Every prove-first route is claimed first meanwhile, within the caps below.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const PROVE_FIRST_SUPPORTED: bool = false;

/// The time a seal needs to land inside an exclusivity window after the proof: three blocks.
pub(crate) const WINDOW_LANDING: Duration = Duration::from_secs(36);

/// Threads past which a check's wall time stops falling (measured: its scaling flattens at 8).
const CHECK_SCALING_THREADS: u32 = 8;

/// What the route depends on.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct JobFacts {
    pub standing: Standing,
    /// An unbound job assigned to this prover (marker NONE): only it can ever lock the job.
    pub assigned_none: bool,
    /// Time left of an exclusivity window this prover holds, if it holds one.
    pub window_left: Option<Duration>,
    /// This miner fulfilled a job of this program on the current fork pin.
    pub program_proven: bool,
    /// The proof's estimate, seconds (at the worst tier the job can land on).
    pub est_proof_secs: f64,
    /// The job's fulfilment window, seconds.
    pub fulfillment_secs: f64,
}

/// How a job is proven relative to its claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    /// Prove, then settle in one transaction with `claimAndFulfillAssigned`: no lock ever exists.
    ProveFirstAssigned,
    /// Prove, then `claimJob` and `fulfillJob` a block later (the lock lasts one block).
    ProveFirstThenClaim,
    /// Claim, then prove (this miner's lifecycle).
    ClaimFirst,
    /// A prove-first route while the miner cannot prove first: claimed first, within the caps.
    ClaimFirstInterim,
    /// Not served.
    Refuse(&'static str),
}

/// Why a stranger's unbound job is refused.
pub(crate) const STRANGER_NONE: &str =
    "an unbound job assigned to this prover by a submitter with no paid history here";

/// A windowed job whose proof cannot land in the window and whose submitter or program does not
/// earn a claim-first.
pub(crate) const WINDOW_TOO_SHORT: &str =
    "its exclusivity window is too short to prove before the claim";

/// The route for a job, with `prove_first` whether the miner can prove before a claim
/// ([`PROVE_FIRST_SUPPORTED`]). For the lifecycle that proves first; not called by this one.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn route(f: &JobFacts, prove_first: bool) -> Route {
    let pf = |r: Route| {
        if prove_first {
            r
        } else {
            Route::ClaimFirstInterim
        }
    };
    let trusted = f.standing.trusted();
    let earns_claim_first = trusted && f.program_proven;
    if f.assigned_none {
        if !trusted {
            return Route::Refuse(STRANGER_NONE);
        }
        return if prove_first {
            Route::ProveFirstAssigned
        } else {
            Route::ClaimFirst
        };
    }
    if let Some(left) = f.window_left {
        let need = Duration::from_secs_f64((f.est_proof_secs * 1.5).max(0.0)) + WINDOW_LANDING;
        if need < left {
            return pf(Route::ProveFirstAssigned);
        }
        return if earns_claim_first {
            Route::ClaimFirst
        } else {
            Route::Refuse(WINDOW_TOO_SHORT)
        };
    }
    // Large jobs: prove first always (the latency is the price of not betting stake on the
    // estimate).
    if f.est_proof_secs * 1.5 > f.fulfillment_secs / 2.0 {
        return pf(Route::ProveFirstThenClaim);
    }
    if earns_claim_first {
        Route::ClaimFirst
    } else {
        pf(Route::ProveFirstThenClaim)
    }
}

/// A measurement's check request and what it may take.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CheckPlan {
    /// What the measure worker runs.
    pub request: Sp1CheckRequest,
    /// The full check's CPU cap (0: not run), as in the request.
    pub band_cpu_secs: u32,
    /// What the measurement's timeout grows by for the check's own work.
    pub extra_timeout: Duration,
}

/// The band of a job of a submitter of `standing` on a host with `threads` threads, before the
/// wall bound: the free band for a listed or paying submitter, the trust band for a stranger on a
/// host with the threads for it (else the free one); 0 with the full check off.
pub(crate) fn band(cfg: &Sp1PreclaimConfig, standing: Standing, threads: u32) -> u32 {
    let band = match cfg.full_check {
        FullCheck::Off => 0,
        FullCheck::Auto
            if standing == Standing::Stranger && threads >= cfg.full_check_trust_min_threads =>
        {
            cfg.full_check_trust_cpu_secs
        }
        FullCheck::Auto => cfg.full_check_free_cpu_secs,
    };
    band.min(cfg.check_cpu_secs_max)
}

/// The CPU-seconds a check can spend within `check_wall_secs_max` on `threads` threads (its
/// scaling flattens at [`CHECK_SCALING_THREADS`]), half that while a proof runs on this host: a
/// check below the proofs' priority gets the CPU they leave.
pub(crate) fn wall_cpu_secs(cfg: &Sp1PreclaimConfig, threads: u32, proving: bool) -> u32 {
    let cpu = cfg
        .check_wall_secs_max
        .saturating_mul(threads.clamp(1, CHECK_SCALING_THREADS));
    if proving {
        cpu / 2
    } else {
        cpu
    }
}

/// The check for one SP1 measurement: the integrated layers with the precompile event cap its CPU
/// and memory allow, and the full check within `band` (from [`band`]), the wall bound and the
/// submitter's remaining hourly allowance (`allowance_left`); none when `full_checked` (a full check
/// of the same work by this build passed already).
pub(crate) fn plan_request(
    cfg: &Sp1PreclaimConfig,
    band_cpu_secs: u32,
    threads: u32,
    proving: bool,
    allowance_left: f64,
    full_checked: bool,
) -> CheckPlan {
    let largest = SP1_ALL_TIERS[SP1_ALL_TIERS.len() - 1];
    let peak = zkminer_prover::memory::SP1_CHECK_PEAK_BYTES;
    let mut records = cfg.full_check_records.max(1);
    while records > 1 && full_check_peak_bytes(records, largest) > peak {
        records -= 1;
    }
    let mut full = band_cpu_secs.min(wall_cpu_secs(cfg, threads, proving));
    full = full.min(allowance_left.clamp(0.0, f64::from(u32::MAX)) as u32);
    if full_checked {
        full = 0;
    }
    let scaling = f64::from(threads.clamp(1, CHECK_SCALING_THREADS));
    let precompile_wall = f64::from(cfg.precompile_check_cpu_secs) / scaling;
    let full_wall = if full > 0 {
        f64::from(cfg.check_wall_secs_max)
    } else {
        0.0
    };
    CheckPlan {
        request: Sp1CheckRequest {
            all_precompile_codes: cfg.precompile_codes == PrecompileCodes::All,
            interactions: false,
            precompile_event_cap: precompile_event_cap(
                cfg.precompile_check_cpu_secs,
                peak,
                cfg.precompile_event_cap,
            ),
            max_core_shards: cfg.shape_shard_cap,
            threads: cfg.check_threads,
            full_check_cpu_secs: full,
            full_check_records: records,
        },
        band_cpu_secs: full,
        extra_timeout: Duration::from_secs_f64(precompile_wall + full_wall),
    }
}

/// What a measurement's check found, as the claim decision reads it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct CheckRecord {
    /// The full check ran and passed.
    pub fully_checked: bool,
    /// The precompile layer stopped at its event cap.
    pub precompile_capped: bool,
    /// An upper bound of the CPU-seconds the check took.
    pub cpu_secs: f64,
    /// How much more work the job is at the smallest tier a card may step down to.
    pub worst_tier_ratio: f64,
}

impl CheckRecord {
    pub(crate) fn of(s: &Sp1CheckSummary) -> Self {
        Self {
            fully_checked: s.fully_checked(),
            precompile_capped: s.precompile_capped,
            cpu_secs: s.cpu_secs(),
            worst_tier_ratio: s.worst_tier_ratio(),
        }
    }
}

/// What the claim decision does with a measured SP1 job.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum ClaimRoute {
    /// Claim it as any other job.
    Claim,
    /// Claim it with at most this share of the stake locked.
    Reduced { fraction: f64 },
    /// Do not claim it.
    Refuse(&'static str),
}

/// Why a stranger's job whose full check did not fit is not claimed.
pub(crate) const ABOVE_BAND_STRANGER: &str =
    "its full pre-claim check costs more than a submitter with no paid history gets, and it \
     cannot be proven before its claim yet";

/// Why a job whose full check did not fit is not claimed (`above_cap = "refuse"`).
pub(crate) const ABOVE_BAND: &str = "its full pre-claim check costs more than its band";

/// Why no SP1 job is claimed: two jobs got past every check within 7 days.
pub(crate) const BREAKER_ALL: &str =
    "two SP1 jobs got past every pre-claim check and failed within 7 days (PRECLAIM-MISS): no SP1 \
     job is claimed until `zkminer resume-claims`";

/// Why no SP1 job of a stranger is claimed: one got past every check.
pub(crate) const BREAKER_STRANGERS: &str =
    "an SP1 job of a submitter with no paid history got past every pre-claim check and failed \
     (PRECLAIM-MISS): such jobs are not claimed for 7 days";

/// The claim decision for a measured SP1 job of a submitter of `standing`: `record`, what its check
/// found (`None`: not known, which is read as not fully checked), `breaker`, the pre-claim-miss
/// breaker's state.
pub(crate) fn claim_route(
    cfg: &Sp1PreclaimConfig,
    standing: Standing,
    record: Option<&CheckRecord>,
    breaker: super::slash_latch::PreclaimBreaker,
) -> ClaimRoute {
    if cfg.miss_breaker && breaker.all {
        return ClaimRoute::Refuse(BREAKER_ALL);
    }
    if cfg.miss_breaker && breaker.strangers && standing == Standing::Stranger {
        return ClaimRoute::Refuse(BREAKER_STRANGERS);
    }
    let full_wanted = cfg.full_check != FullCheck::Off;
    let unchecked = match record {
        None => true,
        Some(r) => r.precompile_capped || (full_wanted && !r.fully_checked),
    };
    if !unchecked {
        return ClaimRoute::Claim;
    }
    match cfg.above_cap {
        AboveCap::Refuse => ClaimRoute::Refuse(ABOVE_BAND),
        AboveCap::ProveFirst if standing.trusted() => ClaimRoute::Reduced {
            fraction: cfg.unchecked_collateral_fraction,
        },
        AboveCap::ProveFirst => ClaimRoute::Refuse(ABOVE_BAND_STRANGER),
    }
}

/// What a check that took `cpu_secs` CPU-seconds costs, in wei of HEMI, at
/// `check_cpu_hemi_per_hour`: charged against the job's price in the claim decision.
pub(crate) fn check_cost_wei(cfg: &Sp1PreclaimConfig, cpu_secs: f64) -> u128 {
    const WEI: f64 = 1e18;
    let hemi = cpu_secs.max(0.0) / 3600.0 * cfg.check_cpu_hemi_per_hour.max(0.0);
    (hemi * WEI) as u128
}

/// One submitter's checks in the last hour, and every unpaid submitter's together. Counted in
/// predicted CPU-seconds when a check is admitted, corrected to the measured ones when it ends.
#[derive(Debug, Default)]
pub(crate) struct CpuBudget {
    by_submitter: HashMap<Address, VecDeque<(Instant, f64)>>,
    unpaid: VecDeque<(Instant, f64)>,
}

/// Why a check is not admitted now.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum BudgetRefusal {
    /// The submitter's hourly allowance is spent; retry after this long.
    Submitter(Duration),
    /// The unpaid submitters' share of the pool is spent; retry after this long.
    UnpaidShare(Duration),
}

const BUDGET_WINDOW: Duration = Duration::from_secs(3600);

/// Most submitters the budget keeps.
const BUDGET_MAX_SUBMITTERS: usize = 4096;

fn spent(q: &mut VecDeque<(Instant, f64)>, now: Instant) -> f64 {
    while q
        .front()
        .is_some_and(|(t, _)| now.duration_since(*t) >= BUDGET_WINDOW)
    {
        q.pop_front();
    }
    q.iter().map(|(_, s)| s).sum()
}

fn retry_after(q: &VecDeque<(Instant, f64)>, now: Instant) -> Duration {
    q.front().map_or(Duration::ZERO, |(t, _)| {
        BUDGET_WINDOW.saturating_sub(now.duration_since(*t))
    })
}

impl CpuBudget {
    /// The hourly allowance of a submitter of `standing`: unpaid `unpaid_submitter_check_cpu_secs`;
    /// paying `max(paid_submitter_check_cpu_secs, paid_check_cpu_secs_per_hemi × HEMI paid)`;
    /// listed: unbounded.
    pub(crate) fn allowance(cfg: &Sp1PreclaimConfig, standing: Standing) -> f64 {
        const HEMI: f64 = 1e18;
        match standing {
            Standing::Listed => f64::INFINITY,
            Standing::Paying { paid_wei } => f64::from(cfg.paid_submitter_check_cpu_secs)
                .max(f64::from(cfg.paid_check_cpu_secs_per_hemi) * (paid_wei as f64 / HEMI)),
            Standing::Stranger => f64::from(cfg.unpaid_submitter_check_cpu_secs),
        }
    }

    /// What is left of `submitter`'s hourly allowance at `now` (at least the free band's worth for
    /// a first check, which is never refused).
    pub(crate) fn left(
        &mut self,
        cfg: &Sp1PreclaimConfig,
        submitter: Address,
        standing: Standing,
        now: Instant,
    ) -> f64 {
        let allowance = Self::allowance(cfg, standing);
        match self.by_submitter.get_mut(&submitter) {
            Some(q) => (allowance - spent(q, now)).max(0.0),
            None => allowance,
        }
    }

    /// Admits a check of `predicted` CPU-seconds for `submitter` of `standing`, on a pool of
    /// `pool_cpu_secs_per_hour` (its threads × 3600), and counts it; or says why not. A
    /// submitter's first check in the hour is admitted whatever it predicts: its band bounds it.
    pub(crate) fn admit(
        &mut self,
        cfg: &Sp1PreclaimConfig,
        submitter: Address,
        standing: Standing,
        predicted: f64,
        pool_cpu_secs_per_hour: f64,
        now: Instant,
    ) -> Result<(), BudgetRefusal> {
        let unpaid = standing == Standing::Stranger;
        if self.by_submitter.len() >= BUDGET_MAX_SUBMITTERS
            && !self.by_submitter.contains_key(&submitter)
        {
            self.by_submitter.retain(|_, q| {
                q.back()
                    .is_some_and(|(t, _)| now.duration_since(*t) < BUDGET_WINDOW)
            });
        }
        let mine = self.by_submitter.entry(submitter).or_default();
        let mine_spent = spent(mine, now);
        if mine_spent > 0.0 && mine_spent + predicted > Self::allowance(cfg, standing) {
            return Err(BudgetRefusal::Submitter(retry_after(mine, now)));
        }
        if unpaid {
            let share = cfg.unpaid_check_cpu_share * pool_cpu_secs_per_hour;
            let all = spent(&mut self.unpaid, now);
            if all > 0.0 && all + predicted > share {
                return Err(BudgetRefusal::UnpaidShare(retry_after(&self.unpaid, now)));
            }
            self.unpaid.push_back((now, predicted));
        }
        mine.push_back((now, predicted));
        Ok(())
    }

    /// Corrects the last check admitted for `submitter` to the `actual` CPU-seconds it took.
    pub(crate) fn settle(&mut self, submitter: Address, standing: Standing, actual: f64) {
        if let Some((_, s)) = self
            .by_submitter
            .get_mut(&submitter)
            .and_then(|q| q.back_mut())
        {
            let delta = actual - *s;
            *s = actual.max(0.0);
            if standing == Standing::Stranger {
                if let Some((_, u)) = self.unpaid.back_mut() {
                    *u = (*u + delta).max(0.0);
                }
            }
        }
    }
}

/// What a verdict holds for: the same work, checked by the same worker build with the same
/// options.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct VerdictKey {
    /// `Sp1CheckSummary::identity`: the worker build (crate version and SP1 fork commit, which fix
    /// the notes and the precondition table they are kept in step with) and a digest of the
    /// check's options (tiers, codes, layers).
    pub identity: String,
    pub program: B256,
    /// The keccak of the ELF that was checked.
    pub elf: B256,
    pub input_hash: B256,
}

/// Checked verdicts, the oldest dropped first past `cap`.
#[derive(Debug)]
pub(crate) struct VerdictCache {
    cap: usize,
    map: HashMap<VerdictKey, CheckRecord>,
    order: VecDeque<VerdictKey>,
}

impl VerdictCache {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub(crate) fn get(&self, k: &VerdictKey) -> Option<&CheckRecord> {
        self.map.get(k)
    }

    /// Keeps `v` for `k`; a record that was fully checked is not replaced by one that was not.
    pub(crate) fn insert(&mut self, k: VerdictKey, v: CheckRecord) {
        if let Some(old) = self.map.get_mut(&k) {
            if !(old.fully_checked && !v.fully_checked) {
                *old = v;
            }
            return;
        }
        while self.map.len() >= self.cap {
            match self.order.pop_front() {
                Some(old) => {
                    self.map.remove(&old);
                }
                None => break,
            }
        }
        self.order.push_back(k.clone());
        self.map.insert(k, v);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

static CONFIG: std::sync::LazyLock<std::sync::Mutex<Sp1PreclaimConfig>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Sp1PreclaimConfig::default()));

static BUDGET: std::sync::LazyLock<std::sync::Mutex<CpuBudget>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(CpuBudget::default()));

static VERDICTS: std::sync::LazyLock<std::sync::Mutex<VerdictCache>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(VerdictCache::new(4096)));

/// The identity of the latest check that answered (`Sp1CheckSummary::identity`): what this run's
/// measure workers check with now.
static IDENTITY: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// At start: `[prover.sp1_preclaim]`.
pub(crate) fn set_config(cfg: Sp1PreclaimConfig) {
    *VERDICTS.lock().unwrap_or_else(|p| p.into_inner()) =
        VerdictCache::new(cfg.verdict_cache_entries as usize);
    *CONFIG.lock().unwrap_or_else(|p| p.into_inner()) = cfg;
}

/// `[prover.sp1_preclaim]` as set at start.
pub(crate) fn config() -> Sp1PreclaimConfig {
    CONFIG.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// This process's check budget.
pub(crate) fn budget() -> std::sync::MutexGuard<'static, CpuBudget> {
    BUDGET.lock().unwrap_or_else(|p| p.into_inner())
}

/// The verdict cache key of this run's current checks for the work `(program, elf, input_hash)`;
/// `None` before any check answered, or when its identity is not to be cached.
pub(crate) fn key_for(program: B256, elf: B256, input_hash: B256) -> Option<VerdictKey> {
    let identity = IDENTITY.lock().unwrap_or_else(|p| p.into_inner()).clone();
    (!identity.is_empty()).then_some(VerdictKey {
        identity,
        program,
        elf,
        input_hash,
    })
}

/// Records what a check of `(program, elf, input_hash)` found.
pub(crate) fn note_summary(program: B256, elf: B256, input_hash: B256, s: &Sp1CheckSummary) {
    if s.identity.is_empty() {
        return;
    }
    *IDENTITY.lock().unwrap_or_else(|p| p.into_inner()) = s.identity.clone();
    VERDICTS.lock().unwrap_or_else(|p| p.into_inner()).insert(
        VerdictKey {
            identity: s.identity.clone(),
            program,
            elf,
            input_hash,
        },
        CheckRecord::of(s),
    );
}

/// What this run's current checks found for `(program, elf, input_hash)`, if known.
pub(crate) fn record_for(program: B256, elf: B256, input_hash: B256) -> Option<CheckRecord> {
    let key = key_for(program, elf, input_hash)?;
    VERDICTS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&key)
        .copied()
}

/// The worker build of this run's current checks (the identity's first part): what blocked tuples
/// and pre-claim misses are kept under. Empty before any check answered.
pub(crate) fn current_build() -> String {
    let identity = IDENTITY.lock().unwrap_or_else(|p| p.into_inner());
    identity.split('/').next().unwrap_or_default().to_string()
}

/// Why a measurement waits for its submitter's check budget.
pub(crate) const OVER_SUBMITTER_BUDGET: &str =
    "its submitter's pre-claim check budget for the hour is spent";

/// Why a measurement waits for the unpaid submitters' share.
pub(crate) const OVER_UNPAID_SHARE: &str =
    "the share of pre-claim checks for submitters with no paid history is spent for the hour";

static PROVING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A proof running on this host, while held.
pub(crate) struct ProvingNow(());

impl ProvingNow {
    pub(crate) fn start() -> Self {
        PROVING.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(())
    }
}

impl Drop for ProvingNow {
    fn drop(&mut self) {
        PROVING.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Whether a proof runs on this host now.
pub(crate) fn proving_now() -> bool {
    PROVING.load(std::sync::atomic::Ordering::SeqCst) > 0
}

#[cfg(test)]
mod tests {
    use super::super::slash_latch::PreclaimBreaker;
    use super::*;

    fn facts(standing: Standing, proven: bool) -> JobFacts {
        JobFacts {
            standing,
            assigned_none: false,
            window_left: None,
            program_proven: proven,
            est_proof_secs: 30.0,
            fulfillment_secs: 3600.0,
        }
    }
    const PAYING: Standing = Standing::Paying { paid_wei: 10 };

    #[test]
    fn routes_follow_the_prove_first_table() {
        let none = |s| JobFacts {
            assigned_none: true,
            ..facts(s, false)
        };
        assert_eq!(
            route(&none(Standing::Stranger), true),
            Route::Refuse(STRANGER_NONE)
        );
        assert_eq!(
            route(&none(Standing::Stranger), false),
            Route::Refuse(STRANGER_NONE)
        );
        assert_eq!(
            route(&none(Standing::Listed), true),
            Route::ProveFirstAssigned
        );
        assert_eq!(route(&none(PAYING), false), Route::ClaimFirst);
        // Window: fits -> prove first and settle assigned; else only a proven payer claims first.
        let win = |left, s, proven| JobFacts {
            window_left: Some(Duration::from_secs(left)),
            ..facts(s, proven)
        };
        assert_eq!(
            route(&win(600, Standing::Stranger, false), true),
            Route::ProveFirstAssigned
        );
        assert_eq!(
            route(&win(600, Standing::Stranger, false), false),
            Route::ClaimFirstInterim
        );
        assert_eq!(route(&win(60, PAYING, true), true), Route::ClaimFirst);
        assert_eq!(
            route(&win(60, Standing::Stranger, true), true),
            Route::Refuse(WINDOW_TOO_SHORT)
        );
        // Open jobs.
        assert_eq!(route(&facts(PAYING, true), true), Route::ClaimFirst);
        assert_eq!(
            route(&facts(PAYING, false), true),
            Route::ProveFirstThenClaim
        );
        assert_eq!(
            route(&facts(Standing::Stranger, true), true),
            Route::ProveFirstThenClaim
        );
        assert_eq!(
            route(&facts(Standing::Stranger, true), false),
            Route::ClaimFirstInterim
        );
        // Large: prove first even for a proven payer.
        let large = JobFacts {
            est_proof_secs: 1500.0,
            ..facts(PAYING, true)
        };
        assert_eq!(route(&large, true), Route::ProveFirstThenClaim);
        assert_eq!(
            route(&facts(Standing::Stranger, false), PROVE_FIRST_SUPPORTED),
            Route::ClaimFirstInterim
        );
    }

    #[test]
    fn bands_follow_the_submitter_and_the_host() {
        let cfg = Sp1PreclaimConfig::default();
        assert_eq!(band(&cfg, PAYING, 32), 150);
        assert_eq!(band(&cfg, Standing::Listed, 32), 150);
        assert_eq!(band(&cfg, Standing::Stranger, 32), 1_200);
        // A host without the threads for the trust band: the free one.
        assert_eq!(band(&cfg, Standing::Stranger, 8), 150);
        let off = Sp1PreclaimConfig {
            full_check: FullCheck::Off,
            ..cfg
        };
        assert_eq!(band(&off, Standing::Stranger, 32), 0);
    }

    #[test]
    fn a_request_is_bounded_by_its_band_the_wall_and_the_allowance() {
        let cfg = Sp1PreclaimConfig::default();
        // Idle 32-thread host: 90 s x 8 = 720 CPU-s fit; a stranger's 1,200 band is lowered to it.
        let p = plan_request(&cfg, 1_200, 32, false, f64::INFINITY, false);
        assert_eq!(p.request.full_check_cpu_secs, 720);
        assert_eq!(p.request.threads, 0, "every logical CPU");
        assert!(p.extra_timeout >= Duration::from_secs(90));
        // A proof running: half.
        let p = plan_request(&cfg, 1_200, 32, true, f64::INFINITY, false);
        assert_eq!(p.request.full_check_cpu_secs, 360);
        // The allowance left lowers it; a passed full check is not run again.
        assert_eq!(
            plan_request(&cfg, 150, 32, false, 100.0, false)
                .request
                .full_check_cpu_secs,
            100
        );
        let p = plan_request(&cfg, 150, 32, false, f64::INFINITY, true);
        assert_eq!(p.request.full_check_cpu_secs, 0);
        assert!(p.extra_timeout < Duration::from_secs(90));
        // The precompile cap is priced by CPU and memory: 300 CPU-s is about 176k events.
        let cap = p.request.precompile_event_cap;
        assert!((150_000..=200_000).contains(&cap), "{cap}");
        // Its memory fits the measurement's charge.
        assert!(
            p.request.peak_bytes(SP1_ALL_TIERS[4]) <= zkminer_prover::memory::SP1_CHECK_PEAK_BYTES
        );
        let four = Sp1PreclaimConfig {
            full_check_records: 4,
            ..cfg
        };
        let p = plan_request(&four, 150, 32, false, f64::INFINITY, false);
        assert!(
            p.request.peak_bytes(SP1_ALL_TIERS[4]) <= zkminer_prover::memory::SP1_CHECK_PEAK_BYTES,
            "records are lowered to fit"
        );
    }

    fn record(full: bool, capped: bool) -> CheckRecord {
        CheckRecord {
            fully_checked: full,
            precompile_capped: capped,
            cpu_secs: 10.0,
            worst_tier_ratio: 1.0,
        }
    }

    #[test]
    fn a_job_not_fully_checked_is_claimed_with_less_or_not_at_all() {
        let cfg = Sp1PreclaimConfig::default();
        let clear = PreclaimBreaker::default();
        assert_eq!(
            claim_route(&cfg, Standing::Stranger, Some(&record(true, false)), clear),
            ClaimRoute::Claim
        );
        // Above its band: a payer's with less collateral, a stranger's not at all.
        assert_eq!(
            claim_route(&cfg, PAYING, Some(&record(false, false)), clear),
            ClaimRoute::Reduced { fraction: 0.01 }
        );
        assert_eq!(
            claim_route(&cfg, Standing::Stranger, Some(&record(false, false)), clear),
            ClaimRoute::Refuse(ABOVE_BAND_STRANGER)
        );
        // Past the precompile cap: the same, even when fully checked otherwise.
        assert_eq!(
            claim_route(&cfg, Standing::Listed, Some(&record(true, true)), clear),
            ClaimRoute::Reduced { fraction: 0.01 }
        );
        // Nothing known: as not checked (fail closed).
        assert_eq!(
            claim_route(&cfg, Standing::Stranger, None, clear),
            ClaimRoute::Refuse(ABOVE_BAND_STRANGER)
        );
        // The full check off: the integrated layers decide.
        let off = Sp1PreclaimConfig {
            full_check: FullCheck::Off,
            ..cfg.clone()
        };
        assert_eq!(
            claim_route(&off, Standing::Stranger, Some(&record(false, false)), clear),
            ClaimRoute::Claim
        );
        let refuse = Sp1PreclaimConfig {
            above_cap: AboveCap::Refuse,
            ..cfg.clone()
        };
        assert_eq!(
            claim_route(
                &refuse,
                Standing::Listed,
                Some(&record(false, false)),
                clear
            ),
            ClaimRoute::Refuse(ABOVE_BAND)
        );
    }

    #[test]
    fn the_miss_breaker_pauses_strangers_then_everyone() {
        let cfg = Sp1PreclaimConfig::default();
        let full = record(true, false);
        let strangers = PreclaimBreaker {
            strangers: true,
            all: false,
        };
        assert_eq!(
            claim_route(&cfg, Standing::Stranger, Some(&full), strangers),
            ClaimRoute::Refuse(BREAKER_STRANGERS)
        );
        assert_eq!(
            claim_route(&cfg, PAYING, Some(&full), strangers),
            ClaimRoute::Claim
        );
        let all = PreclaimBreaker {
            strangers: true,
            all: true,
        };
        assert_eq!(
            claim_route(&cfg, Standing::Listed, Some(&full), all),
            ClaimRoute::Refuse(BREAKER_ALL)
        );
        let off = Sp1PreclaimConfig {
            miss_breaker: false,
            ..cfg
        };
        assert_eq!(
            claim_route(&off, Standing::Stranger, Some(&full), all),
            ClaimRoute::Claim
        );
    }

    #[test]
    fn a_checks_cpu_is_priced_into_the_claim() {
        let cfg = Sp1PreclaimConfig::default();
        // 1,000 CPU-s at 3.6 HEMI an hour: 1 HEMI.
        assert_eq!(check_cost_wei(&cfg, 1_000.0), 1_000_000_000_000_000_000);
        assert_eq!(check_cost_wei(&cfg, -5.0), 0);
    }

    #[test]
    fn budgets_bound_each_unpaid_submitter_and_their_share() {
        let cfg = Sp1PreclaimConfig::default();
        let now = Instant::now();
        let mut b = CpuBudget::default();
        let pool = 4.0 * 3600.0; // 4 threads: 14,400 CPU-s an hour, 3,600 for the unpaid.
        let s = |x: u8| Address::repeat_byte(x);
        // One stranger: 600 an hour.
        assert!(b
            .admit(&cfg, s(1), Standing::Stranger, 500.0, pool, now)
            .is_ok());
        assert_eq!(b.left(&cfg, s(1), Standing::Stranger, now), 100.0);
        assert!(matches!(
            b.admit(&cfg, s(1), Standing::Stranger, 200.0, pool, now),
            Err(BudgetRefusal::Submitter(_))
        ));
        // Sybils share the unpaid quarter: 3,600 in all.
        for i in 2..8 {
            assert!(
                b.admit(&cfg, s(i), Standing::Stranger, 500.0, pool, now)
                    .is_ok(),
                "{i}"
            );
        }
        assert!(matches!(
            b.admit(&cfg, s(9), Standing::Stranger, 200.0, pool, now),
            Err(BudgetRefusal::UnpaidShare(_))
        ));
        // A payer is not held by the unpaid share.
        assert!(b.admit(&cfg, s(20), PAYING, 1_000.0, pool, now).is_ok());
        // An hour on, it has rolled.
        let later = now + Duration::from_secs(3601);
        assert!(b
            .admit(&cfg, s(9), Standing::Stranger, 200.0, pool, later)
            .is_ok());
        // A first check is admitted whatever it predicts: its band bounds it.
        assert!(b
            .admit(
                &cfg,
                s(30),
                Standing::Stranger,
                1e9,
                pool,
                later + BUDGET_WINDOW
            )
            .is_ok());
        // Allowance grows with what a payer paid: 300 CPU-s per HEMI.
        let rich = Standing::Paying {
            paid_wei: 100 * 1_000_000_000_000_000_000,
        };
        assert_eq!(CpuBudget::allowance(&cfg, rich), 30_000.0);
        // Settling corrects the count.
        b.settle(s(9), Standing::Stranger, 50.0);
        assert_eq!(b.left(&cfg, s(9), Standing::Stranger, later), 550.0);
    }

    #[test]
    fn verdicts_are_keyed_by_identity_and_work_and_a_full_pass_is_kept() {
        let k = |input: u8, identity: &str| VerdictKey {
            identity: identity.into(),
            program: B256::repeat_byte(1),
            elf: B256::repeat_byte(2),
            input_hash: B256::repeat_byte(input),
        };
        let mut c = VerdictCache::new(2);
        c.insert(k(1, "0.1.0+sp1-a/x"), record(true, false));
        // A later standard-depth answer for the same work does not undo a full pass.
        c.insert(k(1, "0.1.0+sp1-a/x"), record(false, false));
        assert!(c.get(&k(1, "0.1.0+sp1-a/x")).unwrap().fully_checked);
        // Another build or options: another key.
        assert_eq!(c.get(&k(1, "0.1.1+sp1-b/x")), None);
        assert_eq!(c.get(&k(1, "0.1.0+sp1-a/y")), None);
        // Bounded: the oldest goes.
        c.insert(k(2, "0.1.0+sp1-a/x"), record(false, false));
        c.insert(k(3, "0.1.0+sp1-a/x"), record(false, false));
        assert_eq!(c.len(), 2);
        assert_eq!(c.get(&k(1, "0.1.0+sp1-a/x")), None);
    }
}
