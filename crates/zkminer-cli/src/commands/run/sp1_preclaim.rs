//! SP1's pre-claim gating policy (`[prover.sp1_preclaim]`): how deep each job's provability check
//! runs, what it may cost and who pays for it, and what a job gets when its full check does not
//! fit.
//!
//! - **Depth, in two phases.** Every SP1 measurement runs the fork's cheap layers in its own
//!   execution ([`plan_request`]): the executor's notes, completeness, the shape pass at every tier
//!   the host's cards may step down to and the final-state memory check, at a small fixed memory
//!   charge (`memory::SP1_MEASURE_CHECK_BYTES`), and it prices the deeper layers from its shape plan.
//!   A job its gating policy routes to them then gets a deep check ([`plan_deep`], [`run_deep`]):
//!   the job executed again on a measure worker with the full check (every shard traced on the CPU
//!   and checked against the whole circuit) when its predicted cost fits the submitter's band (the
//!   free band for listed and paying submitters, the trust band for strangers on a host with the
//!   threads for it), within `check_wall_secs_max` on this host's threads, the execution again
//!   included; else the precompile check alone, up to its CPU (never priced by gas). Its memory is
//!   reserved for it alone, sized from the prediction: the most records in flight that fit now,
//!   then fewer, never up front. One that cannot get its memory now waits; one no reservation on
//!   this host could hold is not run, and the job is routed as not checked.
//! - **Cost** ([`CpuBudget`]): checks run on the measure pool below the proofs' priority, on every
//!   logical CPU; submitters with no paid history share a quarter of the pool's CPU and each has an
//!   hourly allowance, which also lowers their band; a check's CPU is charged against the job's
//!   price in the claim decision ([`check_cost_wei`]).
//! - **Routing** ([`claim_route`]): a job whose full check did not run (above its band, or no
//!   reservation for it fits this host) or whose precompile events no layer checked is proven
//!   before its claim once the miner can
//!   ([`PROVE_FIRST_SUPPORTED`]); until then a listed or paying submitter's such job is claimed
//!   with less collateral, and a stranger's is not claimed. A job that got past every check and
//!   still failed for a reason of its own pauses claims (`slash_latch::preclaim_breaker`).
//! - **Cache** ([`VerdictCache`]): what a check found is kept by the worker build and check
//!   options that found it (`Sp1CheckSummary::identity`, the same for a measurement and its deep
//!   check), the program, its ELF and the input: the claim decision reads it, and a deep check that
//!   passed is not run again for the same work.
//!
//! The prove-first route table ([`route`]) is kept and tested here for the lifecycle that proves
//! before a claim; this miner claims, then proves.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use alloy::primitives::{Address, B256};
use zkminer_config::preclaim::{AboveCap, FullCheck, PrecompileCodes, Sp1PreclaimConfig};
use zkminer_prover_protocol::sp1_check::{
    DeepPrediction, Sp1CheckRequest, Sp1CheckSummary, Sp1DeepCheckRequest,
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
    /// What the measure worker runs: the measurement's layers.
    pub request: Sp1CheckRequest,
    /// What the measurement's timeout grows by for the check's own work (the shape pass's
    /// replays).
    pub extra_timeout: Duration,
}

/// What the shape pass's replays may add to a measurement's wall time at the standard shard cap.
const SHAPE_PASS_SECS: u64 = 15;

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

/// The measurement's check for one SP1 job: the measurement's layers (notes, completeness, the
/// shape pass at every tier, the final-state memory check), and the prediction of the deeper ones
/// for the codes `[prover.sp1_preclaim]` checks. Its memory is the fixed
/// `memory::SP1_MEASURE_CHECK_BYTES`, whatever the job.
pub(crate) fn plan_request(cfg: &Sp1PreclaimConfig) -> CheckPlan {
    CheckPlan {
        request: Sp1CheckRequest {
            all_precompile_codes: cfg.precompile_codes == PrecompileCodes::All,
            max_core_shards: cfg.shape_shard_cap,
            threads: cfg.check_threads,
        },
        extra_timeout: Duration::from_secs(SHAPE_PASS_SECS),
    }
}

/// How fast the full check runs with one record in flight against two (measured at 402M on 32
/// threads: 0.74-0.76 of the speed, on 10^8 fibonacci cycles and two Ethereum blocks): its CPU is
/// about the same, spread over fewer threads.
const ONE_RECORD_SPEEDUP: f64 = 0.7;

/// What a deep check spends before its layers run: a fresh measure worker building its CPU prover
/// (7.0-8.5 s measured on the release build), which delays the claim as the check does.
pub(crate) const DEEP_CHECK_SETUP_SECS: f64 = 10.0;

/// What a deep check's caller knows when it plans one, after a clean measurement.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct DeepInputs {
    /// The submitter's band for the full check ([`band`]); 0 with the full check off.
    pub band_cpu_secs: u32,
    /// Threads the check runs on.
    pub threads: u32,
    /// A proof runs on this host now: the check gets half the CPU.
    pub proving: bool,
    /// What is left of the submitter's hourly CPU allowance.
    pub allowance_left: f64,
    /// The measurement's own wall time, seconds: what the deep check's execution takes again.
    pub exec_secs: f64,
}

/// One way to run a deep check, in the order they are tried.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct DeepAttempt {
    /// What the worker runs.
    pub request: Sp1DeepCheckRequest,
    /// What it is charged beyond a measurement (`memory::sp1_deep_check_bytes` of the predicted
    /// bytes).
    pub deep_bytes: u64,
    /// Its CPU-seconds, predicted: the deeper layers and the execution again.
    pub predicted_cpu_secs: f64,
    /// Its wall time, predicted: the worker's set-up, the execution again and the deeper layers.
    pub predicted_wall: Duration,
    /// What its timeout grows by over a measurement's.
    pub extra_timeout: Duration,
}

/// The deep checks to try, in order, for a job its measurement priced as `prediction` (`None`:
/// nothing known, so nothing to run and the job counts as not checked). The full check first, at
/// the most records in flight its memory allows down to one, each only when its predicted CPU fits
/// the submitter's band and what is left of their allowance, and its wall time (set-up, the
/// execution again and the check, fewer records being slower) fits `check_wall_secs_max`. Then,
/// when the job makes precompile events of the checked codes, the precompile layer alone, within
/// `precompile_check_cpu_secs` and `precompile_event_cap`: what runs when no full check fits
/// (the full check checks the precompile shards too, so it runs without it). Empty: no deep check
/// is wanted or none fits; `claim_route` decides from the measurement's verdict.
pub(crate) fn plan_deep(
    cfg: &Sp1PreclaimConfig,
    inputs: &DeepInputs,
    prediction: Option<&DeepPrediction>,
) -> Vec<DeepAttempt> {
    let Some(p) = prediction else {
        return Vec::new();
    };
    let scaling = f64::from(inputs.threads.clamp(1, CHECK_SCALING_THREADS))
        * if inputs.proving { 0.5 } else { 1.0 };
    let before = DEEP_CHECK_SETUP_SECS + inputs.exec_secs.max(0.0);
    let exec_cpu = inputs.exec_secs.max(0.0) * f64::from(inputs.threads.max(1));
    let wall_max = f64::from(cfg.check_wall_secs_max);
    let allowed = f64::from(inputs.band_cpu_secs).min(inputs.allowance_left.max(0.0));
    let mut attempts = Vec::new();
    let full_cpu = p.full_check_cpu_secs.max(0.0);
    if cfg.full_check != FullCheck::Off && inputs.band_cpu_secs > 0 && full_cpu <= allowed {
        for records in (1..=cfg.full_check_records.max(1)).rev() {
            let speed = if records == 1 {
                ONE_RECORD_SPEEDUP
            } else {
                1.0
            };
            let wall = before + full_cpu / (scaling * speed);
            if wall > wall_max {
                continue;
            }
            let request = Sp1DeepCheckRequest {
                precompile_check: false,
                all_precompile_codes: cfg.precompile_codes == PrecompileCodes::All,
                interactions: false,
                precompile_event_cap: 0,
                max_core_shards: cfg.shape_shard_cap,
                threads: cfg.check_threads,
                full_check_cpu_secs: inputs.band_cpu_secs.min(allowed.ceil() as u32).max(1),
                full_check_records: records,
            };
            attempts.push(DeepAttempt {
                deep_bytes: zkminer_prover::memory::sp1_deep_check_bytes(request.peak_bytes(p)),
                request,
                predicted_cpu_secs: full_cpu + exec_cpu,
                predicted_wall: Duration::from_secs_f64(wall),
                extra_timeout: Duration::from_secs_f64(2.0 * (wall - DEEP_CHECK_SETUP_SECS)),
            });
        }
    }
    let precompile_cpu = p.precompile_cpu_secs();
    let hard_cap = cfg.precompile_event_cap;
    if p.checked_precompile_events > 0
        && precompile_cpu <= f64::from(cfg.precompile_check_cpu_secs)
        && precompile_cpu <= inputs.allowance_left.max(0.0)
        && (hard_cap == 0 || p.precompile_events <= hard_cap)
    {
        let request = Sp1DeepCheckRequest {
            precompile_check: true,
            all_precompile_codes: cfg.precompile_codes == PrecompileCodes::All,
            interactions: false,
            // The checked events the measurement saw (the layer counts those): a run that makes
            // more stops at them and counts as not checked, rather than growing past what it was
            // reserved.
            precompile_event_cap: p.checked_precompile_events.max(1),
            max_core_shards: cfg.shape_shard_cap,
            threads: cfg.check_threads,
            full_check_cpu_secs: 0,
            full_check_records: 1,
        };
        let wall = before + precompile_cpu / scaling;
        attempts.push(DeepAttempt {
            deep_bytes: zkminer_prover::memory::sp1_deep_check_bytes(request.peak_bytes(p)),
            request,
            predicted_cpu_secs: precompile_cpu + exec_cpu,
            predicted_wall: Duration::from_secs_f64(wall),
            extra_timeout: Duration::from_secs_f64(2.0 * (wall - DEEP_CHECK_SETUP_SECS)),
        });
    }
    attempts
}

/// What a job's checks found, as the claim decision reads it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct CheckRecord {
    /// The full check ran and passed.
    pub fully_checked: bool,
    /// The job makes precompile events of the checked codes that no layer checked: the precompile
    /// layer did not run over all of them (it was not run, or stopped at its cap), nor did the
    /// full check. Unknown (no prediction) counts as unchecked.
    pub precompiles_unchecked: bool,
    /// An upper bound of the CPU-seconds the checks took, the deep check's included.
    pub cpu_secs: f64,
    /// How much more work the job is at the smallest tier a card may step down to.
    pub worst_tier_ratio: f64,
    /// A deep check of this work ran and passed: its verdict, kept, skips the next one.
    pub deep_done: bool,
}

impl CheckRecord {
    /// What a measurement alone found (`s`, its summary): the cheap layers passed, and the deeper
    /// ones did not run.
    pub(crate) fn of(s: &Sp1CheckSummary) -> Self {
        Self {
            fully_checked: s.fully_checked(),
            precompiles_unchecked: s
                .deep
                .as_ref()
                .is_none_or(|d| d.checked_precompile_events > 0),
            cpu_secs: s.cpu_secs(),
            worst_tier_ratio: s.worst_tier_ratio(),
            deep_done: false,
        }
    }

    /// What the measurement (`measured`) and the deep check that followed it (`deep`) found
    /// together.
    pub(crate) fn with_deep(measured: &Sp1CheckSummary, deep: &Sp1CheckSummary) -> Self {
        let first = Self::of(measured);
        let fully_checked = deep.fully_checked();
        Self {
            fully_checked,
            precompiles_unchecked: deep.precompile_capped
                || (first.precompiles_unchecked && !fully_checked && !deep.precompile_checked),
            cpu_secs: first.cpu_secs + deep.cpu_secs(),
            worst_tier_ratio: first.worst_tier_ratio,
            deep_done: true,
        }
    }
}

/// What became of the deep check after a clean measurement ([`run_deep`]).
#[derive(Debug)]
pub(crate) enum DeepOutcome {
    /// None ran: none is wanted, none fits the submitter's band, budget or this host's memory, or
    /// one of the same work by this build passed already. The reason, for the log; the
    /// measurement's verdict stands, and [`claim_route`] routes the job by what it left unchecked.
    NotRun(&'static str),
    /// One ran and passed every layer it ran: what it found.
    Done(Sp1CheckSummary),
    /// One ran and failed: a refusal of the job, its worker's death or its timeout. Handled as the
    /// measurement's own failure would be.
    Failed(anyhow::Error),
    /// None could run now for a reason that passes (its memory is not free now, no measure slot
    /// came free, a claimed proof took its worker back): the measurement is deferred with it, and
    /// both run again later.
    Deferred(anyhow::Error),
}

/// Who a deep check is for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeepFor {
    pub submitter: Address,
    pub standing: Standing,
    /// Threads the check runs on.
    pub threads: u32,
    pub program: B256,
    /// The keccak of the ELF, when its registry entry names it: what verdicts are kept under.
    pub elf: Option<B256>,
    pub input_hash: B256,
}

/// How long a job whose deep check could not run now waits before it is measured again.
pub(crate) const DEEP_CHECK_RETRY: Duration = Duration::from_secs(60);

/// Why a measured SP1 job waits.
pub(crate) const DEEP_CHECK_WAITS: &str =
    "its deep pre-claim check needs memory or a measure slot that is not free now";

/// How long a deep check waits for a measure slot to come free (the measurement's own worker is
/// replaced as it ends) before the measurement is deferred.
const DEEP_SLOT_WAIT: Duration = Duration::from_secs(30);

/// The deep check for a job whose measurement (`measured`, taking `exec_secs`) passed: planned
/// from its prediction ([`plan_deep`]) within the submitter's band and hourly allowance, admitted
/// against their CPU budget (its execution again counted), and run on a measure worker with each
/// attempt's own reservation, sized from the prediction: the most records in flight that fit this
/// host's memory now, then fewer, then the precompile layer alone. Never reserved up front: an
/// attempt that cannot get its memory now runs nothing. `base_timeout`: a measurement's.
pub(crate) fn run_deep(
    pool: &zkminer_prover::dispatcher::WorkerPool,
    elf: &[u8],
    input: &[u8],
    measured: &Sp1CheckSummary,
    exec_secs: f64,
    who: &DeepFor,
    base_timeout: Duration,
) -> DeepOutcome {
    use zkminer_prover_protocol::types as t;
    let cfg = config();
    if who
        .elf
        .and_then(|elf| record_for(who.program, elf, who.input_hash))
        .is_some_and(|r| r.deep_done)
    {
        return DeepOutcome::NotRun("a deep check of the same work by this build passed already");
    }
    let now = Instant::now();
    let inputs = DeepInputs {
        band_cpu_secs: band(&cfg, who.standing, who.threads),
        threads: who.threads,
        proving: proving_now(),
        allowance_left: budget().left(&cfg, who.submitter, who.standing, now),
        exec_secs,
    };
    let attempts = plan_deep(&cfg, &inputs, measured.deep.as_ref());
    let Some(first) = attempts.first() else {
        return DeepOutcome::NotRun("no deeper layer is wanted, or none fits the job's band");
    };
    if budget()
        .admit(
            &cfg,
            who.submitter,
            who.standing,
            first.predicted_cpu_secs,
            f64::from(who.threads) * 3600.0,
            now,
        )
        .is_err()
    {
        return DeepOutcome::NotRun("its submitter's check budget for the hour is spent");
    }
    let started = Instant::now();
    let settle = |started: Instant| {
        budget().settle(
            who.submitter,
            who.standing,
            started.elapsed().as_secs_f64() * f64::from(who.threads),
        );
    };
    let mut shortage = None;
    for a in &attempts {
        if !pool.sp1_deep_check_ever_fits(a.deep_bytes) {
            continue;
        }
        let timeout = base_timeout + a.extra_timeout;
        let ran = loop {
            match pool.sp1_deep_check(elf, input, Some(timeout), a.request.clone(), a.deep_bytes) {
                Err(e)
                    if e.downcast_ref::<t::MeasureSlotsBusy>().is_some()
                        && started.elapsed() < DEEP_SLOT_WAIT =>
                {
                    std::thread::sleep(Duration::from_secs(1));
                }
                r => break r,
            }
        };
        match ran {
            Ok(m) => {
                settle(started);
                return match m.sp1_check {
                    Some(s) => DeepOutcome::Done(s),
                    // Fail closed: what says nothing checked nothing.
                    None => DeepOutcome::NotRun("the deep check answered without a summary"),
                };
            }
            // Its memory is not free now: fewer records, or the next layer, may fit.
            Err(e)
                if e.downcast_ref::<t::HostMemoryShortage>()
                    .is_some_and(|s| !s.attempted) =>
            {
                shortage = Some(e);
            }
            Err(e)
                if e.downcast_ref::<t::MeasureSlotsBusy>().is_some()
                    || e.downcast_ref::<t::WorkerDeclined>().is_some()
                    || super::is_measure_preempted(&e)
                    || super::is_measure_setup_failed(&e) =>
            {
                settle(started);
                return DeepOutcome::Deferred(e);
            }
            Err(e) => {
                settle(started);
                return DeepOutcome::Failed(e);
            }
        }
    }
    settle(started);
    match shortage {
        // One fits this host, but not now: the job waits for it.
        Some(e) => DeepOutcome::Deferred(e),
        None => DeepOutcome::NotRun("no deep check of this job fits this host's memory"),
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
        Some(r) => r.precompiles_unchecked || (full_wanted && !r.fully_checked),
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

    /// Keeps `v` for `k`; a record of a deep check is not replaced by a measurement's alone, nor
    /// one that was fully checked by one that was not.
    pub(crate) fn insert(&mut self, k: VerdictKey, v: CheckRecord) {
        if let Some(old) = self.map.get_mut(&k) {
            if !(old.deep_done && !v.deep_done) && !(old.fully_checked && !v.fully_checked) {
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

/// Records what the checks of `(program, elf, input_hash)` found: its measurement's (`s`) and the
/// deep check's that followed it (`deep`), if one ran and passed. A deep check whose identity is not
/// the measurement's is not counted (its verdict holds for other options).
pub(crate) fn note_summary(
    program: B256,
    elf: B256,
    input_hash: B256,
    s: &Sp1CheckSummary,
    deep: Option<&Sp1CheckSummary>,
) {
    if s.identity.is_empty() {
        return;
    }
    *IDENTITY.lock().unwrap_or_else(|p| p.into_inner()) = s.identity.clone();
    let record = match deep.filter(|d| d.identity == s.identity) {
        Some(d) => CheckRecord::with_deep(s, d),
        None => CheckRecord::of(s),
    };
    VERDICTS.lock().unwrap_or_else(|p| p.into_inner()).insert(
        VerdictKey {
            identity: s.identity.clone(),
            program,
            elf,
            input_hash,
        },
        record,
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
    fn a_measurement_runs_the_cheap_layers_only() {
        let cfg = Sp1PreclaimConfig::default();
        let p = plan_request(&cfg);
        assert_eq!(p.request.threads, 0, "every logical CPU");
        assert_eq!(p.request.max_core_shards, cfg.shape_shard_cap);
        assert!(!p.request.all_precompile_codes);
        assert!(p.extra_timeout < Duration::from_secs(30));
        let all = Sp1PreclaimConfig {
            precompile_codes: PrecompileCodes::All,
            ..cfg
        };
        assert!(plan_request(&all).request.all_precompile_codes);
    }

    const GIB: u64 = 1024 * 1024 * 1024;

    /// A job of `full_cpu` CPU-seconds of full check at 402M, one record holding `record_gib`,
    /// with `checked` precompile events of the checked codes.
    fn predicted(full_cpu: f64, record_gib: u64, checked: u64) -> DeepPrediction {
        DeepPrediction {
            precompile_events: checked,
            checked_precompile_events: checked,
            full_check_tier: 402_653_184,
            full_check_cpu_secs: full_cpu,
            full_check_record_bytes: record_gib * GIB,
        }
    }

    fn inputs(band: u32, threads: u32, proving: bool, left: f64) -> DeepInputs {
        DeepInputs {
            band_cpu_secs: band,
            threads,
            proving,
            allowance_left: left,
            exec_secs: 5.0,
        }
    }

    #[test]
    fn a_deep_check_tries_the_most_records_then_fewer_then_the_precompile_layer() {
        let cfg = Sp1PreclaimConfig::default();
        let p = predicted(140.0, 4, 1_000);
        let a = plan_deep(&cfg, &inputs(150, 32, false, f64::INFINITY), Some(&p));
        // The full check with two records, then one, then the precompile layer alone.
        assert_eq!(a.len(), 3, "{a:?}");
        assert_eq!(a[0].request.full_check_records, 2);
        assert_eq!(a[1].request.full_check_records, 1);
        for full in &a[..2] {
            assert!(
                !full.request.precompile_check,
                "the full check covers the precompiles"
            );
            assert_eq!(full.request.full_check_cpu_secs, 150);
        }
        assert!(a[2].request.precompile_check && a[2].request.full_check_cpu_secs == 0);
        // Each reserved from the prediction: the base and its records, a margin on top.
        let two = zkminer_prover_protocol::sp1_check::full_check_peak_bytes(2, 4 * GIB);
        assert_eq!(
            a[0].deep_bytes,
            zkminer_prover::memory::sp1_deep_check_bytes(two)
        );
        assert!(a[1].deep_bytes < a[0].deep_bytes);
        // Under 12 GiB with two records, under 8 GiB with one.
        assert!(a[0].deep_bytes < 12 * GIB && a[1].deep_bytes < 8 * GIB);
        // One record is slower; its timeout and wall time say so.
        assert!(a[1].predicted_wall > a[0].predicted_wall);
        assert!(a[1].extra_timeout > a[0].extra_timeout);
        // Its execution again is counted in its CPU and its wall time.
        assert!(a[0].predicted_cpu_secs >= 140.0 + 5.0 * 32.0);
        assert!(a[0].predicted_wall.as_secs_f64() >= DEEP_CHECK_SETUP_SECS + 5.0);
        // Its precompile layer is capped at the events the measurement saw.
        assert_eq!(a[2].request.precompile_event_cap, 1_000);
    }

    #[test]
    fn a_deep_check_is_bounded_by_its_band_the_allowance_and_the_wall() {
        let cfg = Sp1PreclaimConfig::default();
        // Over its band: no full check; no precompile events either: nothing.
        let over = predicted(900.0, 4, 0);
        assert!(plan_deep(&cfg, &inputs(150, 32, false, f64::INFINITY), Some(&over)).is_empty());
        // The trust band holds its CPU, but not the wall bound: 900 / 8 + 15 s is past 90 s.
        assert!(plan_deep(&cfg, &inputs(1_200, 32, false, f64::INFINITY), Some(&over)).is_empty());
        let mid = predicted(500.0, 4, 0);
        let a = plan_deep(&cfg, &inputs(1_200, 32, false, f64::INFINITY), Some(&mid));
        // 500 / 8 + 15 = 77.5 s fits with two records; with one, 500 / 5.6 + 15 = 104 s does not.
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].request.full_check_records, 2);
        // While a proof runs it gets half the CPU: neither fits.
        assert!(plan_deep(&cfg, &inputs(1_200, 32, true, f64::INFINITY), Some(&mid)).is_empty());
        // What is left of the allowance bounds it.
        assert!(plan_deep(&cfg, &inputs(1_200, 32, false, 400.0), Some(&mid)).is_empty());
        // The full check off: the precompile layer alone, within its own CPU.
        let off = Sp1PreclaimConfig {
            full_check: FullCheck::Off,
            ..cfg.clone()
        };
        let pre = predicted(10.0, 4, 100_000);
        let a = plan_deep(&off, &inputs(0, 32, false, f64::INFINITY), Some(&pre));
        assert_eq!(a.len(), 1);
        assert!(a[0].request.precompile_check);
        assert_eq!(
            a[0].deep_bytes,
            zkminer_prover::memory::sp1_deep_check_bytes(
                100_000 * zkminer_prover_protocol::sp1_check::PRECOMPILE_CHECK_BYTES_PER_EVENT
            )
        );
        // Past `precompile_check_cpu_secs` (300 CPU-s: about 176k events): not run.
        let many = predicted(10.0, 4, 200_000);
        assert!(plan_deep(&off, &inputs(0, 32, false, f64::INFINITY), Some(&many)).is_empty());
        // Nothing known: nothing to run.
        assert!(plan_deep(&cfg, &inputs(150, 32, false, f64::INFINITY), None).is_empty());
    }

    fn summary(deep: Option<DeepPrediction>) -> Sp1CheckSummary {
        Sp1CheckSummary {
            identity: "0.1.0+sp1-a/x".into(),
            precompile_capped: false,
            precompile_events: 0,
            full_check: zkminer_prover_protocol::sp1_check::FullCheckOutcome::NotAsked,
            tiers: Vec::new(),
            check_secs: 2.0,
            full_check_secs: 0.0,
            threads: 4,
            precompile_checked: false,
            deep,
        }
    }

    #[test]
    fn a_record_says_what_the_measurement_and_the_deep_check_left_unchecked() {
        use zkminer_prover_protocol::sp1_check::FullCheckOutcome;
        // The measurement alone: precompile events of the checked codes are unchecked; none, not.
        let m = summary(Some(predicted(10.0, 1, 5)));
        let r = CheckRecord::of(&m);
        assert!(r.precompiles_unchecked && !r.fully_checked && !r.deep_done);
        assert!(!CheckRecord::of(&summary(Some(predicted(10.0, 1, 0)))).precompiles_unchecked);
        // No prediction: as unchecked (fail closed).
        assert!(CheckRecord::of(&summary(None)).precompiles_unchecked);
        // The full check passed: everything checked.
        let full = Sp1CheckSummary {
            full_check: FullCheckOutcome::Passed,
            deep: None,
            ..m.clone()
        };
        let r = CheckRecord::with_deep(&m, &full);
        assert!(r.fully_checked && !r.precompiles_unchecked && r.deep_done);
        assert_eq!(r.cpu_secs, 16.0);
        // The precompile layer alone passed.
        let pre = Sp1CheckSummary {
            precompile_checked: true,
            deep: None,
            ..m.clone()
        };
        let r = CheckRecord::with_deep(&m, &pre);
        assert!(!r.fully_checked && !r.precompiles_unchecked);
        // It stopped at its cap: unchecked.
        let capped = Sp1CheckSummary {
            precompile_capped: true,
            deep: None,
            ..m.clone()
        };
        assert!(CheckRecord::with_deep(&m, &capped).precompiles_unchecked);
    }

    fn record(full: bool, unchecked: bool) -> CheckRecord {
        CheckRecord {
            fully_checked: full,
            precompiles_unchecked: unchecked,
            cpu_secs: 10.0,
            worst_tier_ratio: 1.0,
            deep_done: full,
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
