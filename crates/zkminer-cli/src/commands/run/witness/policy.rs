//! The pure decisions of the witness path (docs/witness-construction-jobs.md §5.2 step 7, §15.2,
//! §16, §17.2): routing, verdict lifetimes, the artifact budget, the reservation, the proving-time
//! estimate and its fits (the watchdog, the deadline), prove resources, which cards may prove a
//! bundle, pin evidence, and the post-lock failure tallies. No I/O, so each is unit-tested here.

#[cfg(any(target_os = "linux", windows, test))]
use std::collections::HashMap;
use std::time::Duration;

#[cfg(any(target_os = "linux", windows, test))]
use alloy::primitives::{keccak256, Address, B256, U256};
#[cfg(any(target_os = "linux", windows, test))]
use zkminer_chain::claimability::NotClaimable;
#[cfg(any(target_os = "linux", windows, test))]
use zkminer_chain::governance::GateRefusal;
#[cfg(any(target_os = "linux", windows, test))]
use zkminer_witness::verdict::{PostLockFailureClass, Retry, SkipReason};

// ── routing ───────────────────────────────────────────────────────────────────

/// Whether `input_data` is a witness-construction job's (`WITNESS_JOB_TAG_V1 ‖ envelope`, §7.1).
pub(crate) fn is_witness_input(input_data: &[u8]) -> bool {
    zkminer_witness::envelope::classify(input_data).is_some()
}

/// Phase-1 admission (§17.3): allowlist mode. Only a caller listed in `[witness] callers` is
/// simulated; open admission is refused by the config's validation in this release.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn caller_admitted(callers: &[Address], caller: Address) -> bool {
    callers.contains(&caller)
}

/// How long a witness job this host does not serve is set aside: ranked last in the Open set and
/// skipped by the candidate loop, as the inline path sets aside a job it cannot claim on a verdict
/// that lasts (`DETERMINISTIC_SKIP_TTL`). For a witness job with no runtime here, a caller not on
/// `[witness] callers`, journal-bound jobs off, or a caller over its post-lock failure limit: a
/// flood of high-priced witness jobs nobody here serves must not hold the Open set's top slots.
pub(crate) const UNSERVED_SET_ASIDE: Duration = Duration::from_secs(600);
/// The set-aside while witness serving is off here (its self-tests not passed yet, or failing): an
/// allowlisted caller's job is looked at again soon after serving comes back.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const SERVING_OFF_SET_ASIDE: Duration = Duration::from_secs(60);

/// Why no new witness work of `backend` (the job's: `risc0` or `sp1`) may start now, though nothing
/// is wrong with any job: the miner drives held locks only, the operator paused claiming, a
/// benchmark holds the cards (`benchmark`: `MinerState::benchmark_hold`, which holds inline claims
/// too), or the operator switched that backend off (`backend_off`). Routing sets a witness job
/// aside for as long as serving is off then; a task already running re-checks before each step.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn claims_held_reason(
    held_locks_only: bool,
    paused: bool,
    benchmark: Option<&'static str>,
    backend_off: bool,
    backend: &str,
) -> Option<&'static str> {
    if held_locks_only {
        Some("the miner drives held locks only")
    } else if paused {
        Some("claiming is paused")
    } else if let Some(why) = benchmark {
        Some(why)
    } else if backend_off && backend == zkminer_prover_protocol::BACKEND_SP1 {
        Some("SP1 is switched off")
    } else if backend_off {
        Some("risc0 is switched off")
    } else {
        None
    }
}

/// The longest single set-aside: a verdict that lasts longer (a post-lock verdict lasts until its
/// job is terminal) sets its job aside again when this one ends.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const MAX_SET_ASIDE: Duration = Duration::from_secs(24 * 3600);

/// The set-aside for a job whose verdict holds until `until` (unix seconds) at `now`: the rest of
/// the verdict, at most [`MAX_SET_ASIDE`] (an `Instant` cannot hold "until the job is terminal").
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn verdict_set_aside(until: u64, now: u64) -> Duration {
    Duration::from_secs(until.saturating_sub(now)).min(MAX_SET_ASIDE)
}

// ── verdicts (§15.2, §16) ─────────────────────────────────────────────────────

/// How long a final verdict (no retry left, or one that never retries) is kept: long enough that a
/// permanently bad job is not simulated again while it can still be locked (a job's whole window
/// is at most 7 days), short enough that the store does not keep it forever. Verdicts of a terminal
/// job are dropped with its bundles.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const VERDICT_FINAL_TTL_SECS: u64 = 8 * 24 * 3600;
/// `Retry::OnHostChange`: the outcome cannot change before this host's configuration or build does;
/// a restart re-reads the configuration, and this bounds how long a change made otherwise waits.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const VERDICT_HOST_CHANGE_TTL_SECS: u64 = 3600;
/// `Retry::Deferred`: not a judgement of the job, looked at again soon.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const VERDICT_DEFERRED_TTL_SECS: u64 = 60;
/// `Retry::Backoff`: the first wait, doubled per attempt, capped.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const VERDICT_BACKOFF_BASE_SECS: u64 = 30;
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const VERDICT_BACKOFF_MAX_SECS: u64 = 3600;
/// `Retry::OnceJittered`: the one retry waits this long plus up to `VERDICT_JITTER_SECS`.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const VERDICT_RETRY_MIN_SECS: u64 = 60;
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const VERDICT_JITTER_SECS: u64 = 120;

/// What to persist for a skip: the attempt count, how long the verdict holds, and whether it is
/// final (no retry left).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) struct VerdictPlan {
    pub attempts: u8,
    pub ttl_secs: u64,
    pub final_verdict: bool,
}

/// Whether `reason` judges nothing of the job (a deferral, or a refusal that holds until this host
/// changes): it takes no attempt and carries the count through unchanged.
#[cfg(any(target_os = "linux", windows, test))]
fn counts_nothing(reason: SkipReason) -> bool {
    matches!(
        reason.verdict().retry,
        Retry::Deferred | Retry::OnHostChange
    )
}

/// The reason a count is kept under: a guest failure and a binding mismatch are one (both judge the
/// caller's guest or builder once retried), so a builder taking turns between them is judged under
/// that budget, not only by the cross-reason limit (which blames no caller).
#[cfg(any(target_os = "linux", windows, test))]
fn count_class(reason: SkipReason) -> SkipReason {
    match reason {
        SkipReason::BindingMismatch => SkipReason::GuestFailed,
        r => r,
    }
}

/// A failed simulation of the job (a builder or guest run that judged it), whatever its reason.
#[cfg(any(target_os = "linux", windows, test))]
fn simulation_failure(reason: SkipReason) -> bool {
    matches!(
        reason,
        SkipReason::GuestFailed
            | SkipReason::BindingMismatch
            | SkipReason::BuilderTransient
            | SkipReason::BuilderSourceLagging
    )
}

/// After this many failed simulations of a job, whatever their reasons, the next one is final: a
/// builder that alternates two kinds of failure must not be simulated for the job's whole life.
/// Above every one reason's own budget (`BuilderSourceLagging` retries six times), so it ends only
/// failures of more than one kind.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const SIMULATION_FAILURE_LIMIT: u8 = 7;

/// After this many backoff verdicts of a job, whatever their reasons, the next is final: two
/// backoff reasons taking turns each start their own count over.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const BACKOFF_VERDICT_LIMIT: u8 = 12;

/// What a new verdict builds on: the attempts of its own reason, the reason they count, and the
/// job's failed simulations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) struct Carry {
    pub prior: u8,
    pub count_of: Option<SkipReason>,
    pub simulation_failures: u8,
    /// The job's backoff verdicts, this one included when it is one.
    pub backoff_verdicts: u8,
}

/// [`Carry`] for a verdict of `reason` after the job's last one (`stored`). A count is of one
/// reason: a reason that ends at a number of attempts does not inherit those another reason spent
/// (an endpoint's timeout then a stale node's guest failure is one failure of each, not two), and a
/// verdict that counts nothing (a deferral, a host change) is recorded on top without changing what
/// the count is of. Failed simulations add up whatever their reasons.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn carry(
    stored: Option<&zkminer_witness::verdict::VerdictRecord>,
    reason: SkipReason,
) -> Carry {
    let backoff = u8::from(matches!(reason.verdict().retry, Retry::Backoff { .. }));
    let Some(s) = stored else {
        return Carry {
            prior: 0,
            count_of: (!counts_nothing(reason)).then_some(reason),
            simulation_failures: u8::from(simulation_failure(reason)),
            backoff_verdicts: backoff,
        };
    };
    let count_of = s
        .count_of
        .or((!counts_nothing(s.reason)).then_some(s.reason));
    if counts_nothing(reason) {
        return Carry {
            prior: s.attempts,
            count_of,
            simulation_failures: s.simulation_failures,
            backoff_verdicts: s.backoff_verdicts,
        };
    }
    Carry {
        prior: if count_of.map(count_class) == Some(count_class(reason)) {
            s.attempts
        } else {
            0
        },
        count_of: Some(reason),
        simulation_failures: s
            .simulation_failures
            .saturating_add(u8::from(simulation_failure(reason))),
        backoff_verdicts: s.backoff_verdicts.saturating_add(backoff),
    }
}

/// How long a witness job is set aside after a refusal for a condition that passes on its own
/// ([`passes_on_its_own`]): the inline path's set-aside for a job it cannot claim now.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const PASSING_SET_ASIDE_SECS: u64 = 600;

/// Whether a refusal of `reason` by a gate before the claim that judged no run of the job's builder
/// or guest (the descriptor read, the chain gates, the claim gate) is for a condition that passes
/// on its own and costs a few reads to look at again: host RAM or commit in use, a price still
/// rising, fees, free stake our own locks hold, an endpoint, the DA backlog, the retention store's
/// room, an internal error. Such a refusal sets the job aside ([`passing_plan`]) rather than
/// spending an attempt: after eight looks in about an hour it was final for 8 days, longer than any
/// job lives, whatever the condition did meanwhile.
///
/// Named one by one, not every backoff reason: an ELF that could not be fetched
/// (`ElfUnavailable`, refused at the static gates too) keeps its backoff and its end, since each
/// look downloads it again, outside the day's fetch allowances (a requester whose ELF source keeps
/// failing would have had it downloaded every ten minutes for the life of the job).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn passes_on_its_own(reason: SkipReason) -> bool {
    matches!(
        reason,
        SkipReason::ProveResources
            | SkipReason::BelowReservation
            | SkipReason::NotClaimable
            | SkipReason::OperatorEndpoint
            | SkipReason::FulfilDaTooLarge
            | SkipReason::RetentionFull
            | SkipReason::HostInternal
    )
}

/// The verdict of a refusal that [`passes_on_its_own`]: no attempt, never final, looked at again
/// in [`PASSING_SET_ASIDE_SECS`]; what the job's earlier verdicts counted (`stored`) carries on
/// unchanged, as a deferral's does.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn passing_plan(
    stored: Option<&zkminer_witness::verdict::VerdictRecord>,
) -> (Carry, VerdictPlan) {
    let carry = match stored {
        Some(s) => Carry {
            prior: s.attempts,
            count_of: s
                .count_of
                .or((!counts_nothing(s.reason)).then_some(s.reason)),
            simulation_failures: s.simulation_failures,
            backoff_verdicts: s.backoff_verdicts,
        },
        None => Carry {
            prior: 0,
            count_of: None,
            simulation_failures: 0,
            backoff_verdicts: 0,
        },
    };
    (
        carry,
        VerdictPlan {
            attempts: carry.prior,
            ttl_secs: PASSING_SET_ASIDE_SECS,
            final_verdict: false,
        },
    )
}

/// [`verdict_plan`] on a [`Carry`]: also final once the job's failed simulations reach
/// [`SIMULATION_FAILURE_LIMIT`].
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn plan_with(reason: SkipReason, carry: Carry, jitter: f64) -> VerdictPlan {
    let mut plan = verdict_plan(reason, carry.prior, jitter);
    if plan.final_verdict {
        return plan;
    }
    let final_plan = VerdictPlan {
        attempts: plan.attempts,
        ttl_secs: VERDICT_FINAL_TTL_SECS,
        final_verdict: true,
    };
    if simulation_failure(reason) && carry.simulation_failures >= SIMULATION_FAILURE_LIMIT {
        return final_plan;
    }
    if matches!(reason.verdict().retry, Retry::Backoff { .. }) {
        if carry.backoff_verdicts >= BACKOFF_VERDICT_LIMIT {
            return final_plan;
        }
        // The wait doubles with the job's backoff verdicts too, whatever their reasons.
        let shift = u32::from(carry.backoff_verdicts.saturating_sub(1)).min(16);
        plan.ttl_secs = plan
            .ttl_secs
            .max((VERDICT_BACKOFF_BASE_SECS << shift).min(VERDICT_BACKOFF_MAX_SECS));
    }
    plan
}

/// The verdict to persist for `reason`, after `prior_attempts` earlier skips of the job recorded in
/// the store (an expired verdict still carries its count). `jitter` is a uniform draw in `[0, 1)`
/// for the one jittered retry. While a verdict holds, the job is neither simulated nor claimed.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn verdict_plan(reason: SkipReason, prior_attempts: u8, jitter: f64) -> VerdictPlan {
    // A deferral is no judgement of the job and takes no attempt: the backoff reasons end at a
    // number of attempts (a job waiting minutes for collateral room, looked at every 10 s,
    // otherwise used them all up and the next transient refusal set it aside for days). Nor does a
    // refusal that holds until the host changes, looked at every hour for as long as the job is
    // open.
    if matches!(reason.verdict().retry, Retry::Deferred) {
        return VerdictPlan {
            attempts: prior_attempts,
            ttl_secs: VERDICT_DEFERRED_TTL_SECS,
            final_verdict: false,
        };
    }
    if matches!(reason.verdict().retry, Retry::OnHostChange) {
        return VerdictPlan {
            attempts: prior_attempts,
            ttl_secs: VERDICT_HOST_CHANGE_TTL_SECS,
            final_verdict: false,
        };
    }
    let attempts = prior_attempts.saturating_add(1);
    let final_plan = VerdictPlan {
        attempts,
        ttl_secs: VERDICT_FINAL_TTL_SECS,
        final_verdict: true,
    };
    match reason.verdict().retry {
        Retry::Never => final_plan,
        Retry::OnceJittered if attempts >= 2 => final_plan,
        Retry::OnceJittered => {
            let j = if jitter.is_finite() {
                jitter.clamp(0.0, 1.0)
            } else {
                0.0
            };
            VerdictPlan {
                attempts,
                ttl_secs: VERDICT_RETRY_MIN_SECS + (j * VERDICT_JITTER_SECS as f64) as u64,
                final_verdict: false,
            }
        }
        Retry::Backoff { max_attempts } if attempts >= max_attempts => final_plan,
        Retry::Backoff { .. } => {
            let shift = u32::from(attempts.saturating_sub(1)).min(16);
            VerdictPlan {
                attempts,
                ttl_secs: (VERDICT_BACKOFF_BASE_SECS << shift).min(VERDICT_BACKOFF_MAX_SECS),
                final_verdict: false,
            }
        }
        Retry::OnHostChange => VerdictPlan {
            attempts,
            ttl_secs: VERDICT_HOST_CHANGE_TTL_SECS,
            final_verdict: false,
        },
        Retry::Deferred => VerdictPlan {
            attempts,
            ttl_secs: VERDICT_DEFERRED_TTL_SECS,
            final_verdict: false,
        },
    }
}

/// The `expires_at` of a verdict that lasts until its job is terminal on chain: a post-lock verdict.
/// An Open job never expires on chain (only a fulfil, a cancel or the reopen limit end it), so a TTL
/// would lapse while the job can still be locked again. Never dropped by expiry; the store pass drops
/// it once an authoritative read shows the job terminal (with the job's bundles).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const VERDICT_UNTIL_TERMINAL: u64 = u64::MAX;

/// When a verdict of `reason` recorded at `now` under a plan of `ttl_secs` expires: a post-lock
/// verdict lasts until its job is terminal, every other one its plan's TTL.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn verdict_expires_at(reason: SkipReason, ttl_secs: u64, now: u64) -> u64 {
    if reason == SkipReason::PostLockFailure {
        VERDICT_UNTIL_TERMINAL
    } else {
        now.saturating_add(ttl_secs)
    }
}

/// Whether a stored verdict record is a job's post-lock verdict, which lasts until the job is
/// terminal (the post-lock tallies share its reason, never its expiry).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn lasts_until_terminal(reason: SkipReason, expires_at: u64) -> bool {
    reason == SkipReason::PostLockFailure && expires_at == VERDICT_UNTIL_TERMINAL
}

/// The `expires_at` at or below which a persisted verdict is deleted, at `now`: only verdicts expired
/// for a whole final-verdict lifetime. An expired verdict no longer holds its job back, but its
/// attempt count is what the job's next skip builds on (a one-retry verdict is final on the second
/// failure, a back-off counts to its limit); deleting it at expiry restarted that count every time,
/// and a job that keeps failing was simulated again forever.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn verdict_drop_cutoff(now: u64) -> u64 {
    now.saturating_sub(VERDICT_FINAL_TTL_SECS)
}

/// What deriving the guest ELF's image id before a simulation says about the job (§5.2 step 3): the
/// id equals `program_id`, or a verdict. `derivation_unavailable`: the derivation could not run just
/// now (no measure worker came free in time), which is this host's busy capacity, a deferred
/// verdict that never becomes final (the job is looked at again soon), never a judgement of the ELF.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn elf_image_id_outcome(
    derived: Option<B256>,
    program_id: B256,
    derivation_unavailable: bool,
) -> Result<(), (SkipReason, String)> {
    match derived {
        Some(id) if id == program_id => Ok(()),
        Some(id) => Err((
            SkipReason::ElfImageIdMismatch,
            format!("the ELF's image id is {id}"),
        )),
        None if derivation_unavailable => Err((
            SkipReason::HostBusy,
            "the ELF's image id could not be derived now (no risc0 measure worker came free)"
                .into(),
        )),
        None => Err((
            SkipReason::ElfImageIdMismatch,
            "the ELF is not one risc0 derives an image id for".into(),
        )),
    }
}

/// A claimability refusal as a §16 verdict. Every refusal is state that moves on its own (a pause,
/// a window, a cooldown, stake), so all are `NotClaimable` (retried with back-off); a read that
/// failed is the operator's endpoint.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn not_claimable_reason(nc: &NotClaimable) -> SkipReason {
    match nc {
        NotClaimable::Unreadable(_) => SkipReason::OperatorEndpoint,
        _ => SkipReason::NotClaimable,
    }
}

/// A governance refusal as a §16 verdict: an unsynced or stale watcher is this host's state; every
/// other refusal (a pause, a disable, a pending swap or upgrade, a cancel or bid) is the chain's.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn gate_refusal_reason(r: &GateRefusal) -> SkipReason {
    match r {
        GateRefusal::NotSynced | GateRefusal::Stale => SkipReason::HostInternal,
        _ => SkipReason::NotClaimable,
    }
}

// ── the artifact budget ───────────────────────────────────────────────────────

/// The per-job budget for a `hemi-code` artifact read (§13.4 step 3), shared with `zkminer
/// simulate` and the publisher.
#[cfg(any(target_os = "linux", windows))]
pub(crate) use zkminer_witness::manifest::ArtifactBudget;

// ── the reservation (§17.2, simplified) ───────────────────────────────────────

/// Gas a `claimJob` transaction is budgeted at in the reservation.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const CLAIM_GAS: u64 = 400_000;
#[cfg(any(target_os = "linux", windows, test))]
const WEI_PER_HEMI: f64 = 1e18;

/// The terms of §17.2's reservation this release computes.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) struct ReservationInputs {
    /// The fulfil's gas limit (the formula's, at least the configured floor).
    pub fulfil_gas: u64,
    /// `maxFeePerGas` the claim and the fulfil are expected to pay, wei.
    pub max_fee_per_gas: u128,
    /// `[witness] hemi_per_eth`.
    pub hemi_per_eth: f64,
    /// Seconds of proving expected (the deadline estimate's).
    pub prove_secs: f64,
    /// Seconds of simulation (builder wall time including compilation, plus guest execution).
    pub simulation_secs: f64,
    /// GiB-hours the bundle is expected to be retained.
    pub retained_gib_hours: f64,
    /// `[witness] unit_prices`, HEMI.
    pub cpu_second_hemi: f64,
    pub gib_hour_retained_hemi: f64,
    /// `[witness] k`.
    pub k: f64,
}

/// The reservation in HEMI wei (§17.2), simplified for Phase 1 and documented as such:
///
/// ```text
/// (claim gas + fulfil gas) x maxFeePerGas x HEMI_PER_ETH x 1.25
///   + prove seconds x cpu_second_hemi
///   + k x (simulation seconds x cpu_second_hemi + GiB-hours retained x gib_hour_retained_hemi)
/// ```
///
/// - The fulfil's L1 (DA) fee is not priced separately: Hemi's L1 fee per estimated DA byte is
///   tiny next to the L2 gas at the expected tip, and the claim gate already holds the exact fulfil
///   under the operator's DA cap. The 1.25 factor covers it.
/// - The callback's gas is inside the fulfil gas formula (`callbackGasLimit`, 200k when 0), whether
///   or not the callback contract has code.
/// - Proving is priced by the one CPU-second unit price, at the deadline estimate's seconds;
///   provider overage units are not counted (Phase 1 serves allowlisted callers' jobs, whose
///   sources the operator provisions).
/// - P̂(win) = 1: allowlist mode (§17.2), so the simulation term is not divided.
///
/// A non-finite or negative input counts as zero; the result saturates.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn reservation_wei(r: &ReservationInputs) -> u128 {
    let nn = |v: f64| if v.is_finite() && v > 0.0 { v } else { 0.0 };
    let gas = (CLAIM_GAS.saturating_add(r.fulfil_gas)) as f64 * r.max_fee_per_gas as f64;
    let gas_hemi_wei = gas * nn(r.hemi_per_eth) * 1.25;
    let prove = nn(r.prove_secs) * nn(r.cpu_second_hemi) * WEI_PER_HEMI;
    let simulation = nn(r.k)
        * (nn(r.simulation_secs) * nn(r.cpu_second_hemi)
            + nn(r.retained_gib_hours) * nn(r.gib_hour_retained_hemi))
        * WEI_PER_HEMI;
    let total = gas_hemi_wei + prove + simulation;
    if total >= u128::MAX as f64 {
        u128::MAX
    } else {
        total.ceil() as u128
    }
}

// ── the proving-time estimate (§5.2 step 7: "prove time leaves a margin before D") ──────────

/// Seconds allowed for the lock transaction to be mined after the gate.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const CLAIM_MINE_ALLOWANCE_SECS: u64 = 60;
/// Seconds of a risc0 proof on a GPU card that do not scale with cycles when its benchmark measured
/// no Groth16 wrap (or it has no row): a GPU wraps in seconds; this covers a cold proving key and a
/// slow card.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const RISC0_GROTH16_ALLOWANCE_SECS: u64 = 120;
/// The same for a CPU slot with no measured wrap: on a CPU the Groth16 path (the succinct lift, the
/// `identity_p254` recursion and the shrink-wrap) takes minutes, whatever the guest — 337 s of a
/// 359 s proof of a 32k-cycle guest on an idle 32-core host; the same proof took 859 s beside other
/// heavy builds (a debug worker, 2026-11-16). A benchmarked CPU slot uses its measured wrap instead.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const RISC0_CPU_PROOF_ALLOWANCE_SECS: u64 = 900;
/// The cycles-per-second floor of a CPU slot with no benchmark row (the GPU floor is the inline
/// path's `risc0_conservative_cps`).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const RISC0_CPU_CONSERVATIVE_CPS: f64 = 10_000.0;
/// A measured wrap is budgeted at this multiple of the measurement...
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const MEASURED_WRAP_FACTOR: f64 = 2.0;
/// ...and never below this.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const MEASURED_WRAP_FLOOR_SECS: u64 = 30;

/// The seconds of one card's proof that do not scale with cycles: its benchmark's measured Groth16
/// wrap (`DeviceBenchmark::wrap_secs`) with headroom, else the allowance for its kind.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn fixed_allowance_secs(measured_wrap_secs: Option<f64>, cpu: bool) -> u64 {
    match measured_wrap_secs.filter(|w| w.is_finite() && *w > 0.0) {
        Some(w) => ((w * MEASURED_WRAP_FACTOR).ceil() as u64).max(MEASURED_WRAP_FLOOR_SECS),
        None if cpu => RISC0_CPU_PROOF_ALLOWANCE_SECS,
        None => RISC0_GROTH16_ALLOWANCE_SECS,
    }
}

/// How a witness proof's time is planned: the slowest rate among the cards that may prove it, the
/// largest fixed allowance among them, and the operator's `deadline_safety_margin`.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) struct ProvePlan {
    /// Cycles per second (each card's benchmarked rate at its size, else the floor for its kind).
    pub cps: f64,
    /// [`fixed_allowance_secs`], the largest over the cards.
    pub fixed_secs: u64,
    /// `[prover] deadline_safety_margin`, at least 1.
    pub margin: f64,
}

#[cfg(any(target_os = "linux", windows, test))]
impl ProvePlan {
    /// The plan over cards given as `(cycles/s, fixed seconds)`; `None` without any.
    #[cfg(any(target_os = "linux", windows, test))]
    pub(crate) fn over(cards: impl IntoIterator<Item = (f64, u64)>, margin: f64) -> Option<Self> {
        let mut plan: Option<ProvePlan> = None;
        let margin = if margin.is_finite() && margin >= 1.0 {
            margin
        } else {
            1.0
        };
        for (cps, fixed) in cards {
            let cps = if cps.is_finite() && cps >= 1.0 {
                cps
            } else {
                1.0
            };
            plan = Some(match plan {
                None => ProvePlan {
                    cps,
                    fixed_secs: fixed,
                    margin,
                },
                Some(p) => ProvePlan {
                    cps: p.cps.min(cps),
                    fixed_secs: p.fixed_secs.max(fixed),
                    margin,
                },
            });
        }
        plan
    }
}

/// One card that may prove a witness job, and its proof's plan there.
#[derive(Debug, Clone, PartialEq)]
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) struct CardPlan {
    /// Its benchmark device id (`gpu0`, `gpu-rocm1`, `cpu`), as the dispatcher's `JobCards` name it.
    pub device: String,
    /// Cycles per second at its size (its benchmark row, else the floor for its kind).
    pub cps: f64,
    /// [`fixed_allowance_secs`] for it.
    pub fixed_secs: u64,
}

#[cfg(any(target_os = "linux", windows, test))]
impl CardPlan {
    /// The plan for a proof on this card alone.
    #[cfg(any(target_os = "linux", windows, test))]
    pub(crate) fn plan(&self, margin: f64) -> ProvePlan {
        let margin = if margin.is_finite() && margin >= 1.0 {
            margin
        } else {
            1.0
        };
        ProvePlan::over([(self.cps, self.fixed_secs)], margin).unwrap_or(ProvePlan {
            cps: 1.0,
            fixed_secs: self.fixed_secs,
            margin,
        })
    }
}

/// The cards a witness proof of `cycles` (its execute taking `execute_secs`) may run on: each whose own
/// estimate ([`estimate_prove_secs`] on its plan alone) fits the per-attempt watchdog and passes
/// `fits_window` (the job's deadline gate), fastest first. The job is sized on the slowest of these
/// ([`ProvePlan::over`]) and the dispatcher sends it to no other card, so a slow card neither caps
/// the jobs a faster one can take nor takes one it cannot finish. Empty when no card can.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn eligible_cards(
    cards: &[CardPlan],
    margin: f64,
    cycles: u64,
    execute_secs: u64,
    proving_timeout_secs: u64,
    fits_window: impl Fn(u64) -> bool,
) -> Vec<CardPlan> {
    let mut eligible: Vec<CardPlan> = cards
        .iter()
        .filter(|c| {
            let need = estimate_prove_secs(cycles, &c.plan(margin), execute_secs);
            watchdog_admits(need, proving_timeout_secs) && fits_window(need)
        })
        .cloned()
        .collect();
    eligible.sort_by(|a, b| b.cps.total_cmp(&a.cps));
    eligible
}

/// The expected seconds of one proof attempt of a witness lock: its sized cycles at the plan's rate
/// plus the fixed allowance (the Groth16 wrap), both times the safety margin (as the inline gate
/// sizes a job: the fixed part slows down on a loaded host as much as the rest), plus the execute
/// allowance (three times the measured execute, as `execute_allowance_secs` grants inline jobs: the
/// prove executes again and replays segments).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn estimate_prove_secs(cycles: u64, plan: &ProvePlan, execute_secs: u64) -> u64 {
    let cps = if plan.cps.is_finite() && plan.cps >= 1.0 {
        plan.cps
    } else {
        1.0
    };
    let proving = ((cycles as f64 / cps + plan.fixed_secs as f64) * plan_margin(plan)).ceil();
    let proving = if proving >= u64::MAX as f64 {
        u64::MAX
    } else {
        proving as u64
    };
    proving.saturating_add(execute_secs.saturating_mul(3))
}

/// The plan's safety margin, at least 1.
#[cfg(any(target_os = "linux", windows, test))]
fn plan_margin(plan: &ProvePlan) -> f64 {
    if plan.margin.is_finite() && plan.margin >= 1.0 {
        plan.margin
    } else {
        1.0
    }
}

/// Whether one attempt of `prove_secs` finishes inside the per-attempt watchdog (the witness prove
/// runs under `[prover] proving_timeout_secs`): a proof the watchdog kills on every attempt is
/// released at a penalty, however long its window. The inline gate refuses at `>=` too.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn watchdog_admits(prove_secs: u64, proving_timeout_secs: u64) -> bool {
    prove_secs < proving_timeout_secs
}

/// Whether a lock taken now leaves the margin before `D` (§5.2 step 7): the proof (with the safety
/// margin, [`estimate_prove_secs`]), the lock's mining, one minimum attempt's slack and the fulfil
/// margin all fit in the job's `fulfillmentTimeout` window.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn deadline_fits(
    window_secs: u64,
    prove_secs: u64,
    fulfil_margin_secs: u64,
    min_attempt_secs: u64,
) -> bool {
    // An overflowing need never fits.
    prove_secs
        .checked_add(fulfil_margin_secs)
        .and_then(|n| n.checked_add(min_attempt_secs))
        .and_then(|n| n.checked_add(CLAIM_MINE_ALLOWANCE_SECS))
        .is_some_and(|need| need <= window_secs)
}

/// The host-derived maximum for `maxGuestCycles` when `[witness] max_guest_cycles` is unset: the
/// sized cycles one attempt can prove inside the watchdog at the plan's rate (beside its fixed
/// allowance, both with the margin, as [`estimate_prove_secs`] counts them), at most an hour of
/// proving, at most 2^34. Zero when the margined fixed allowance alone fills the watchdog: no witness
/// job can be proven here, and every one is refused at the static gates rather than simulated. The
/// claim gate then checks each job's measured cycles and execute.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn host_max_guest_cycles(plan: &ProvePlan, proving_timeout_secs: u64) -> u64 {
    host_max_guest_cycles_at(plan, proving_timeout_secs)
}

/// [`host_max_guest_cycles`] over the cards that may prove a witness job: the most any one of them can
/// prove inside the watchdog, since a job is proven on a card it fits ([`eligible_cards`]), not on the
/// slowest. Zero without a card.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn host_max_guest_cycles_over(
    cards: &[CardPlan],
    margin: f64,
    proving_timeout_secs: u64,
) -> u64 {
    cards
        .iter()
        .map(|c| host_max_guest_cycles_at(&c.plan(margin), proving_timeout_secs))
        .max()
        .unwrap_or(0)
}

#[cfg(any(target_os = "linux", windows, test))]
fn host_max_guest_cycles_at(plan: &ProvePlan, proving_timeout_secs: u64) -> u64 {
    const MAX: u64 = 1 << 34; // `zkminer_witness_host::pipeline::MAX_HOST_GUEST_CYCLES` (the host crate is not built on macOS)
    let cps = if plan.cps.is_finite() && plan.cps > 0.0 {
        plan.cps
    } else {
        0.0
    };
    // The watchdog admits an estimate strictly below it: (cycles / cps + fixed) x margin <= T - 1.
    let room =
        proving_timeout_secs.saturating_sub(1) as f64 / plan_margin(plan) - plan.fixed_secs as f64;
    let cycles = (room.max(0.0) * cps).min(cps * 3600.0);
    if cycles >= MAX as f64 {
        MAX
    } else {
        cycles.max(0.0) as u64
    }
}

/// `ZKMINER_RISC0_MAX_SESSION_CYCLES` as the risc0 prove worker reads it (it inherits the miner's
/// environment): `None` when unset, unparsable or zero.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn parse_session_cap(v: Option<&str>) -> Option<u64> {
    v.and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
}

/// Whether a proof of `cycles` (sized: segments padded to their power of two, at least what the
/// executor counts against its session limit) stays inside the operator's session cap.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn session_cap_admits(cycles: u64, cap: Option<u64>) -> bool {
    cap.is_none_or(|c| cycles <= c)
}

/// The time a held witness lock must be proven and fulfilled by: its deadline, or a pending
/// verifier swap's `readyAt` when that comes first (§5.5: a proof for the old verifier can then only
/// be released, so the miner acts before `readyAt`).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn proving_cutoff(lock_deadline: u64, switch_ready_at: Option<u64>) -> u64 {
    match switch_ready_at {
        Some(r) if r < lock_deadline => r,
        _ => lock_deadline,
    }
}

// ── prove resources ───────────────────────────────────────────────────────────

/// Free bytes kept on the segment filesystem beyond every reservation.
pub(crate) const SEGMENT_FLOOR_BYTES: u64 = 1 << 30;

/// Whether one more proof's segments (`needed`) fit the segment filesystem's `free` bytes beside
/// the `reserved` bytes of witness proofs already planned or running, keeping the floor.
pub(crate) fn segments_fit(needed: u64, reserved: u64, free: u64) -> bool {
    needed
        .saturating_add(reserved)
        .saturating_add(SEGMENT_FLOOR_BYTES)
        <= free
}

/// The segment bytes a proof of a bundle may write: the largest over its executed po2s (one proof
/// runs at one po2).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn segment_need(per_po2_segment_bytes: impl IntoIterator<Item = u64>) -> u64 {
    per_po2_segment_bytes.into_iter().max().unwrap_or(0)
}

/// Whether the ETH balance funds this claim and the fulfil of every lock held besides it (`held`)
/// and of this one, at `max_fee` per gas: the inline gate's funding check (`FUNDS-SHORT`), so a
/// witness lock is never taken on a key whose fulfils the node would refuse.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn funds_cover(balance: U256, fulfil_gas: u64, max_fee: u128, held: usize) -> bool {
    let fulfils = u128::from(fulfil_gas)
        .saturating_mul(max_fee)
        .saturating_mul(held as u128 + 1);
    let need = fulfils.saturating_add(u128::from(CLAIM_GAS).saturating_mul(max_fee));
    balance >= U256::from(need)
}

/// The locks held besides `jid`'s, from the journal's entries (`held`): `jid`'s own entry (this
/// claim's intent, or an earlier claim of it still unresolved) is this claim, whose fulfil
/// [`funds_cover`] counts once.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn fulfils_besides(held: impl IntoIterator<Item = B256>, jid: B256) -> usize {
    held.into_iter().filter(|j| *j != jid).count()
}

/// Whether a card is free now for one more witness lock: the inline jobs still needing a card and
/// the witness locks held here leave room under the concurrency cap. Without it a lock may still be
/// taken queued behind a busy card, when its window covers that wait (`take_card`): its proof goes
/// first in the card line, so inline work queued after it does not add to the wait.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn card_room(
    inline_needing: usize,
    witness_locks: usize,
    max_concurrent: usize,
) -> bool {
    inline_needing.saturating_add(witness_locks) < max_concurrent.max(1)
}

// ── which cards prove a bundle ────────────────────────────────────────────────

/// The cards (slot, its job po2) that may prove a bundle executed at `executed`, each at the
/// largest executed po2 that fits it (its own size or below: a smaller segment needs less of the
/// card). A card no executed po2 fits never proves it: a witness lock proves only at a po2 it
/// executed (§5.4, §18), with no fallback to an unexecuted size (inline jobs fall back to po2 20).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn witness_prove_sizes(cards: &[(String, u8)], executed: &[u32]) -> HashMap<String, u8> {
    cards
        .iter()
        .filter_map(|(slot, card_po2)| {
            let p = executed
                .iter()
                .copied()
                .filter(|p| *p <= u32::from(*card_po2))
                .max()?;
            Some((slot.clone(), u8::try_from(p).ok()?))
        })
        .collect()
}

// ── per-caller accounting (§16, Phase 1) ──────────────────────────────────────

/// Per-caller blame: final verdicts that count against the caller (`blames_caller`). A simple
/// counter for Phase 1; the credit ledger of §17.4 replaces it. Post-lock failures are tallied apart
/// ([`caller_tally_key`]), persisted in the store.
#[derive(Debug, Default)]
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) struct Blame {
    simulation: HashMap<Address, u32>,
}

/// Callers tracked at most (a flood of fresh addresses evicts the oldest counts, never grows).
#[cfg(any(target_os = "linux", windows, test))]
const BLAME_CAP: usize = 4096;

#[cfg(any(target_os = "linux", windows, test))]
impl Blame {
    /// Records a final verdict; returns the caller's simulation-failure count if it was blamed.
    #[cfg(any(target_os = "linux", windows, test))]
    pub(crate) fn note_verdict(
        &mut self,
        caller: Address,
        reason: SkipReason,
        plan: &VerdictPlan,
    ) -> Option<u32> {
        if !(plan.final_verdict && reason.verdict().blames_caller) {
            return None;
        }
        if self.simulation.len() >= BLAME_CAP && !self.simulation.contains_key(&caller) {
            self.simulation.clear();
        }
        let n = self.simulation.entry(caller).or_default();
        *n = n.saturating_add(1);
        Some(*n)
    }
}

// ── post-lock failures (§16) ──────────────────────────────────────────────────

/// Post-lock witness failures of one caller (within [`POST_LOCK_TALLY_TTL_SECS`] of the latest)
/// from which its witness jobs are no longer admitted.
#[cfg(any(target_os = "linux", windows))]
pub(crate) const POST_LOCK_CALLER_LIMIT: u8 = 3;
/// Distinct callers with a post-lock witness failure of one class on one device from which the
/// device takes no new witness lock (§16: "a device with ≥ 2 is quarantined"): one caller whose guest
/// reliably fails could otherwise quarantine a one-card host by itself, and every other caller's
/// jobs with it.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const POST_LOCK_DEVICE_LIMIT: u8 = 2;
/// How long a post-lock tally lasts after its latest failure.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const POST_LOCK_TALLY_TTL_SECS: u64 = 7 * 24 * 3600;

/// The store key a caller's post-lock tally is kept under (a verdict record whose `attempts` is the
/// count): domain-separated, so never a job id, and fixed-size (no attacker string is stored).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn caller_tally_key(caller: Address) -> B256 {
    keccak256(
        [
            b"zkminer/witness/post-lock/caller/v1".as_slice(),
            caller.as_slice(),
        ]
        .concat(),
    )
}

/// A caller's post-lock failures that were this host's by the dispatcher's typing (or proofs the
/// miner refused from its worker) are counted apart, and every this many of them is one of its
/// post-lock failures: a worker a guest took over can make a failure read so, and with none
/// counted a caller could have its locks released, at the release penalty, without limit.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const HOST_FAILURES_PER_STRIKE: u8 = 2;

/// The store key of a caller's tally of failures this host's by the dispatcher's typing
/// ([`HOST_FAILURES_PER_STRIKE`]).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn caller_outside_tally_key(caller: Address) -> B256 {
    keccak256(
        [
            b"zkminer/witness/post-lock/caller-outside/v1".as_slice(),
            caller.as_slice(),
        ]
        .concat(),
    )
}

/// The store key marking that `job_id`'s witness lock was counted in the post-lock tallies: a lock
/// counts once, however often it is driven again (its post-lock verdict lasts until the job is
/// terminal, and no new lock of the job is taken, so one marker per job is one per lock).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn post_lock_counted_key(job_id: B256) -> B256 {
    keccak256(
        [
            b"zkminer/witness/post-lock/counted/v1".as_slice(),
            job_id.as_slice(),
        ]
        .concat(),
    )
}

/// The store key of one device's tally for one failure class. `device` is this host's own name for
/// the card (its PCI bus id, or the slot), never anything a job supplies.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn device_tally_key(device: &str, class: PostLockFailureClass) -> B256 {
    keccak256(
        [
            b"zkminer/witness/post-lock/device/v1".as_slice(),
            device.as_bytes(),
            &[class as u8],
        ]
        .concat(),
    )
}

/// The store key recording that `caller` had a post-lock failure of `class` on `device`: the device
/// tally counts a caller once ([`device_tally_after`]).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn device_caller_tally_key(
    device: &str,
    class: PostLockFailureClass,
    caller: Address,
) -> B256 {
    keccak256(
        [
            b"zkminer/witness/post-lock/device-caller/v1".as_slice(),
            caller.as_slice(),
            &[class as u8],
            device.as_bytes(),
        ]
        .concat(),
    )
}

/// A device tally (distinct callers with a failure of its class) after one more failure: one more
/// only for a caller not counted yet (`caller_counted`: its [`device_caller_tally_key`] record lasts).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn device_tally_after(prior: u8, caller_counted: bool) -> u8 {
    if caller_counted {
        prior
    } else {
        prior.saturating_add(1)
    }
}

/// What a new witness claim is planned and booked on (§16): `cards` less those whose slot (`slot`
/// of it) is `quarantined` for witness proofs. A claim sized on a quarantined card, the only one
/// fast enough for it, was claimed and booked there, its proof then refused there, and the lock
/// released at a penalty nobody was counted for.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn claim_cards<T>(
    cards: Vec<T>,
    slot: impl Fn(&T) -> &str,
    quarantined: &std::collections::HashSet<String>,
) -> Vec<T> {
    cards
        .into_iter()
        .filter(|c| !quarantined.contains(slot(c)))
        .collect()
}

/// The cards (slot, its job po2) a held witness lock is proven on, each at its size
/// ([`witness_prove_sizes`]): the cards not `quarantined` that can finish it in the time left
/// (`in_time`, by slot) when any of them proves it, else every card. The quarantine applies to new
/// locks only (§16): a lock held when its device was quarantined keeps proving there rather than
/// wait out its window for a card it will never get, or that cannot finish it: a healthy card too
/// slow for the time left left the dispatcher no card at all, and the lock was released.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn held_lock_prove_sizes(
    cards: &[(String, u8)],
    quarantined: &std::collections::HashSet<String>,
    executed: &[u32],
    in_time: impl Fn(&str) -> bool,
) -> HashMap<String, u8> {
    let healthy: Vec<(String, u8)> = cards
        .iter()
        .filter(|(s, _)| !quarantined.contains(s) && in_time(s))
        .cloned()
        .collect();
    let sizes = witness_prove_sizes(&healthy, executed);
    if sizes.is_empty() {
        witness_prove_sizes(cards, executed)
    } else {
        sizes
    }
}

/// Every post-lock failure class, for the quarantine check.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const POST_LOCK_CLASSES: [PostLockFailureClass; 7] = [
    PostLockFailureClass::Gpu,
    PostLockFailureClass::ProverCrash,
    PostLockFailureClass::ResourceLimit,
    PostLockFailureClass::ProveTimeEstimate,
    PostLockFailureClass::GasOrRpc,
    PostLockFailureClass::BundleLoss,
    PostLockFailureClass::JournalDiverged,
];

/// A tally's count at `now`: its count while it lasts, else 0 (an expired tally starts again).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn tally_count(attempts: u8, expires_at: u64, now: u64) -> u8 {
    if expires_at > now {
        attempts
    } else {
        0
    }
}

// ── pin evidence (§15.2) ──────────────────────────────────────────────────────

/// A read of a pinned job's record: its state, the block it was read at, and that block's timestamp
/// when known (read only when the rule needs it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) struct PinRead {
    pub status: u8,
    pub prover: Address,
    pub reopen_count: u8,
    pub at_block: u64,
    pub at_timestamp: Option<u64>,
}

/// What a pin records about the lock it was taken for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) struct PinFacts {
    /// The job's `reopenCount` when the pin was taken.
    pub reopen_count: Option<u8>,
    /// A block the job read Locked by us at (0: the claim was never confirmed).
    pub lock_block: u64,
    pub pinned_at_block: u64,
    /// Chain time when the pin was taken, estimated from above (0: unknown).
    pub pinned_at_unix: u64,
}

/// Whether a non-terminal read proves the lock a pin was taken for is gone (or never was), so the
/// pin may go (§15.2: "removed only on an authoritative terminal read, or when the claim provably
/// never landed ... judged by chain time, never wall clock alone"). Anything less keeps the pin:
///
/// - the reopen count is above the pin's (read at or after the pin's block when it was taken): that
///   lock instance ended, whoever held it (a read never shows a count above the chain's, however far
///   it lags);
/// - a read at or after our lock block shows another prover, or no one;
/// - the claim was never confirmed, and a read at a block mined at least the claim-intent age after
///   the pin shows the job not ours: every claim attempt of ours has ended by then (zkminer's
///   breadcrumb rule), and none landed. The read's own block must be that late: a lagging replica's
///   head can be after the pin's block yet before the claim mined, however late the chain is now.
///
/// A read showing the job Locked by us is never evidence that a lock of ours is gone.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn pin_lock_gone(
    pin: &PinFacts,
    read: &PinRead,
    us: Address,
    claim_intent_max_age: u64,
) -> bool {
    const LOCKED: u8 = 1;
    if read.prover == us && read.status == LOCKED {
        return false;
    }
    if pin.reopen_count.is_some_and(|r| read.reopen_count > r) {
        return true;
    }
    if pin.lock_block != 0 {
        return read.at_block >= pin.lock_block;
    }
    pin.pinned_at_unix != 0
        && read.at_block >= pin.pinned_at_block
        && read
            .at_timestamp
            .is_some_and(|t| t >= pin.pinned_at_unix.saturating_add(claim_intent_max_age))
}

/// Whether [`pin_lock_gone`] needs the read block's timestamp to decide: only the never-confirmed
/// rule does, and only when nothing else decided first.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn pin_read_needs_time(pin: &PinFacts, read: &PinRead, us: Address) -> bool {
    const LOCKED: u8 = 1;
    !(read.prover == us && read.status == LOCKED)
        && !pin.reopen_count.is_some_and(|r| read.reopen_count > r)
        && pin.lock_block == 0
        && pin.pinned_at_unix != 0
        && read.at_block >= pin.pinned_at_block
}

/// The journal-divergence decision (§15.3): a re-executed journal is acceptable for one re-dispatch
/// when the guest halted with 0, the whole journal came back, and it is within the journal cap; the
/// binding, DA and gas checks follow (they need the chain).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn divergence_reusable(
    exit_halted_zero: bool,
    journal_len: usize,
    journal_len_reported: u32,
) -> bool {
    exit_halted_zero
        && journal_len as u64 == u64::from(journal_len_reported)
        && journal_len <= zkminer_chain::jobs::MAX_JOURNAL_BYTES
}

/// The seconds of `[witness] hemi_per_eth_expires` left at `now` (0 once it has passed).
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) fn rate_secs_left(expires_unix: i64, now_unix: i64) -> u64 {
    u64::try_from(expires_unix.saturating_sub(now_unix)).unwrap_or(0)
}

/// A job's short id for logs.
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn short(id: B256) -> String {
    format!("{id}")[..10].to_string()
}

/// How many vkeys of SP1 ELFs this host has not derived before one caller may make it derive in
/// [`SP1_VKEY_WINDOW`]: each costs minutes of an SP1 measure worker and its host-RAM charge.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const SP1_VKEY_DERIVATIONS_PER_CALLER: usize = 3;
/// The window [`SP1_VKEY_DERIVATIONS_PER_CALLER`] counts over.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const SP1_VKEY_WINDOW: Duration = Duration::from_secs(3600);
/// Derivations of one ELF that ended without an answer (the wall clock, or its worker died) before
/// that is judged the ELF's: the derivation is a function of the bytes alone, so a repeat is not
/// bad luck.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const SP1_VKEY_FAILURES_BEFORE_VERDICT: u8 = 2;
/// How long a failed ELF is remembered.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const SP1_VKEY_FAILURE_TTL: Duration = Duration::from_secs(24 * 3600);
/// Bound on the callers and ELFs remembered.
#[cfg(any(target_os = "linux", windows, test))]
const SP1_VKEY_MAX_ENTRIES: usize = 4096;
/// Failed derivations (out of time, or the worker died) of one caller's ELFs, any of them, in
/// [`SP1_VKEY_WINDOW`] after which its new ELFs are not derived but judged its own: a caller that
/// sends a fresh slow ELF each time would otherwise hold the one slot for two full bounds per ELF
/// and never be blamed.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const SP1_VKEY_CALLER_FAILURES: usize = 2;
/// How long a caller refused the slot because another derivation held it keeps its place in line:
/// a deferred job asks again about a minute later, so one that stopped asking has gone.
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) const SP1_VKEY_WAITER_STALE: Duration = Duration::from_secs(150);

/// Program ids derived so far, by backend and keccak of the ELF. Each backend has its own bounded
/// set, so risc0's cheap image ids (milliseconds each, with no per-caller budget) never push out
/// SP1's vkeys (minutes of a measure worker each, under a caller's budget); a full set drops its
/// least recently used entry, never all at once, so an ELF in use stays.
#[derive(Debug)]
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) struct ProgramIdCache {
    capacity: usize,
    tick: u64,
    sets: HashMap<&'static str, HashMap<B256, (B256, u64)>>,
}

#[cfg(any(target_os = "linux", windows, test))]
impl ProgramIdCache {
    pub(crate) fn new(capacity: usize) -> Self {
        ProgramIdCache {
            capacity: capacity.max(1),
            tick: 0,
            sets: HashMap::new(),
        }
    }

    /// The id of `backend`'s ELF `elf_hash`, if derived; marks it used.
    pub(crate) fn get(&mut self, backend: &'static str, elf_hash: &B256) -> Option<B256> {
        self.tick += 1;
        let tick = self.tick;
        let e = self.sets.get_mut(backend)?.get_mut(elf_hash)?;
        e.1 = tick;
        Some(e.0)
    }

    pub(crate) fn insert(&mut self, backend: &'static str, elf_hash: B256, id: B256) {
        self.tick += 1;
        let tick = self.tick;
        let set = self.sets.entry(backend).or_default();
        if set.len() >= self.capacity && !set.contains_key(&elf_hash) {
            if let Some(oldest) = set.iter().min_by_key(|(_, (_, t))| *t).map(|(k, _)| *k) {
                set.remove(&oldest);
            }
        }
        set.insert(elf_hash, (id, tick));
    }
}

/// How an SP1 vkey derivation the budget admitted ended, for [`Sp1VkeyBudget::finish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) enum Sp1VkeyEnd {
    /// A vkey, or the worker refused the bytes (a verdict on them either way).
    Answered,
    /// The wall clock ran out or the worker died while deriving: counted against the ELF.
    Failed,
    /// It never ran to an answer for a reason that is not the ELF's (preempted by a claimed proof,
    /// no worker free, aborted): neither the ELF's nor the caller's, whose budget gets it back.
    NotRun,
}

/// The pre-claim derivations of new SP1 ELFs' vkeys (owner decision 5): one at a time (the other
/// SP1 measure worker stays free for inline measurements, and two jobs of one ELF never derive it
/// twice), at most [`SP1_VKEY_DERIVATIONS_PER_CALLER`] per caller per [`SP1_VKEY_WINDOW`], and an
/// ELF whose derivation failed [`SP1_VKEY_FAILURES_BEFORE_VERDICT`] times is refused as the ELF's
/// without deriving it again.
///
/// A caller whose ELFs failed [`SP1_VKEY_CALLER_FAILURES`] times in the window gets no more
/// derivations there: its new ELFs are judged its own. The one slot goes to the callers it turned
/// away in the order they were first turned away (while they keep asking), not to whichever
/// deferred job asks first.
#[derive(Debug, Default)]
#[cfg(any(target_os = "linux", windows, test))]
pub(crate) struct Sp1VkeyBudget {
    in_flight: Option<B256>,
    per_caller: HashMap<Address, Vec<std::time::Instant>>,
    failures: HashMap<B256, (u8, std::time::Instant)>,
    caller_failures: HashMap<Address, Vec<std::time::Instant>>,
    /// Callers turned away while the slot was held: when first, and when they last asked.
    waiting: HashMap<Address, (std::time::Instant, std::time::Instant)>,
}

#[cfg(any(target_os = "linux", windows, test))]
impl Sp1VkeyBudget {
    /// Whether `caller`'s ELF `elf_hash` may be derived now (and if so it is counted and in
    /// flight until [`Self::finish`]); otherwise the job's skip: the ELF's own verdict, or a
    /// deferral.
    pub(crate) fn admit(
        &mut self,
        caller: Address,
        elf_hash: B256,
        now: std::time::Instant,
    ) -> Result<(), (SkipReason, String)> {
        if let Some((n, at)) = self.failures.get(&elf_hash) {
            if now.saturating_duration_since(*at) < SP1_VKEY_FAILURE_TTL
                && *n >= SP1_VKEY_FAILURES_BEFORE_VERDICT
            {
                return Err((
                    SkipReason::ElfImageIdMismatch,
                    format!(
                        "deriving the ELF's SP1 vkey failed {n} times (out of time, or its worker \
                         died): not an ELF this host can prove"
                    ),
                ));
            }
        }
        let failed = self.caller_failures.entry(caller).or_default();
        failed.retain(|t| now.saturating_duration_since(*t) < SP1_VKEY_WINDOW);
        if failed.len() >= SP1_VKEY_CALLER_FAILURES {
            return Err((
                SkipReason::ElfImageIdMismatch,
                format!(
                    "deriving the caller's SP1 ELFs' vkeys failed {} times in the last {} s (out \
                     of time, or the worker died): no more of its ELFs are derived here for now",
                    failed.len(),
                    SP1_VKEY_WINDOW.as_secs()
                ),
            ));
        }
        self.waiting
            .retain(|_, (_, last)| now.saturating_duration_since(*last) < SP1_VKEY_WAITER_STALE);
        let first_turned_away = self.waiting.get(&caller).map(|(first, _)| *first);
        let ahead = self.waiting.iter().any(|(c, (first, _))| {
            *c != caller && first_turned_away.is_none_or(|mine| *first < mine)
        });
        if self.in_flight.is_some() || ahead {
            let e = self.waiting.entry(caller).or_insert((now, now));
            e.1 = now;
            if self.waiting.len() > SP1_VKEY_MAX_ENTRIES {
                let oldest = self
                    .waiting
                    .iter()
                    .filter(|(c, _)| **c != caller)
                    .min_by_key(|(_, (_, last))| *last)
                    .map(|(c, _)| *c);
                if let Some(c) = oldest {
                    self.waiting.remove(&c);
                }
            }
            return Err((
                SkipReason::HostBusy,
                if self.in_flight.is_some() {
                    "another SP1 ELF's vkey is being derived".into()
                } else {
                    "another caller's SP1 ELF waits for its vkey derivation first".into()
                },
            ));
        }
        let starts = self.per_caller.entry(caller).or_default();
        starts.retain(|t| now.saturating_duration_since(*t) < SP1_VKEY_WINDOW);
        if starts.len() >= SP1_VKEY_DERIVATIONS_PER_CALLER {
            // Out of its own budget: it gives up its place in line, which would hold the others
            // back for as long as it keeps asking.
            self.waiting.remove(&caller);
            return Err((
                SkipReason::HostBusy,
                format!(
                    "the caller had {} new SP1 ELFs' vkeys derived here in the last {} s",
                    starts.len(),
                    SP1_VKEY_WINDOW.as_secs()
                ),
            ));
        }
        starts.push(now);
        self.in_flight = Some(elf_hash);
        self.waiting.remove(&caller);
        if self.per_caller.len() > SP1_VKEY_MAX_ENTRIES {
            self.per_caller.retain(|c, s| {
                *c == caller
                    || s.iter()
                        .any(|t| now.saturating_duration_since(*t) < SP1_VKEY_WINDOW)
            });
        }
        Ok(())
    }

    /// The derivation [`Self::admit`] let `caller` start for `elf_hash` ended as `end`.
    pub(crate) fn finish(
        &mut self,
        caller: Address,
        elf_hash: B256,
        end: Sp1VkeyEnd,
        now: std::time::Instant,
    ) {
        if self.in_flight == Some(elf_hash) {
            self.in_flight = None;
        }
        match end {
            Sp1VkeyEnd::Answered => {
                self.failures.remove(&elf_hash);
            }
            Sp1VkeyEnd::Failed => {
                if self.failures.len() >= SP1_VKEY_MAX_ENTRIES {
                    self.failures.retain(|_, (_, at)| {
                        now.saturating_duration_since(*at) < SP1_VKEY_FAILURE_TTL
                    });
                }
                let e = self.failures.entry(elf_hash).or_insert((0, now));
                if now.saturating_duration_since(e.1) >= SP1_VKEY_FAILURE_TTL {
                    *e = (0, now);
                }
                e.0 = e.0.saturating_add(1);
                e.1 = now;
                // And against the caller, whichever of its ELFs it was.
                if self.caller_failures.len() >= SP1_VKEY_MAX_ENTRIES {
                    self.caller_failures.retain(|c, f| {
                        *c == caller
                            || f.iter()
                                .any(|t| now.saturating_duration_since(*t) < SP1_VKEY_WINDOW)
                    });
                }
                self.caller_failures.entry(caller).or_default().push(now);
            }
            Sp1VkeyEnd::NotRun => {
                if let Some(starts) = self.per_caller.get_mut(&caller) {
                    starts.pop();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One SP1 vkey derivation at a time, a few per caller per window (a start that never ran is
    /// given back), and an ELF that failed twice is the ELF's verdict without a third try.
    #[test]
    fn sp1_vkey_derivations_are_bounded_per_caller_and_failures_are_remembered() {
        let now = std::time::Instant::now();
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let elf = |n: u8| B256::repeat_byte(n);
        let mut g = Sp1VkeyBudget::default();
        g.admit(a, elf(1), now).unwrap();
        // One at a time, whoever asks.
        assert_eq!(g.admit(b, elf(2), now).unwrap_err().0, SkipReason::HostBusy);
        g.finish(a, elf(1), Sp1VkeyEnd::Answered, now);
        // The caller turned away goes next.
        g.admit(b, elf(9), now).unwrap();
        g.finish(b, elf(9), Sp1VkeyEnd::Answered, now);
        // A caller's budget: what never ran is given back.
        g.admit(a, elf(2), now).unwrap();
        g.finish(a, elf(2), Sp1VkeyEnd::NotRun, now);
        for n in 2..=3 {
            g.admit(a, elf(n), now).unwrap();
            g.finish(a, elf(n), Sp1VkeyEnd::Answered, now);
        }
        let over = g.admit(a, elf(4), now).unwrap_err();
        assert_eq!(over.0, SkipReason::HostBusy, "{}", over.1);
        // Another caller is not held by it, and the window moves on.
        g.admit(b, elf(4), now).unwrap();
        g.finish(b, elf(4), Sp1VkeyEnd::Answered, now);
        let later = now + SP1_VKEY_WINDOW;
        g.admit(a, elf(5), later).unwrap();
        g.finish(a, elf(5), Sp1VkeyEnd::Failed, later);
        // One failure is retried; the second is the ELF's, for any caller, until it expires.
        g.admit(b, elf(5), later).unwrap();
        g.finish(b, elf(5), Sp1VkeyEnd::Failed, later);
        let judged = g.admit(b, elf(5), later).unwrap_err();
        assert_eq!(judged.0, SkipReason::ElfImageIdMismatch);
        assert!(g.admit(b, elf(5), later + SP1_VKEY_FAILURE_TTL).is_ok());
    }

    /// A caller whose ELFs failed twice in the window, each a fresh one, is refused as its own
    /// for its next ELF; another caller is not, and the window moves on.
    #[test]
    fn a_callers_failed_sp1_vkey_derivations_count_against_it() {
        let now = std::time::Instant::now();
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let elf = |n: u8| B256::repeat_byte(n);
        let mut g = Sp1VkeyBudget::default();
        for n in 1..=2 {
            g.admit(a, elf(n), now).unwrap();
            g.finish(a, elf(n), Sp1VkeyEnd::Failed, now);
        }
        let judged = g.admit(a, elf(3), now).unwrap_err();
        assert_eq!(judged.0, SkipReason::ElfImageIdMismatch, "{}", judged.1);
        assert!(judged.0.verdict().blames_caller);
        g.admit(b, elf(3), now).unwrap();
        g.finish(b, elf(3), Sp1VkeyEnd::Answered, now);
        assert!(g.admit(a, elf(4), now + SP1_VKEY_WINDOW).is_ok());
    }

    /// The one slot goes to the callers it turned away in the order they were first turned away,
    /// while they keep asking; one that stopped asking loses its place.
    #[test]
    fn the_sp1_vkey_slot_goes_to_the_callers_waiting_in_turn() {
        let now = std::time::Instant::now();
        let s = |n: u64| now + Duration::from_secs(n);
        let (a, b, c) = (
            Address::repeat_byte(1),
            Address::repeat_byte(2),
            Address::repeat_byte(3),
        );
        let elf = |n: u8| B256::repeat_byte(n);
        let mut g = Sp1VkeyBudget::default();
        g.admit(a, elf(1), s(0)).unwrap();
        // b, then c, are turned away while a derives.
        assert_eq!(
            g.admit(b, elf(2), s(1)).unwrap_err().0,
            SkipReason::HostBusy
        );
        assert_eq!(
            g.admit(c, elf(3), s(2)).unwrap_err().0,
            SkipReason::HostBusy
        );
        g.finish(a, elf(1), Sp1VkeyEnd::Answered, s(10));
        // c asks first once the slot is free: b was turned away before it.
        let e = g.admit(c, elf(3), s(11)).unwrap_err();
        assert_eq!(e.0, SkipReason::HostBusy);
        assert!(e.1.contains("first"), "{}", e.1);
        // a, never turned away, waits behind both.
        assert!(g.admit(a, elf(4), s(11)).is_err());
        g.admit(b, elf(2), s(12)).unwrap();
        g.finish(b, elf(2), Sp1VkeyEnd::Answered, s(20));
        g.admit(c, elf(3), s(21)).unwrap();
        g.finish(c, elf(3), Sp1VkeyEnd::Answered, s(30));
        // A waiter at the head of the line that is out of its own budget gives up its place.
        let mut g = Sp1VkeyBudget::default();
        let d = Address::repeat_byte(4);
        for n in 0..SP1_VKEY_DERIVATIONS_PER_CALLER as u8 {
            g.admit(d, elf(40 + n), s(0)).unwrap();
            g.finish(d, elf(40 + n), Sp1VkeyEnd::Answered, s(0));
        }
        g.admit(a, elf(50), s(1)).unwrap();
        assert!(g.admit(d, elf(51), s(2)).is_err(), "turned away: in line");
        assert!(g.admit(b, elf(52), s(3)).is_err());
        g.finish(a, elf(50), Sp1VkeyEnd::Answered, s(4));
        assert!(g.admit(d, elf(51), s(5)).is_err(), "out of its budget");
        g.admit(b, elf(52), s(6)).unwrap();
        g.finish(b, elf(52), Sp1VkeyEnd::Answered, s(7));
        // A waiter that stopped asking loses its place.
        let mut g = Sp1VkeyBudget::default();
        g.admit(a, elf(5), s(31)).unwrap();
        assert!(g.admit(b, elf(6), s(32)).is_err());
        g.finish(a, elf(5), Sp1VkeyEnd::Answered, s(40));
        let late = 32 + SP1_VKEY_WAITER_STALE.as_secs();
        g.admit(c, elf(7), s(late)).unwrap();
    }

    /// Each backend's ids are bounded on their own, the least recently used dropped first: risc0
    /// entries never push out an SP1 one, and one in use stays.
    #[test]
    fn program_ids_are_bounded_per_backend_least_recently_used_first() {
        let (risc0, sp1) = ("risc0", "sp1");
        let h = |n: u8| B256::repeat_byte(n);
        let mut c = ProgramIdCache::new(2);
        c.insert(sp1, h(1), h(101));
        c.insert(sp1, h(2), h(102));
        for n in 10..50 {
            c.insert(risc0, h(n), h(n));
        }
        assert_eq!(c.get(sp1, &h(1)), Some(h(101)));
        assert_eq!(c.get(sp1, &h(2)), Some(h(102)));
        // h(1) used since h(2) was: h(2) goes first... unless used again.
        assert_eq!(c.get(sp1, &h(1)), Some(h(101)));
        c.insert(sp1, h(3), h(103));
        assert_eq!(c.get(sp1, &h(2)), None);
        assert_eq!(c.get(sp1, &h(1)), Some(h(101)));
        assert_eq!(c.get(sp1, &h(3)), Some(h(103)));
        assert_eq!(c.get(risc0, &h(49)), Some(h(49)));
        assert_eq!(c.get(risc0, &h(10)), None);
    }
    use zkminer_witness::verdict::SkipReason::*;

    /// Runs `reasons` through `carry`/`plan_with` as the runtime records them; the last plan.
    fn run(
        reasons: &[SkipReason],
    ) -> (VerdictPlan, Option<zkminer_witness::verdict::VerdictRecord>) {
        let mut last: Option<zkminer_witness::verdict::VerdictRecord> = None;
        let mut plan = None;
        for &r in reasons {
            let c = carry(last.as_ref(), r);
            let p = plan_with(r, c, 0.5);
            last = Some(zkminer_witness::verdict::VerdictRecord {
                job_id: B256::ZERO,
                reason: r,
                attempts: p.attempts,
                recorded_at: 0,
                expires_at: 0,
                wasmtime_version: None,
                count_of: c.count_of,
                simulation_failures: c.simulation_failures,
                backoff_verdicts: c.backoff_verdicts,
            });
            plan = Some(p);
        }
        (plan.unwrap(), last)
    }

    /// A count is of one reason: a once-retried reason after another reason's failures is retried
    /// once, not made final, also with deferrals and host-change verdicts recorded in between, which
    /// neither count nor change what the count is of; failed simulations add up whatever their
    /// reasons, so alternating two of them ends too.
    #[test]
    fn attempts_count_one_reason() {
        assert!(!run(&[GuestFailed]).0.final_verdict);
        assert!(run(&[GuestFailed, GuestFailed]).0.final_verdict);
        assert!(!run(&[OperatorEndpoint, GuestFailed]).0.final_verdict);
        // A guest failure and a binding mismatch are one class: the second is final (and blamed).
        assert!(run(&[GuestFailed, BindingMismatch]).0.final_verdict);
        assert!(
            run(&[BindingMismatch, NotAdmitted, GuestFailed])
                .0
                .final_verdict
        );
        // An endpoint-side builder failure then a stale node's guest failure: one of each.
        assert!(!run(&[BuilderTransient, GuestFailed]).0.final_verdict);
        // A deferral or host change in between keeps what the count is of.
        assert!(
            !run(&[OperatorEndpoint, HostBusy, GuestFailed])
                .0
                .final_verdict
        );
        assert!(
            !run(&[
                HostInternal,
                NotAdmitted,
                LimitsAboveHostMaxima,
                GuestFailed
            ])
            .0
            .final_verdict
        );
        assert!(
            run(&[GuestFailed, NotAdmitted, HostBusy, GuestFailed])
                .0
                .final_verdict
        );
        // Ten hourly host-change verdicts, then one backoff refusal: not final, and no count.
        let ten = [LimitsAboveHostMaxima; 10];
        assert_eq!(run(&ten).0.attempts, 0);
        let mut seq = ten.to_vec();
        seq.push(ProveResources);
        assert!(!run(&seq).0.final_verdict);
        // A backoff's count goes on through deferrals.
        let (p, _) = run(&[
            ProveResources,
            NotAdmitted,
            ProveResources,
            HostBusy,
            ProveResources,
        ]);
        assert_eq!(p.attempts, 3);
        // A builder alternating two failures is final at the limit of failed simulations.
        let alt: Vec<SkipReason> = (0..SIMULATION_FAILURE_LIMIT as usize)
            .map(|i| {
                if i % 2 == 0 {
                    BuilderSourceLagging
                } else {
                    GuestFailed
                }
            })
            .collect();
        assert!(!run(&alt[..alt.len() - 1]).0.final_verdict);
        assert!(run(&alt).0.final_verdict);
        // One reason alone keeps its own budget: a lagging node's six backoff attempts.
        let lagging = [BuilderSourceLagging; 5];
        assert!(!run(&lagging).0.final_verdict);
        // Two backoff reasons taking turns: the wait grows with both, and they end.
        let turns: Vec<SkipReason> = (0..BACKOFF_VERDICT_LIMIT as usize)
            .map(|i| {
                if i % 2 == 0 {
                    HostInternal
                } else {
                    RetentionFull
                }
            })
            .collect();
        let (p, _) = run(&turns[..6]);
        assert!(p.ttl_secs > VERDICT_BACKOFF_BASE_SECS * 4, "{}", p.ttl_secs);
        assert!(!run(&turns[..turns.len() - 1]).0.final_verdict);
        assert!(run(&turns).0.final_verdict);
        // A record written before `count_of` was kept: its reason is what it counts.
        let old = zkminer_witness::verdict::VerdictRecord {
            job_id: B256::ZERO,
            reason: GuestFailed,
            attempts: 1,
            recorded_at: 0,
            expires_at: 0,
            wasmtime_version: None,
            count_of: None,
            simulation_failures: 0,
            backoff_verdicts: 0,
        };
        assert_eq!(carry(Some(&old), GuestFailed).prior, 1);
        let old = zkminer_witness::verdict::VerdictRecord {
            reason: HostBusy,
            ..old
        };
        assert_eq!(carry(Some(&old), GuestFailed).prior, 0);
    }

    #[test]
    fn routing_needs_the_tag_and_an_allowlisted_caller() {
        let env = zkminer_witness::envelope::WITNESS_JOB_TAG_V1;
        let mut input = env.to_vec();
        input.extend_from_slice(&[0u8; 64]);
        assert!(is_witness_input(&input));
        assert!(!is_witness_input(&input[..31]), "shorter than the tag");
        assert!(!is_witness_input(&10u32.to_le_bytes()), "an inline input");
        let mut other = input.clone();
        other[0] ^= 1;
        assert!(!is_witness_input(&other));
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        assert!(caller_admitted(&[a], a));
        assert!(!caller_admitted(&[a], b));
        assert!(!caller_admitted(&[], a), "an empty allowlist serves no one");
    }

    #[test]
    fn verdict_lifetimes_follow_the_retry_class() {
        // Permanent for the job: final at once, for the long TTL.
        let p = verdict_plan(BuilderTrap, 0, 0.5);
        assert_eq!(
            p,
            VerdictPlan {
                attempts: 1,
                ttl_secs: VERDICT_FINAL_TTL_SECS,
                final_verdict: true
            }
        );
        // One jittered retry, then final.
        let first = verdict_plan(BindingMismatch, 0, 0.5);
        assert!(!first.final_verdict);
        assert_eq!(
            first.ttl_secs,
            VERDICT_RETRY_MIN_SECS + VERDICT_JITTER_SECS / 2
        );
        assert!(verdict_plan(BindingMismatch, 0, 0.0).ttl_secs >= VERDICT_RETRY_MIN_SECS);
        assert!(
            verdict_plan(BindingMismatch, 0, 7.0).ttl_secs
                <= VERDICT_RETRY_MIN_SECS + VERDICT_JITTER_SECS
        );
        assert!(verdict_plan(BindingMismatch, 0, f64::NAN).ttl_secs >= VERDICT_RETRY_MIN_SECS);
        assert!(verdict_plan(BindingMismatch, 1, 0.5).final_verdict);
        // Back-off doubles, capped, then final at its attempt limit (NotClaimable: 8).
        let waits: Vec<u64> = (0..7)
            .map(|n| verdict_plan(SkipReason::NotClaimable, n, 0.0).ttl_secs)
            .collect();
        assert_eq!(waits, vec![30, 60, 120, 240, 480, 960, 1920]);
        assert!(verdict_plan(SkipReason::NotClaimable, 7, 0.0).final_verdict);
        assert_eq!(
            verdict_plan(HostInternal, 200, 0.0).ttl_secs,
            VERDICT_FINAL_TTL_SECS
        );
        // ArtifactUnavailable: three tries.
        assert!(!verdict_plan(ArtifactUnavailable, 1, 0.0).final_verdict);
        assert!(verdict_plan(ArtifactUnavailable, 2, 0.0).final_verdict);
        // Host support and deferrals are never final.
        let h = verdict_plan(UnsupportedSubmission, 9, 0.0);
        assert_eq!(
            (h.ttl_secs, h.final_verdict),
            (VERDICT_HOST_CHANGE_TTL_SECS, false)
        );
        let d = verdict_plan(NotAdmitted, 0, 0.0);
        assert_eq!(
            (d.ttl_secs, d.final_verdict),
            (VERDICT_DEFERRED_TTL_SECS, false)
        );
        // A deferral takes no attempt from the backoff reasons' count.
        assert_eq!(verdict_plan(NotAdmitted, 5, 0.0).attempts, 5);
        assert!(
            !verdict_plan(
                ProveResources,
                verdict_plan(NotAdmitted, 6, 0.0).attempts,
                0.0
            )
            .final_verdict
        );
        // Attempts saturate.
        assert_eq!(verdict_plan(HostInternal, u8::MAX, 0.0).attempts, u8::MAX);
    }

    #[test]
    fn expired_verdicts_keep_their_attempts_until_long_after() {
        let now = 1_800_000_000u64;
        let cutoff = verdict_drop_cutoff(now);
        // `expire_verdicts(cutoff)` drops `expires_at <= cutoff`.
        let expired_a_minute_ago = now - 60;
        assert!(
            expired_a_minute_ago > cutoff,
            "kept: the job's next skip builds on its count"
        );
        let first = verdict_plan(BindingMismatch, 0, 0.5);
        let second = verdict_plan(BindingMismatch, first.attempts, 0.5);
        assert!(
            second.final_verdict,
            "the retry's failure is final because the count survived"
        );
        assert!(
            now - VERDICT_FINAL_TTL_SECS - 1 <= cutoff,
            "dropped once expired for a final lifetime"
        );
        assert_eq!(verdict_drop_cutoff(5), 0);
    }

    #[test]
    fn only_final_caller_verdicts_blame_the_caller() {
        let mut b = Blame::default();
        let c = Address::repeat_byte(9);
        let first = verdict_plan(BindingMismatch, 0, 0.0);
        assert_eq!(
            b.note_verdict(c, BindingMismatch, &first),
            None,
            "a retry is not final"
        );
        let last = verdict_plan(BindingMismatch, 1, 0.0);
        assert_eq!(b.note_verdict(c, BindingMismatch, &last), Some(1));
        let host = verdict_plan(HostInternal, 7, 0.0);
        assert!(host.final_verdict);
        assert_eq!(
            b.note_verdict(c, HostInternal, &host),
            None,
            "this host's failures are never the caller's"
        );
        assert_eq!(
            b.note_verdict(c, BuilderTrap, &verdict_plan(BuilderTrap, 0, 0.0)),
            Some(2)
        );
        // A post-lock failure is final for its job and never the caller's simulation record.
        let post = verdict_plan(PostLockFailure, 0, 0.0);
        assert!(post.final_verdict);
        assert_eq!(b.note_verdict(c, PostLockFailure, &post), None);
    }

    /// On a host whose measure workers stay busy measuring inline jobs, an honest job's image id
    /// could not be derived before its simulation, and that was recorded as `HostInternal`: final
    /// after eight tries. It is the host's busy capacity: deferred, never final, never the caller's.
    #[test]
    fn a_busy_measure_pool_never_makes_a_final_verdict() {
        let p = B256::repeat_byte(7);
        assert_eq!(elf_image_id_outcome(Some(p), p, false), Ok(()));
        assert_eq!(
            elf_image_id_outcome(Some(B256::ZERO), p, false)
                .unwrap_err()
                .0,
            ElfImageIdMismatch
        );
        assert_eq!(
            elf_image_id_outcome(None, p, false).unwrap_err().0,
            ElfImageIdMismatch,
            "risc0 refused the bytes"
        );
        let (busy, _) = elf_image_id_outcome(None, p, true).unwrap_err();
        assert_eq!(busy, HostBusy);
        let mut attempts = 0u8;
        for _ in 0..300 {
            let plan = verdict_plan(busy, attempts, 0.5);
            assert!(
                !plan.final_verdict && plan.ttl_secs == VERDICT_DEFERRED_TTL_SECS,
                "{plan:?}"
            );
            attempts = plan.attempts;
        }
        let mut b = Blame::default();
        assert_eq!(
            b.note_verdict(Address::ZERO, busy, &verdict_plan(busy, 254, 0.0)),
            None
        );
    }

    #[test]
    fn chain_refusals_map_to_verdicts() {
        use zkminer_chain::claimability::NotClaimable as Nc;
        assert_eq!(not_claimable_reason(&Nc::Paused), SkipReason::NotClaimable);
        assert_eq!(not_claimable_reason(&Nc::NotOpen), SkipReason::NotClaimable);
        assert_eq!(
            not_claimable_reason(&Nc::Unreadable("x".into())),
            OperatorEndpoint
        );
        assert_eq!(gate_refusal_reason(&GateRefusal::Stale), HostInternal);
        assert_eq!(
            gate_refusal_reason(&GateRefusal::RouterPaused),
            SkipReason::NotClaimable
        );
        assert_eq!(
            gate_refusal_reason(&GateRefusal::VerifierSwitch { ready_at: 1 }),
            SkipReason::NotClaimable
        );
    }

    #[test]
    fn the_reservation_adds_its_terms() {
        let r = ReservationInputs {
            fulfil_gas: 5_600_000,
            max_fee_per_gas: 1_000_000_000, // 1 gwei
            hemi_per_eth: 10.0,
            prove_secs: 100.0,
            simulation_secs: 20.0,
            retained_gib_hours: 2.0,
            cpu_second_hemi: 0.001,
            gib_hour_retained_hemi: 0.5,
            k: 1.5,
        };
        // gas: 6.0M x 1 gwei = 0.006 ETH x 10 x 1.25 = 0.075 HEMI; prove: 0.1; sim: 1.5 x (0.02 + 1.0).
        let want = 0.075 + 0.1 + 1.5 * 1.02;
        let got = reservation_wei(&r) as f64 / 1e18;
        assert!((got - want).abs() < 1e-9, "{got} vs {want}");
        let zero = ReservationInputs {
            cpu_second_hemi: f64::NAN,
            gib_hour_retained_hemi: -1.0,
            k: 0.0,
            hemi_per_eth: 0.0,
            ..r
        };
        assert_eq!(reservation_wei(&zero), 0);
        let max = ReservationInputs {
            hemi_per_eth: f64::MAX,
            max_fee_per_gas: u128::MAX,
            ..r
        };
        assert_eq!(reservation_wei(&max), u128::MAX);
    }

    fn plan(cps: f64, fixed: u64, margin: f64) -> ProvePlan {
        ProvePlan::over([(cps, fixed)], margin).unwrap()
    }

    #[test]
    fn the_estimate_includes_the_margin_and_every_allowance() {
        let p = plan(400_000.0, RISC0_GROTH16_ALLOWANCE_SECS, 1.5);
        let prove = estimate_prove_secs(400_000 * 100, &p, 10);
        assert_eq!(prove, (100 + RISC0_GROTH16_ALLOWANCE_SECS) * 3 / 2 + 30);
        assert_eq!(
            estimate_prove_secs(10, &plan(0.0, 0, 1.0), 0),
            10,
            "a bad rate is 1 c/s"
        );
        assert_eq!(
            estimate_prove_secs(10, &plan(1.0, 0, f64::NAN), 0),
            10,
            "a bad margin is 1"
        );
        let need = prove + 60 + 30 + CLAIM_MINE_ALLOWANCE_SECS;
        assert!(deadline_fits(need, prove, 60, 30));
        assert!(!deadline_fits(need - 1, prove, 60, 30));
        assert!(!deadline_fits(u64::MAX, u64::MAX, 60, 30));
    }

    #[test]
    fn a_plan_takes_the_slowest_rate_and_the_largest_allowance() {
        let p = ProvePlan::over([(1e6, 30), (2e5, 120), (5e5, 600)], 1.5).unwrap();
        assert_eq!(
            p,
            ProvePlan {
                cps: 2e5,
                fixed_secs: 600,
                margin: 1.5
            }
        );
        assert_eq!(ProvePlan::over([], 1.5), None);
        assert_eq!(
            ProvePlan::over([(1e6, 0)], 0.5).unwrap().margin,
            1.0,
            "never below 1"
        );
    }

    /// An RX 7900 XTX (2.2M c/s, a 30 s wrap) and an Arc A770 (116K c/s, a 60 s wrap): a job the
    /// A770 cannot prove in time is still proven on the XTX, and sized there, not refused.
    #[test]
    fn a_witness_job_is_proven_on_the_cards_it_fits() {
        let card = |device: &str, cps, fixed_secs| CardPlan {
            device: device.to_string(),
            cps,
            fixed_secs,
        };
        let cards = [card("gpu-intel0", 116e3, 60), card("gpu-rocm1", 2.2e6, 30)];
        let any = |_| true;
        // 20M cycles: both, fastest first ((20M / 116K + 60) x 1.5 = 349 s < 600).
        let both = eligible_cards(&cards, 1.5, 20_000_000, 2, 600, any);
        assert_eq!(
            both.iter().map(|c| c.device.as_str()).collect::<Vec<_>>(),
            ["gpu-rocm1", "gpu-intel0"]
        );
        // 60M cycles: the XTX only (the A770 would need ~866 s).
        let xtx = eligible_cards(&cards, 1.5, 60_000_000, 2, 600, any);
        assert_eq!(
            xtx.iter().map(|c| c.device.as_str()).collect::<Vec<_>>(),
            ["gpu-rocm1"]
        );
        let plan = ProvePlan::over(xtx.iter().map(|c| (c.cps, c.fixed_secs)), 1.5).unwrap();
        assert!(watchdog_admits(
            estimate_prove_secs(60_000_000, &plan, 2),
            600
        ));
        // The window binds too, and nothing fits a 10 s one.
        assert!(eligible_cards(&cards, 1.5, 20_000_000, 2, 600, |need| need <= 10).is_empty());
        // The host maximum is the fastest card's, not the slowest's.
        assert_eq!(
            host_max_guest_cycles_over(&cards, 1.5, 600),
            host_max_guest_cycles(&cards[1].plan(1.5), 600)
        );
        assert!(
            host_max_guest_cycles_over(&cards, 1.5, 600)
                > host_max_guest_cycles(&cards[0].plan(1.5), 600)
        );
        assert_eq!(host_max_guest_cycles_over(&[], 1.5, 600), 0);
    }

    #[test]
    fn the_fixed_allowance_is_measured_or_by_kind() {
        assert_eq!(
            fixed_allowance_secs(Some(2.02), false),
            MEASURED_WRAP_FLOOR_SECS
        );
        assert_eq!(fixed_allowance_secs(Some(100.0), true), 200);
        assert_eq!(
            fixed_allowance_secs(None, false),
            RISC0_GROTH16_ALLOWANCE_SECS
        );
        assert_eq!(
            fixed_allowance_secs(None, true),
            RISC0_CPU_PROOF_ALLOWANCE_SECS
        );
        assert_eq!(
            fixed_allowance_secs(Some(f64::NAN), true),
            RISC0_CPU_PROOF_ALLOWANCE_SECS
        );
        assert_eq!(
            fixed_allowance_secs(Some(-1.0), false),
            RISC0_GROTH16_ALLOWANCE_SECS
        );
    }

    /// The live localnet case: a CPU slot with no benchmark proved a 32,768-cycle witness job in
    /// 358.9 s (`identity_p254` alone 244 s) on an idle host and in 859.2 s on a loaded one, while
    /// the gate said ~121 s. The estimate is now above both, the 600 s default watchdog refuses it,
    /// and a timeout sized for a CPU proof admits it.
    #[test]
    fn a_cpu_proof_is_estimated_above_what_it_took() {
        let p = ProvePlan::over(
            [(RISC0_CPU_CONSERVATIVE_CPS, fixed_allowance_secs(None, true))],
            1.5,
        )
        .unwrap();
        let est = estimate_prove_secs(32_768, &p, 0);
        assert!(est >= 860, "{est}");
        assert!(
            !watchdog_admits(est, 600),
            "the default watchdog would kill it"
        );
        assert!(watchdog_admits(est, 1_800));
    }

    /// The fixed allowance (the Groth16 path: minutes on a CPU) slows down on a loaded host like the
    /// rest of the proof, so the margin covers it too. Without it the CPU estimate of the localnet
    /// guest was 908 s, 1.06x the 859 s the proof took on a loaded host, and a 950 s watchdog
    /// admitted a lock that host could overrun on every attempt.
    #[test]
    fn the_margin_covers_the_fixed_allowance() {
        let p = ProvePlan::over(
            [(RISC0_CPU_CONSERVATIVE_CPS, fixed_allowance_secs(None, true))],
            1.5,
        )
        .unwrap();
        let est = estimate_prove_secs(32_768, &p, 1);
        assert!(
            est as f64 >= 859.2 * 1.5,
            "{est}: the margin over the loaded host's proof"
        );
        assert!(!watchdog_admits(est, 950), "{est}");
        let gpu = plan(1e6, RISC0_GROTH16_ALLOWANCE_SECS, 2.0);
        assert_eq!(
            estimate_prove_secs(0, &gpu, 0),
            2 * RISC0_GROTH16_ALLOWANCE_SECS
        );
        // The host maximum counts the margined allowance: a job at it still fits the watchdog.
        let max = host_max_guest_cycles(&gpu, 600);
        assert_eq!(max, ((599.0 / 2.0 - 120.0) * 1e6) as u64);
        assert!(watchdog_admits(estimate_prove_secs(max, &gpu, 0), 600));
        assert!(!watchdog_admits(
            estimate_prove_secs(max + 1_000_000, &gpu, 0),
            600
        ));
    }

    /// A 900M-cycle job on a 1M c/s card in a 3-hour window passed the deadline gate and was then
    /// killed by the 600 s watchdog on every attempt. The watchdog check refuses it, and the host
    /// maximum no longer admits it at the static gates.
    #[test]
    fn the_claim_gate_refuses_what_the_watchdog_would_kill() {
        let p = plan(1_000_000.0, RISC0_GROTH16_ALLOWANCE_SECS, 1.5);
        let cycles = 900_000_000u64;
        let prove = estimate_prove_secs(cycles, &p, 20);
        assert!(
            deadline_fits(3 * 3600, prove, 60, 30),
            "the window alone would admit it"
        );
        assert!(!watchdog_admits(prove, 600));
        let max = host_max_guest_cycles(&p, 600);
        assert!(cycles > max, "{max}");
        // A job at the host maximum fits the watchdog (before its execute allowance).
        assert!(watchdog_admits(estimate_prove_secs(max, &p, 0), 600));
        assert!(
            !watchdog_admits(600, 600),
            "the inline gate refuses at >= too"
        );
    }

    #[test]
    fn the_host_cycle_maximum_fits_the_watchdog() {
        // ((600 - 1) s / 1.5 - 120 s) x 400k c/s.
        assert_eq!(
            host_max_guest_cycles(&plan(400_000.0, 120, 1.5), 600),
            111_733_333
        );
        // At most an hour of proving, at most 2^34.
        assert_eq!(
            host_max_guest_cycles(&plan(400_000.0, 0, 1.0), 1_000_000),
            1_440_000_000
        );
        assert_eq!(
            host_max_guest_cycles(&plan(1e12, 0, 1.0), 1_000_000),
            1 << 34
        );
        #[cfg(any(target_os = "linux", windows))]
        assert_eq!(
            1u64 << 34,
            zkminer_witness_host::pipeline::MAX_HOST_GUEST_CYCLES,
            "simulate's default cap"
        );
        // A fixed allowance that fills the watchdog: nothing can be proven here.
        assert_eq!(
            host_max_guest_cycles(&plan(RISC0_CPU_CONSERVATIVE_CPS, 600, 1.5), 600),
            0
        );
    }

    #[test]
    fn the_operator_session_cap_and_a_verifier_swap() {
        assert_eq!(parse_session_cap(None), None);
        assert_eq!(parse_session_cap(Some(" 1000 ")), Some(1000));
        assert_eq!(parse_session_cap(Some("0")), None);
        assert_eq!(parse_session_cap(Some("x")), None);
        assert!(session_cap_admits(1000, Some(1000)));
        assert!(!session_cap_admits(1001, Some(1000)));
        assert!(session_cap_admits(u64::MAX, None));
        assert_eq!(proving_cutoff(1000, None), 1000);
        assert_eq!(proving_cutoff(1000, Some(800)), 800, "act before readyAt");
        assert_eq!(proving_cutoff(1000, Some(2000)), 1000);
    }

    #[test]
    fn funds_and_card_room() {
        // 10M gas at 1 gwei per fulfil, 400k for the claim: two held locks plus this one.
        let need = 3 * 10_000_000u128 * 1_000_000_000 + 400_000 * 1_000_000_000;
        assert!(funds_cover(U256::from(need), 10_000_000, 1_000_000_000, 2));
        assert!(!funds_cover(
            U256::from(need - 1),
            10_000_000,
            1_000_000_000,
            2
        ));
        // The re-check right before the claim runs after this claim's intent is journaled: two held
        // locks plus this one's entry still need exactly the balance the first check needed.
        let (a, b, this) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        assert_eq!(fulfils_besides([a, b], this), 2, "before the intent");
        assert_eq!(fulfils_besides([a, this, b], this), 2, "after it");
        assert!(funds_cover(
            U256::from(need),
            10_000_000,
            1_000_000_000,
            fulfils_besides([a, this, b], this)
        ));
        assert!(card_room(1, 0, 2));
        assert!(!card_room(1, 1, 2));
        assert!(!card_room(3, 0, 2), "a look-ahead queue of inline work");
        assert!(card_room(0, 0, 0), "a cap of 0 counts as 1");
    }

    #[test]
    fn new_witness_work_waits_for_the_operator() {
        let (risc0, sp1) = (
            zkminer_prover_protocol::BACKEND_RISC0,
            zkminer_prover_protocol::BACKEND_SP1,
        );
        assert_eq!(claims_held_reason(false, false, None, false, risc0), None);
        assert_eq!(
            claims_held_reason(false, false, None, true, risc0),
            Some("risc0 is switched off")
        );
        assert_eq!(claims_held_reason(false, false, None, false, sp1), None);
        assert_eq!(
            claims_held_reason(false, false, None, true, sp1),
            Some("SP1 is switched off")
        );
        assert_eq!(
            claims_held_reason(false, true, None, true, sp1),
            Some("claiming is paused")
        );
        assert_eq!(
            claims_held_reason(true, false, None, false, risc0),
            Some("the miner drives held locks only")
        );
        // A benchmark holds witness claims as it holds inline ones.
        assert_eq!(
            claims_held_reason(false, false, Some("a benchmark is running"), false, sp1),
            Some("a benchmark is running")
        );
        assert_eq!(
            claims_held_reason(false, false, Some("a benchmark is running"), true, risc0),
            Some("a benchmark is running")
        );
    }

    #[test]
    fn unserved_jobs_are_set_aside_for_their_verdict_or_the_inline_ttl() {
        assert_eq!(UNSERVED_SET_ASIDE, Duration::from_secs(600));
        assert_eq!(verdict_set_aside(1_000, 400), Duration::from_secs(600));
        assert_eq!(verdict_set_aside(1_000, 2_000), Duration::ZERO);
        assert!(SERVING_OFF_SET_ASIDE < UNSERVED_SET_ASIDE);
    }

    /// A released witness lock left no verdict, so its job reopened and was re-locked from the
    /// retained bundle once the release cooldown ended, at another 5% each time.
    /// The post-lock verdict is final and outlives any job's window (at most 7 days), so a restart
    /// reading it back never locks the job again.
    #[test]
    fn a_job_released_after_a_lock_is_never_locked_again() {
        for prior in [0u8, 3, 200] {
            let p = verdict_plan(PostLockFailure, prior, 0.5);
            assert!(p.final_verdict);
            assert!(
                p.ttl_secs >= 7 * 24 * 3600 + 3600,
                "outlives the window and the cooldown"
            );
        }
    }

    /// An Open job never expires on chain, so the 8-day post-lock verdict lapsed and the job could
    /// be locked again. It now lasts until the job is terminal (the store pass drops it then), and
    /// its set-aside stays representable as an `Instant`.
    #[test]
    fn a_post_lock_verdict_lasts_until_the_job_is_terminal() {
        let now = 1_800_000_000u64;
        let p = verdict_plan(PostLockFailure, 0, 0.5);
        let at = verdict_expires_at(PostLockFailure, p.ttl_secs, now);
        assert_eq!(at, VERDICT_UNTIL_TERMINAL);
        assert!(lasts_until_terminal(PostLockFailure, at));
        assert!(
            at > verdict_drop_cutoff(u64::MAX - 1),
            "never dropped by expiry"
        );
        // A tally shares the reason, never the expiry.
        assert!(!lasts_until_terminal(
            PostLockFailure,
            now + POST_LOCK_TALLY_TTL_SECS
        ));
        assert_eq!(verdict_expires_at(HostInternal, 30, now), now + 30);
        assert!(!lasts_until_terminal(HostInternal, VERDICT_UNTIL_TERMINAL));
        // The set-aside is capped (an Instant plus u64::MAX seconds panics).
        assert_eq!(verdict_set_aside(at, now), MAX_SET_ASIDE);
        let _ = std::time::Instant::now() + verdict_set_aside(at, now);
        assert_eq!(verdict_set_aside(now + 60, now), Duration::from_secs(60));
    }

    /// One caller whose guest reliably fails during proving quarantined a one-card host for 7 days
    /// by itself (two failures of a class). The device tally now counts distinct callers.
    #[test]
    fn a_device_is_quarantined_by_two_callers_not_one() {
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let mut device = 0u8;
        let mut counted: std::collections::HashSet<Address> = Default::default();
        for caller in [a, a, a] {
            device = device_tally_after(device, !counted.insert(caller));
        }
        assert_eq!(device, 1);
        assert!(
            device < POST_LOCK_DEVICE_LIMIT,
            "one caller never quarantines a device"
        );
        device = device_tally_after(device, !counted.insert(b));
        assert!(device >= POST_LOCK_DEVICE_LIMIT, "a second caller does");
        let gpu = PostLockFailureClass::Gpu;
        assert_ne!(
            device_caller_tally_key("0000:01:00.0", gpu, a),
            device_caller_tally_key("0000:01:00.0", gpu, b)
        );
        assert_ne!(
            device_caller_tally_key("0000:01:00.0", gpu, a),
            device_tally_key("0000:01:00.0", gpu)
        );
        assert_ne!(
            device_caller_tally_key("0000:01:00.0", gpu, a),
            device_caller_tally_key("0000:01:00.0", PostLockFailureClass::ProverCrash, a)
        );
        assert_eq!(device_tally_after(u8::MAX, false), u8::MAX);
    }

    /// The quarantine applies to new locks: a lock held on a host whose only card was quarantined
    /// (by another lock's failures) waited out its window and was released at a penalty. It now
    /// prefers the cards not quarantined and keeps proving on a quarantined one otherwise.
    #[test]
    fn a_held_lock_keeps_proving_on_a_quarantined_card() {
        let any = |_: &str| true;
        let one = vec![("gpu0".to_string(), 20u8)];
        let q: std::collections::HashSet<String> = ["gpu0".to_string()].into();
        assert_eq!(
            held_lock_prove_sizes(&one, &q, &[20], any).get("gpu0"),
            Some(&20)
        );
        assert_eq!(
            held_lock_prove_sizes(&one, &Default::default(), &[20], any).get("gpu0"),
            Some(&20)
        );
        let two = vec![("gpu0".to_string(), 20u8), ("gpu1".to_string(), 20u8)];
        let sizes = held_lock_prove_sizes(&two, &q, &[20], any);
        assert_eq!(
            sizes.keys().collect::<Vec<_>>(),
            vec!["gpu1"],
            "a healthy card first"
        );
        // Only the quarantined card executes the bundle's po2 that fits: it proves there.
        let mixed = vec![("gpu0".to_string(), 20u8), ("gpu1".to_string(), 16u8)];
        assert_eq!(
            held_lock_prove_sizes(&mixed, &q, &[20], any)
                .keys()
                .collect::<Vec<_>>(),
            vec!["gpu0"]
        );
        assert!(
            held_lock_prove_sizes(&mixed, &q, &[21], any).is_empty(),
            "never at an unexecuted size"
        );
    }

    /// The refusals before a claim that pass on their own are the backoff reasons; their plan
    /// takes no attempt, is never final and carries the job's earlier counts on.
    #[test]
    fn a_passing_condition_takes_no_attempt_and_is_never_final() {
        use SkipReason::*;
        for r in [
            ProveResources,
            BelowReservation,
            NotClaimable,
            OperatorEndpoint,
            FulfilDaTooLarge,
            RetentionFull,
            HostInternal,
        ] {
            assert!(passes_on_its_own(r), "{r:?}");
            // A set-aside only ever replaces a backoff verdict.
            assert!(matches!(r.verdict().retry, Retry::Backoff { .. }), "{r:?}");
        }
        // An ELF that could not be fetched is downloaded again at each look: it keeps its backoff
        // and its end, as do the other backoff reasons the list does not name.
        for r in [
            ElfUnavailable,
            VerifierSelectorMismatch,
            ArtifactUnavailable,
            BuilderSourceLagging,
            RunnerCrashed,
            GuestFailed,
            NotAdmitted,
            LimitsAboveHostMaxima,
            JournalTooLarge,
        ] {
            assert!(!passes_on_its_own(r), "{r:?}");
        }
        let (carry, plan) = passing_plan(None);
        assert_eq!(
            plan,
            VerdictPlan {
                attempts: 0,
                ttl_secs: PASSING_SET_ASIDE_SECS,
                final_verdict: false
            }
        );
        assert_eq!(carry.backoff_verdicts, 0);
        let stored = zkminer_witness::verdict::VerdictRecord {
            job_id: B256::ZERO,
            reason: GuestFailed,
            attempts: 1,
            recorded_at: 0,
            expires_at: 0,
            wasmtime_version: None,
            count_of: None,
            simulation_failures: 1,
            backoff_verdicts: 3,
        };
        let (carry, plan) = passing_plan(Some(&stored));
        assert_eq!((plan.attempts, plan.final_verdict), (1, false));
        assert_eq!(carry.count_of, Some(GuestFailed));
        assert_eq!((carry.simulation_failures, carry.backoff_verdicts), (1, 3));
    }

    /// A job only the quarantined (fast) card can finish is not claimed: a new claim is planned on
    /// the cards not quarantined, and the slow one cannot finish it (800 M cycles in an 1800 s
    /// window: about 984 s on the fast card, 4060 s on the slow one, margin 1.5).
    #[test]
    fn a_job_only_a_quarantined_card_finishes_is_not_claimed() {
        let card = |device: &str, cps: f64| CardPlan {
            device: device.into(),
            cps,
            fixed_secs: 60,
        };
        let cards = vec![("fast", card("gpu0", 1.3e6)), ("slow", card("gpu1", 0.3e6))];
        let q: std::collections::HashSet<String> = ["fast".to_string()].into();
        let fits = |cards: Vec<(&str, CardPlan)>| {
            let plans: Vec<CardPlan> = cards.into_iter().map(|(_, c)| c).collect();
            eligible_cards(&plans, 1.5, 800_000_000, 0, 3600, |need| need <= 1800)
                .into_iter()
                .map(|c| c.device)
                .collect::<Vec<_>>()
        };
        assert_eq!(fits(cards.clone()), ["gpu0"], "the fast card alone fits it");
        let claimable = claim_cards(cards, |(slot, _)| slot, &q);
        assert_eq!(claimable.len(), 1);
        assert!(
            fits(claimable).is_empty(),
            "no card a claim may take fits it"
        );
        assert_eq!(
            claim_cards(vec!["fast".to_string(), "slow".to_string()], |s| s, &q),
            ["slow"]
        );
    }

    /// A held lock that only the quarantined (fast) card can finish in the time left is proven
    /// there: preferring the healthy card, too slow for it, left the dispatcher (told to use only
    /// the cards that finish in time) no card, and the lock was released after three attempts in
    /// seconds, a release penalty nobody was counted for.
    #[test]
    fn a_held_lock_goes_to_the_quarantined_card_when_only_it_finishes_in_time() {
        let cards = vec![("fast".to_string(), 20u8), ("slow".to_string(), 20u8)];
        let q: std::collections::HashSet<String> = ["fast".to_string()].into();
        let only_fast = |slot: &str| slot == "fast";
        let sizes = held_lock_prove_sizes(&cards, &q, &[20], only_fast);
        assert!(
            sizes.keys().any(|s| only_fast(s)),
            "the sizes given to the dispatcher meet the cards that finish in time: {sizes:?}"
        );
        // Both finish in time: the healthy one, as before.
        let sizes = held_lock_prove_sizes(&cards, &q, &[20], |_| true);
        assert_eq!(sizes.keys().collect::<Vec<_>>(), vec!["slow"]);
    }

    #[test]
    fn post_lock_tallies_are_keyed_apart_and_expire() {
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        assert_ne!(caller_tally_key(a), caller_tally_key(b));
        let gpu = |bus: &str| device_tally_key(bus, PostLockFailureClass::Gpu);
        assert_ne!(
            gpu("0000:02:00.0"),
            device_tally_key("0000:02:00.0", PostLockFailureClass::ProverCrash)
        );
        assert_ne!(gpu("0000:02:00.0"), gpu("0000:03:00.0"));
        assert_ne!(
            caller_tally_key(a),
            device_tally_key(&format!("{a}"), PostLockFailureClass::Gpu)
        );
        assert_eq!(tally_count(2, 100, 99), 2);
        assert_eq!(tally_count(2, 100, 100), 0, "expired: starts again");
        let mut classes: Vec<u8> = POST_LOCK_CLASSES.iter().map(|c| *c as u8).collect();
        classes.dedup();
        assert_eq!(classes.len(), 7);
    }

    #[test]
    fn a_pin_goes_only_on_evidence() {
        let us = Address::repeat_byte(0xaa);
        let other = Address::repeat_byte(0xbb);
        let read = |status, prover, reopen_count, at_block| PinRead {
            status,
            prover,
            reopen_count,
            at_block,
            at_timestamp: None,
        };
        let at = |r: PinRead, t: u64| PinRead {
            at_timestamp: Some(t),
            ..r
        };
        const AGE: u64 = 900;
        // Pinned at block 100 / t=10_000 for reopen 1; the claim never confirmed.
        let pending = PinFacts {
            reopen_count: Some(1),
            lock_block: 0,
            pinned_at_block: 100,
            pinned_at_unix: 10_000,
        };
        // A read showing it Open from a block mined before the claim-intent age keeps the pin.
        assert!(!pin_lock_gone(
            &pending,
            &at(read(0, Address::ZERO, 1, 120), 10_100),
            us,
            AGE
        ));
        assert!(
            !pin_lock_gone(
                &pending,
                &at(read(0, Address::ZERO, 1, 99), 20_000),
                us,
                AGE
            ),
            "a read below the pin"
        );
        assert!(
            !pin_lock_gone(&pending, &read(0, Address::ZERO, 1, 120), us, AGE),
            "its block's time unknown"
        );
        // A read from a block mined past the claim-intent age since the pin: never landed.
        assert!(pin_lock_gone(
            &pending,
            &at(read(0, Address::ZERO, 1, 120), 10_900),
            us,
            AGE
        ));
        assert!(pin_lock_gone(
            &pending,
            &at(read(1, other, 1, 120), 10_900),
            us,
            AGE
        ));
        // Ours and Locked: held, never gone.
        assert!(!pin_lock_gone(
            &pending,
            &at(read(1, us, 1, 120), 99_999),
            us,
            AGE
        ));
        // A risen reopen count ends the instance on any read, unless the job reads Locked by us.
        assert!(pin_lock_gone(
            &pending,
            &read(0, Address::ZERO, 2, 50),
            us,
            AGE
        ));
        assert!(pin_lock_gone(&pending, &read(1, other, 2, 50), us, AGE));
        assert!(
            !pin_lock_gone(&pending, &read(1, us, 2, 50), us, AGE),
            "ours and Locked: never gone"
        );
        // A confirmed lock: gone only on a read at or after the lock block.
        let held = PinFacts {
            lock_block: 200,
            ..pending
        };
        assert!(
            !pin_lock_gone(&held, &at(read(0, Address::ZERO, 1, 199), 99_999), us, AGE),
            "lags our lock"
        );
        assert!(pin_lock_gone(&held, &read(1, other, 1, 200), us, AGE));
        assert!(!pin_lock_gone(&held, &read(1, us, 1, 300), us, AGE));
        // A pin with no evidence recorded (an older pin): only the reopen count can end it, and
        // without a count, nothing.
        let bare = PinFacts {
            pinned_at_block: 100,
            ..Default::default()
        };
        assert!(!pin_lock_gone(
            &bare,
            &at(read(0, Address::ZERO, 5, 500), 99_999),
            us,
            AGE
        ));
        // Only the never-confirmed rule reads a block's time, and only when nothing else decided.
        assert!(pin_read_needs_time(
            &pending,
            &read(0, Address::ZERO, 1, 120),
            us
        ));
        assert!(!pin_read_needs_time(
            &pending,
            &read(0, Address::ZERO, 2, 120),
            us
        ));
        assert!(!pin_read_needs_time(&pending, &read(1, us, 1, 120), us));
        assert!(!pin_read_needs_time(
            &held,
            &read(0, Address::ZERO, 1, 220),
            us
        ));
        assert!(!pin_read_needs_time(
            &pending,
            &read(0, Address::ZERO, 1, 99),
            us
        ));
    }

    /// The claim was pending while a lagging replica (head after the pin's block, before the claim
    /// mined) showed the job Open; chain time was already past the claim-intent age since the pin, so
    /// the pin went, while the claim then landed: a held lock with no pin. The read's own block must
    /// now have been mined that late.
    #[test]
    fn a_lagging_read_never_proves_a_claim_did_not_land() {
        let us = Address::repeat_byte(0xaa);
        let pending = PinFacts {
            reopen_count: Some(0),
            lock_block: 0,
            pinned_at_block: 1_000,
            pinned_at_unix: 50_000,
        };
        let lagging = PinRead {
            status: 0,
            prover: Address::ZERO,
            reopen_count: 0,
            at_block: 1_001,
            at_timestamp: Some(50_012),
        };
        assert!(
            !pin_lock_gone(&pending, &lagging, us, 900),
            "chain time now is no evidence about that read"
        );
        let late = PinRead {
            at_block: 1_450,
            at_timestamp: Some(50_900),
            ..lagging
        };
        assert!(pin_lock_gone(&pending, &late, us, 900));
    }

    #[test]
    fn segments_and_sizes() {
        assert_eq!(segment_need([3, 9, 4]), 9);
        assert_eq!(segment_need([]), 0);
        assert!(segments_fit(1, 1, 2 + SEGMENT_FLOOR_BYTES));
        assert!(!segments_fit(1, 2, 2 + SEGMENT_FLOOR_BYTES));
        let cards = vec![
            ("a".to_string(), 20u8),
            ("b".to_string(), 18),
            ("c".to_string(), 16),
        ];
        let sizes = witness_prove_sizes(&cards, &[18, 20]);
        assert_eq!(sizes.get("a"), Some(&20));
        assert_eq!(sizes.get("b"), Some(&18));
        assert_eq!(
            sizes.get("c"),
            None,
            "no executed po2 fits it: it never proves the bundle"
        );
        assert!(
            witness_prove_sizes(&cards, &[21]).is_empty(),
            "no fallback to an unexecuted size"
        );
    }

    #[test]
    fn divergence_and_rate() {
        assert!(divergence_reusable(true, 8, 8));
        assert!(!divergence_reusable(false, 8, 8));
        assert!(
            !divergence_reusable(true, 0, 40_000),
            "a journal that did not come back whole"
        );
        assert!(!divergence_reusable(true, 40_000, 40_000), "over the cap");
        assert_eq!(rate_secs_left(100, 40), 60);
        assert_eq!(rate_secs_left(40, 100), 0);
    }
}
