//! SP1's pre-claim provability check and its typed proof failures: what the host, the measure
//! worker and the prove worker share.
//!
//! - **The tiers a measurement checks a job at.** The fork's shape pass (inside its integrated
//!   provability check) replays the splicer at each element threshold it is given, and refuses a
//!   job that fails at any of them. A card that runs out of GPU memory steps down a tier
//!   (`sp1_tier_below`) and retries the claimed job there, so the check covers every tier a card
//!   of this host can step down to, not only the tier it starts at. The measure workers are
//!   server-less and do not know the cards, so the dispatcher hands them the union over its SP1
//!   cards ([`SP1_CHECK_TIERS_ENV`]).
//! - **The check's two phases and what they found** ([`Sp1CheckRequest`], [`Sp1DeepCheckRequest`],
//!   [`Sp1CheckSummary`]): every measurement runs the cheap layers, whose memory is small and fixed,
//!   and prices the deeper ones from its shape plan ([`DeepPrediction`]); the host runs those, for
//!   the jobs its gating policy routes to them, in a deep check of their own whose memory, CPU and
//!   wall time it sizes from that price (never from gas), and reads back what ran, so its claim
//!   decision knows what was checked.
//! - **The typed failure cause** an SP1 server reports for a failed proof (`failure-cause-v1`): a
//!   closed table of `(cause, stage)`, matched by whole-string equality only. The prove worker maps
//!   a cause to an [`ErrorKind`] ([`error_kind_for`]); nothing classifies a proof failure by
//!   searching text a guest can reach.
//! - **The proving settings** a server reports (`proving-settings-v1`), compared with the ones the
//!   check assumed ([`settings_outside_check`]).

use crate::types::{sp1_fork_threshold_for_total_vram, sp1_measured_configs, ErrorKind, Sp1Gpu};

/// Every element threshold any SP1 card of this release may prove at, ascending: 67M (only a
/// 16 GB AMD card under Windows steps down to it), 134M, 268M, 285M (24 GB AMD) and the fork's
/// full 402M. What a measurement checks when it does not know the host's cards.
pub const SP1_ALL_TIERS: [u64; 5] = [
    67_108_864,
    134_217_728,
    268_435_456,
    285_212_672,
    402_653_184,
];

/// The tiers an SP1 worker checks jobs at, set by the dispatcher when it starts one: a
/// comma-separated list of element thresholds ([`format_tiers`]). Unset or unreadable:
/// [`SP1_ALL_TIERS`], which never checks less than the host's cards need.
pub const SP1_CHECK_TIERS_ENV: &str = "ZKMINER_SP1_CHECK_TIERS";

/// The tiers a card of `gpu`'s kind with `total` bytes of VRAM may prove a claimed job at: the tier
/// its server picks for itself, and every measured configuration its worker may choose or step down
/// to after running out of memory (the step-down ladder `sp1_tier_below` walks), ascending.
/// `operator`: a threshold the operator fixed by hand (`SP1_GPU_ELEMENT_THRESHOLD`), which the
/// worker then uses as is. An unknown card (`total` unread) gets every tier: nothing bounds it.
pub fn sp1_step_down_ladder(gpu: Sp1Gpu, total: Option<u64>, operator: Option<u64>) -> Vec<u64> {
    let Some(total) = total else {
        let mut tiers = SP1_ALL_TIERS.to_vec();
        tiers.extend(operator);
        tiers.sort_unstable();
        tiers.dedup();
        return tiers;
    };
    let server = sp1_fork_threshold_for_total_vram(total);
    let mut tiers: Vec<u64> = sp1_measured_configs(gpu, Some(total), None)
        .configs
        .iter()
        .map(|(c, _)| c.threshold)
        .filter(|t| *t <= server)
        .collect();
    tiers.push(server);
    tiers.extend(operator.map(|o| o.min(server)));
    tiers.sort_unstable();
    tiers.dedup();
    tiers
}

/// The tiers a measurement on a host with these SP1 `cards` (kind, total VRAM) checks at: the union
/// of each card's [`sp1_step_down_ladder`]. No card known (a measure-only process, `zkminer
/// simulate`): [`SP1_ALL_TIERS`].
pub fn sp1_check_tiers(cards: &[(Sp1Gpu, Option<u64>)], operator: Option<u64>) -> Vec<u64> {
    if cards.is_empty() {
        return sp1_step_down_ladder(Sp1Gpu::Cuda, None, operator);
    }
    let mut tiers: Vec<u64> = cards
        .iter()
        .flat_map(|(gpu, total)| sp1_step_down_ladder(*gpu, *total, operator))
        .collect();
    tiers.sort_unstable();
    tiers.dedup();
    tiers
}

/// `tiers` as [`SP1_CHECK_TIERS_ENV`] carries them.
pub fn format_tiers(tiers: &[u64]) -> String {
    tiers
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// The tiers [`SP1_CHECK_TIERS_ENV`]'s value `raw` names, ascending and deduplicated, or
/// [`SP1_ALL_TIERS`] when it is unset, empty, or any entry is not a threshold: a list that cannot
/// be read checks every tier rather than fewer than a card needs.
pub fn parse_tiers(raw: Option<&str>) -> Vec<u64> {
    let Some(raw) = raw.map(str::trim).filter(|r| !r.is_empty()) else {
        return SP1_ALL_TIERS.to_vec();
    };
    let parsed: Option<Vec<u64>> = raw
        .split(',')
        .map(|t| t.trim().parse::<u64>().ok().filter(|t| *t >= 1 << 20))
        .collect();
    match parsed {
        Some(mut tiers) if !tiers.is_empty() => {
            tiers.sort_unstable();
            tiers.dedup();
            tiers
        }
        _ => SP1_ALL_TIERS.to_vec(),
    }
}

/// The CPU-seconds the precompile layer spends per checked precompile event at most: the emulated
/// memory rows of each event, not the precompile's own rows, are its cost (about 1.4-1.7 CPU-ms an
/// event for the U256, BLS12-381 and secp256k1 codes, measured at the release flags). Gas does not
/// price it: a few million gas of precompile calls can cost minutes of CPU here.
pub const PRECOMPILE_CHECK_CPU_SECS_PER_EVENT: f64 = 1.7e-3;

/// The memory the precompile layer holds per checked precompile event at most (its pending record:
/// about 57-64 KB an event, measured). The fork flushes the pending record only every 2^20 rows of
/// the codes' own chips, so below that the whole run's checked events are held at once.
pub const PRECOMPILE_CHECK_BYTES_PER_EVENT: u64 = 64 * 1024;

/// The precompile event cap that keeps the precompile layer within `cpu_secs` of CPU and
/// `max_bytes` of memory, and at most `hard_cap` events (0: no hard cap). A job with more events is
/// not refused for it: the layer stops at the cap and the host decides (`precompile_capped`).
pub fn precompile_event_cap(cpu_secs: u32, max_bytes: u64, hard_cap: u64) -> u64 {
    let by_cpu = (f64::from(cpu_secs) / PRECOMPILE_CHECK_CPU_SECS_PER_EVENT) as u64;
    let by_bytes = max_bytes / PRECOMPILE_CHECK_BYTES_PER_EVENT;
    let cap = by_cpu.min(by_bytes).max(1);
    if hard_cap > 0 {
        cap.min(hard_cap)
    } else {
        cap
    }
}

/// What the full check holds beside its records: the second execution, the precompile artifacts,
/// the shape plan (about 1.5 GB, measured at 402M).
pub const FULL_CHECK_BASE_BYTES: u64 = 3 * 512 * 1024 * 1024;

/// What one shard record of the full check holds with its traces, at most, at element threshold
/// `tier`: about 12 bytes a cell (the fork's `predict`), and no shard exceeds the tier. A bound by
/// the tier alone, for a job whose plan is not known.
pub fn full_check_record_bytes_at(tier: u64) -> u64 {
    tier.saturating_mul(12)
}

/// The most the full check holds at once with `records` shard records in flight, each holding at
/// most `record_bytes` ([`DeepPrediction::full_check_record_bytes`], or
/// [`full_check_record_bytes_at`] of a tier).
pub fn full_check_peak_bytes(records: u8, record_bytes: u64) -> u64 {
    FULL_CHECK_BASE_BYTES.saturating_add(u64::from(records.max(1)).saturating_mul(record_bytes))
}

/// What an SP1 measurement's provability check runs (`WorkerCommand::Execute::sp1_check`): the
/// measurement's layers, which every SP1 measurement runs whatever this says, in its one execution:
/// the executor's notes, completeness, the shape pass at [`SP1_CHECK_TIERS_ENV`]'s tiers and the
/// final-state memory check. They hold little beside the guest, a fixed amount the host charges
/// every measurement. The deeper layers (the precompile check, the full check) do not run here:
/// the measurement prices them from its shape plan ([`DeepPrediction`]), and the host runs them,
/// when its gating policy routes the job to them, in a deep check of their own
/// ([`Sp1DeepCheckRequest`]) under a reservation sized from that price (protocol 26).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Sp1CheckRequest {
    /// The precompile codes a deep check would check, the hash codes (SHA-256, Keccak, Poseidon2)
    /// too; else only the field-arithmetic ones (the executor's notes range-check the hashes' words
    /// exactly). What the prediction counts.
    pub all_precompile_codes: bool,
    /// The shape pass's cap on core shards per tier (a refusal above it).
    pub max_core_shards: u32,
    /// Threads the check's replays may use; 0: every logical CPU.
    pub threads: u32,
}

/// The standard depth's precompile event cap when the host names none.
pub const SP1_CHECK_EVENT_CAP: u64 = 300_000;

/// The standard shape-pass cap: 20,000 shards a tier, about 12 s of planning.
pub const SP1_CHECK_SHARD_CAP: u32 = 20_000;

impl Default for Sp1CheckRequest {
    fn default() -> Self {
        Self {
            all_precompile_codes: false,
            max_core_shards: SP1_CHECK_SHARD_CAP,
            threads: 0,
        }
    }
}

/// What an SP1 deep check runs (`WorkerCommand::Sp1DeepCheck`, protocol 26): the job executed again
/// with the measurement's layers, and the deeper ones this asks for, under a reservation the host
/// sized from the measurement's [`DeepPrediction`] ([`Self::peak_bytes`]). A layer it asks for that
/// does not run refuses the job, as in the measurement.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Sp1DeepCheckRequest {
    /// Run the precompile check.
    pub precompile_check: bool,
    /// Check every precompile code, the hash codes too; else only the field-arithmetic ones.
    pub all_precompile_codes: bool,
    /// Count the checked precompile events' local interactions too.
    pub interactions: bool,
    /// Stop the precompile layer past this many events of the codes it checks (0: no cap); see
    /// [`precompile_event_cap`]. A deep check sets it to the events the measurement saw, so a run
    /// that makes more than its reservation was sized for stops instead of growing past it.
    pub precompile_event_cap: u64,
    /// The shape pass's cap on core shards per tier (a refusal above it).
    pub max_core_shards: u32,
    /// Threads the replays and the full check may use; 0: every logical CPU.
    pub threads: u32,
    /// Run the full check (every chip of every planned shard, traced on the CPU and checked against
    /// the whole AIR, the LogUp balance and the chain across shards) when its predicted cost is at
    /// most this many CPU-seconds; 0: do not run it. Above the cap it does not run, and the summary
    /// says so ([`FullCheckOutcome::OverCap`]).
    pub full_check_cpu_secs: u32,
    /// Shard records the full check holds at once (memory against wall time).
    pub full_check_records: u8,
}

impl Default for Sp1DeepCheckRequest {
    fn default() -> Self {
        Self {
            precompile_check: false,
            all_precompile_codes: false,
            interactions: false,
            precompile_event_cap: SP1_CHECK_EVENT_CAP,
            max_core_shards: SP1_CHECK_SHARD_CAP,
            threads: 0,
            full_check_cpu_secs: 0,
            full_check_records: 2,
        }
    }
}

impl Sp1DeepCheckRequest {
    /// Whether it asks for any layer the measurement does not run.
    pub fn asks_deep_layers(&self) -> bool {
        self.precompile_check || self.full_check_cpu_secs > 0
    }

    /// The most this check may hold beyond the measurement's layers, for a job the measurement
    /// priced as `prediction`: the precompile layer's at the events it checks, or the full check's,
    /// whichever is more (the full check runs on a second execution, after the precompile layer has
    /// ended).
    pub fn peak_bytes(&self, prediction: &DeepPrediction) -> u64 {
        let precompile = if self.precompile_check {
            prediction.precompile_peak_bytes()
        } else {
            0
        };
        let full = if self.full_check_cpu_secs > 0 {
            prediction.full_check_peak_bytes(self.full_check_records)
        } else {
            0
        };
        precompile.max(full)
    }
}

/// What a measurement predicts the deeper layers of the check cost for its job, from its shape plan
/// at the tier the full check runs at (the largest checked) and the fork's cost model: what the host
/// sizes a deep check's reservation, CPU budget and wall time from.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DeepPrediction {
    /// Precompile events the run makes, every code.
    pub precompile_events: u64,
    /// Of them, the events of the codes a deep check checks
    /// ([`Sp1CheckRequest::all_precompile_codes`]): what the precompile layer holds, costs and
    /// counts against its cap.
    pub checked_precompile_events: u64,
    /// The element threshold the full check would run at.
    pub full_check_tier: u64,
    /// The full check's predicted CPU-seconds.
    pub full_check_cpu_secs: f64,
    /// What one shard record of the full check would hold with its traces.
    pub full_check_record_bytes: u64,
}

impl DeepPrediction {
    /// The precompile layer's predicted CPU-seconds.
    pub fn precompile_cpu_secs(&self) -> f64 {
        self.checked_precompile_events as f64 * PRECOMPILE_CHECK_CPU_SECS_PER_EVENT
    }

    /// What the precompile layer would hold at most.
    pub fn precompile_peak_bytes(&self) -> u64 {
        self.checked_precompile_events
            .saturating_mul(PRECOMPILE_CHECK_BYTES_PER_EVENT)
    }

    /// What the full check would hold at most with `records` shard records in flight.
    pub fn full_check_peak_bytes(&self, records: u8) -> u64 {
        full_check_peak_bytes(records, self.full_check_record_bytes)
    }
}

/// What became of the full check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FullCheckOutcome {
    /// It was not asked for.
    NotAsked,
    /// It ran and passed.
    Passed,
    /// Its predicted cost was above the request's cap, so it did not run.
    OverCap { predicted_cpu_secs: u64 },
    /// A cheaper layer stopped at its own cap first (the precompile events), so it did not run.
    NotRun,
}

/// One tier's shape plan: what the job comes to at that element threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TierArea {
    /// The element threshold.
    pub threshold: u64,
    /// Shards the prover would cut the job into there.
    pub shards: u64,
    /// Their area in cells (the prover's work).
    pub area: u64,
}

/// What an SP1 check found, beside its verdict (a refusal is an error of the measurement or of the
/// deep check; a summary comes only with a run that passed every layer that ran).
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Sp1CheckSummary {
    /// What a verdict of this check holds for: the worker's build (the crate's version and the
    /// SP1 fork commit, which fixes the executor's notes and the precondition table they are kept
    /// in step with) and a digest of the check's options. The same for a measurement and a deep
    /// check of the same options. Empty: not to be cached.
    pub identity: String,
    /// The precompile layer stopped at its event cap: the events past it were not checked.
    pub precompile_capped: bool,
    /// The precompile events the layer saw.
    pub precompile_events: u64,
    /// The full check.
    pub full_check: FullCheckOutcome,
    /// The shape pass's plan at each checked tier, ascending.
    pub tiers: Vec<TierArea>,
    /// The whole check's wall time, the execution included, in seconds.
    pub check_secs: f64,
    /// The full check's own wall time, in seconds.
    pub full_check_secs: f64,
    /// The threads it was given.
    pub threads: u32,
    /// The precompile layer ran over every event the run made and passed.
    pub precompile_checked: bool,
    /// A measurement's price of the deeper layers (protocol 26); `None` from a deep check.
    pub deep: Option<DeepPrediction>,
}

impl Sp1CheckSummary {
    /// Whether the full check ran and passed (and so every shard the prover would prove at its
    /// tier was checked).
    pub fn fully_checked(&self) -> bool {
        self.full_check == FullCheckOutcome::Passed
    }

    /// How much more work the job is at the smallest checked tier than at the largest (its area
    /// there over its area here), at least 1: a card that steps down after running out of memory
    /// proves it at the smaller tier, so its time is sized at the worst one. 1 without plans.
    pub fn worst_tier_ratio(&self) -> f64 {
        let (Some(small), Some(large)) = (self.tiers.first(), self.tiers.last()) else {
            return 1.0;
        };
        if large.area == 0 {
            return 1.0;
        }
        (small.area as f64 / large.area as f64).max(1.0)
    }

    /// An upper bound of the CPU-seconds the check took: its wall time on every thread it had.
    pub fn cpu_secs(&self) -> f64 {
        let threads = if self.threads == 0 { 1 } else { self.threads };
        self.check_secs.max(0.0) * f64::from(threads)
    }
}

/// The line `sp1-gpu-server --capabilities` lists when its failed proofs name their cause
/// (`controller task failed (cause: <cause>/<stage>)`). A worker reads causes only from a server
/// that lists it; any other server's failures are legacy text, read as ambiguous.
pub const FAILURE_CAUSE_CAPABILITY: &str = "failure-cause-v1";

/// The line `sp1-gpu-server --capabilities` lists when it also prints one
/// `setting=NAME=VALUE` line ([`PROVING_SETTING_PREFIX`]) per operator setting in its environment
/// that changes how a proof is cut or checked.
pub const PROVING_SETTINGS_CAPABILITY: &str = "proving-settings-v1";

/// The prefix of a `--capabilities` line that reports a proving setting.
pub const PROVING_SETTING_PREFIX: &str = "setting=";

/// Who a failed SP1 proof is attributed to: the fork's `FailureCause`, mirrored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureCause {
    /// `job`: a function of (program, input) alone, computed on the CPU over the executor's own
    /// data or CPU-generated traces. Every card fails it alike.
    Job,
    /// `ambiguous`: a check over device-generated data failed, or several tasks failed for
    /// different reasons. The guest's or the card's: needs a second card.
    Ambiguous,
    /// `resource`: host or device memory ran out.
    Resource,
    /// `hardware`: the device or server failed.
    Hardware,
}

impl FailureCause {
    /// Every cause, in the fork's order.
    pub const ALL: [Self; 4] = [Self::Job, Self::Ambiguous, Self::Resource, Self::Hardware];

    /// The cause's wire code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Job => "job",
            Self::Ambiguous => "ambiguous",
            Self::Resource => "resource",
            Self::Hardware => "hardware",
        }
    }
}

/// Where in SP1's pipeline a proof stopped: the fork's `FailureStage`, mirrored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailureStage {
    /// The splicer or the shard split, at the proof's shard threshold.
    Splice,
    /// The controller's final-state checks: the run's committed values and final state.
    Completeness,
    /// The first global memory row is not (address 0, value 0).
    MemoryBoundary,
    /// A shard's LogUp-GKR output does not balance.
    ShardInteractions,
    /// A shard's constraints do not vanish.
    ShardConstraints,
}

impl FailureStage {
    /// Every stage, in the fork's order.
    pub const ALL: [Self; 5] = [
        Self::Splice,
        Self::Completeness,
        Self::MemoryBoundary,
        Self::ShardInteractions,
        Self::ShardConstraints,
    ];

    /// The stage's wire code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Splice => "splice",
            Self::Completeness => "completeness",
            Self::MemoryBoundary => "memory-boundary",
            Self::ShardInteractions => "shard-interactions",
            Self::ShardConstraints => "shard-constraints",
        }
    }
}

/// A typed SP1 proof failure, as the server's `ProofFailed` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProvingFailure {
    pub cause: FailureCause,
    pub stage: FailureStage,
}

impl ProvingFailure {
    /// The server's whole error text for this failure (`ProofFailed`'s Display in the fork).
    pub fn wire(&self) -> String {
        format!(
            "controller task failed (cause: {}/{})",
            self.cause.code(),
            self.stage.code()
        )
    }

    /// The failure a text names, by whole-string equality with the closed table
    /// [`ProvingFailure::wire`] writes: never a prefix, a substring or a parse. `None` for every
    /// other text (a legacy `controller task failed`, an out-of-memory report, anything a guest
    /// wrote).
    pub fn from_wire(payload: &str) -> Option<Self> {
        FailureCause::ALL.into_iter().find_map(|cause| {
            FailureStage::ALL
                .into_iter()
                .map(|stage| ProvingFailure { cause, stage })
                .find(|f| payload == f.wire())
        })
    }
}

impl std::fmt::Display for ProvingFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.cause.code(), self.stage.code())
    }
}

impl std::error::Error for ProvingFailure {}

/// The kind an SP1 worker reports a proof failure with whose server named `cause`:
/// - `job` → [`ErrorKind::JobUnprovable`]: the host releases after this one attempt, marks the
///   submitter, blocks the (program, ELF, input) tuple, and holds nothing against the card;
/// - `ambiguous` → [`ErrorKind::ProofFailed`]: one more attempt, on another card;
/// - `resource` → [`ErrorKind::ResourceExhausted`]: the out-of-memory path;
/// - `hardware` → [`ErrorKind::CardFault`]: the host proves the job again on the same card before
///   it holds anything against the card (a failure that repeats is not the card's).
pub fn error_kind_for(cause: FailureCause) -> ErrorKind {
    match cause {
        FailureCause::Job => ErrorKind::JobUnprovable,
        FailureCause::Ambiguous => ErrorKind::ProofFailed,
        FailureCause::Resource => ErrorKind::ResourceExhausted,
        FailureCause::Hardware => ErrorKind::CardFault,
    }
}

/// The `NAME=VALUE` settings a server's `--capabilities` output (`stdout`) reports, in its order.
/// `None` when it does not list [`PROVING_SETTINGS_CAPABILITY`]: an older server reports none, and
/// its environment is the worker's.
pub fn proving_settings(stdout: &str) -> Option<Vec<(String, String)>> {
    let lines: Vec<&str> = stdout.lines().map(str::trim).collect();
    if !lines.contains(&PROVING_SETTINGS_CAPABILITY) {
        return None;
    }
    Some(
        lines
            .iter()
            .filter_map(|l| l.strip_prefix(PROVING_SETTING_PREFIX))
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    )
}

/// The settings the pre-claim check assumes are SP1's defaults: the compress tree's arity and the
/// verification of intermediate proofs. A proof run with another value is cut or checked in a way
/// the check did not cover.
pub const SETTINGS_THE_CHECK_ASSUMES_DEFAULT: [&str; 3] = [
    "SP1_WORKER_MAX_COMPOSE_ARITY",
    "SP1_WORKER_MAX_REDUCE_ARITY",
    "SP1_WORKER_VERIFY_INTERMEDIATES",
];

/// The reported `settings` a proof would run under that the pre-claim check did not run under
/// (`checked_tiers`: the tiers it checked), each as `NAME=VALUE`: an element threshold that is not
/// one of the checked tiers, and any of [`SETTINGS_THE_CHECK_ASSUMES_DEFAULT`] set. Empty: the
/// proof runs under what the check covered. Device trace generation and the shard self-checks are
/// not compared: neither changes what the check covers.
pub fn settings_outside_check(settings: &[(String, String)], checked_tiers: &[u64]) -> Vec<String> {
    settings
        .iter()
        .filter(|(name, value)| {
            if name == crate::types::SP1_ELEMENT_THRESHOLD_ENV {
                value
                    .trim()
                    .parse::<u64>()
                    .map_or(true, |t| !checked_tiers.contains(&t))
            } else {
                SETTINGS_THE_CHECK_ASSUMES_DEFAULT.contains(&name.as_str())
            }
        })
        .map(|(name, value)| format!("{name}={value}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn the_wire_table_is_the_forks_and_matches_whole_strings_only() {
        // The fork's closed table (`sp1_prover::worker::ProofFailed`), spelled out: a change on
        // either side fails here.
        assert_eq!(
            ProvingFailure {
                cause: FailureCause::Job,
                stage: FailureStage::Completeness
            }
            .wire(),
            "controller task failed (cause: job/completeness)"
        );
        let mut seen = std::collections::HashSet::new();
        for cause in FailureCause::ALL {
            for stage in FailureStage::ALL {
                let f = ProvingFailure { cause, stage };
                assert_eq!(ProvingFailure::from_wire(&f.wire()), Some(f));
                assert!(seen.insert(f.wire()));
                // The legacy out-of-memory rule (`is_gpu_oom`) must never read a cause as memory.
                let lower = f.wire().to_lowercase();
                for phrase in ["out of memory", "allocation failed", "out of gpu memory"] {
                    assert!(!lower.contains(phrase), "{lower}");
                }
                assert!(!crate::types::is_gpu_oom(&f.wire()), "{}", f.wire());
            }
        }
        for text in [
            "controller task failed",
            "controller task failed (cause: job/completeness) ",
            " controller task failed (cause: job/completeness)",
            "CudaClientError: The server returned an internal error \n controller task failed \
             (cause: job/completeness)",
            "controller task failed (cause: job/completeness)\n",
            "controller task failed (cause: JOB/completeness)",
            "controller task failed (cause: job/other)",
            "controller task failed: out of GPU memory (a device allocation failed)",
        ] {
            assert_eq!(ProvingFailure::from_wire(text), None, "{text:?}");
        }
    }

    #[test]
    fn each_cause_maps_to_its_kind() {
        assert!(matches!(
            error_kind_for(FailureCause::Job),
            ErrorKind::JobUnprovable
        ));
        assert!(matches!(
            error_kind_for(FailureCause::Ambiguous),
            ErrorKind::ProofFailed
        ));
        assert!(matches!(
            error_kind_for(FailureCause::Resource),
            ErrorKind::ResourceExhausted
        ));
        assert!(matches!(
            error_kind_for(FailureCause::Hardware),
            ErrorKind::CardFault
        ));
    }

    #[test]
    fn a_cards_ladder_reaches_its_floor() {
        // A 16 GB AMD card under Windows steps down to 67M: the check covers it.
        let amd16 = sp1_step_down_ladder(Sp1Gpu::Rocm, Some(16 * GIB), None);
        if cfg!(windows) {
            assert_eq!(amd16.first(), Some(&67_108_864));
        }
        assert!(amd16.contains(&134_217_728));
        // A 32 GB card: its server's own 402M, and the measured 268M and 134M below it.
        let cuda32 = sp1_step_down_ladder(Sp1Gpu::Cuda, Some(32 * GIB), None);
        assert_eq!(cuda32, vec![134_217_728, 268_435_456, 402_653_184]);
        // An 11 GB card: 134M only.
        assert_eq!(
            sp1_step_down_ladder(Sp1Gpu::Cuda, Some(11 * GIB), None),
            vec![134_217_728]
        );
        // The operator's own threshold is checked too, never above the server's.
        assert!(
            sp1_step_down_ladder(Sp1Gpu::Cuda, Some(11 * GIB), Some(100_000_000))
                .contains(&100_000_000)
        );
        assert!(
            !sp1_step_down_ladder(Sp1Gpu::Cuda, Some(11 * GIB), Some(402_653_184))
                .contains(&402_653_184)
        );
        // Unknown VRAM: everything, and the operator's too.
        assert_eq!(
            sp1_step_down_ladder(Sp1Gpu::Intel, None, None),
            SP1_ALL_TIERS.to_vec()
        );
        assert!(sp1_step_down_ladder(Sp1Gpu::Intel, None, Some(100_000_000)).contains(&100_000_000));
    }

    #[test]
    fn a_hosts_tiers_are_the_union_and_round_trip() {
        let cards = [
            (Sp1Gpu::Cuda, Some(32 * GIB)),
            (Sp1Gpu::Cuda, Some(11 * GIB)),
        ];
        let tiers = sp1_check_tiers(&cards, None);
        assert_eq!(tiers, vec![134_217_728, 268_435_456, 402_653_184]);
        assert_eq!(parse_tiers(Some(&format_tiers(&tiers))), tiers);
        assert_eq!(sp1_check_tiers(&[], None), SP1_ALL_TIERS.to_vec());
        for bad in [
            None,
            Some(""),
            Some("  "),
            Some("1,x"),
            Some("12"),
            Some(","),
        ] {
            assert_eq!(parse_tiers(bad), SP1_ALL_TIERS.to_vec(), "{bad:?}");
        }
        assert_eq!(
            parse_tiers(Some(" 268435456 ,134217728,134217728")),
            vec![134_217_728, 268_435_456]
        );
    }

    #[test]
    fn the_precompile_cap_is_priced_by_cpu_and_memory_not_gas() {
        // 300 CPU-s and 12 GiB: about 176k events (an Ethereum block has about 151k).
        let cap = precompile_event_cap(300, 12 * GIB, 300_000);
        assert!((150_000..=200_000).contains(&cap), "{cap}");
        // Memory binds when it is the smaller.
        assert_eq!(
            precompile_event_cap(10_000, GIB, 0),
            GIB / PRECOMPILE_CHECK_BYTES_PER_EVENT
        );
        // The hard cap binds last; never 0.
        assert_eq!(precompile_event_cap(10_000, 100 * GIB, 1_000), 1_000);
        assert_eq!(precompile_event_cap(0, 0, 0), 1);
    }

    fn prediction(checked: u64, record_bytes: u64) -> DeepPrediction {
        DeepPrediction {
            precompile_events: checked * 2,
            checked_precompile_events: checked,
            full_check_tier: 402_653_184,
            full_check_cpu_secs: 100.0,
            full_check_record_bytes: record_bytes,
        }
    }

    #[test]
    fn a_deep_checks_memory_is_sized_from_the_measurements_prediction() {
        let p = prediction(100_000, full_check_record_bytes_at(402_653_184));
        // Nothing asked: nothing beyond the measurement's layers.
        let none = Sp1DeepCheckRequest::default();
        assert!(!none.asks_deep_layers());
        assert_eq!(none.peak_bytes(&p), 0);
        // The precompile layer: its checked events, not every event.
        let pre = Sp1DeepCheckRequest {
            precompile_check: true,
            ..Default::default()
        };
        assert!(pre.asks_deep_layers());
        assert_eq!(
            pre.peak_bytes(&p),
            100_000 * PRECOMPILE_CHECK_BYTES_PER_EVENT
        );
        assert!((p.precompile_cpu_secs() - 170.0).abs() < 1e-6);
        // The full check: the base and each record in flight; two at 402M about 11.2 GB, one about
        // 6.3 GB, both under the 12 GiB the check was once charged on every measurement.
        let full = |records| Sp1DeepCheckRequest {
            full_check_cpu_secs: 150,
            full_check_records: records,
            ..Default::default()
        };
        let two = full(2).peak_bytes(&p);
        assert_eq!(two, FULL_CHECK_BASE_BYTES + 2 * 402_653_184 * 12);
        assert!(two < 12 * GIB, "{two}");
        let one = full(1).peak_bytes(&p);
        assert_eq!(one, FULL_CHECK_BASE_BYTES + 402_653_184 * 12);
        // A small job's records are its own shards' size, not the tier's.
        let small = prediction(0, 50_000_000 * 12);
        assert_eq!(
            full(2).peak_bytes(&small),
            FULL_CHECK_BASE_BYTES + 2 * 50_000_000 * 12
        );
        // Both asked: the larger, as they do not overlap.
        let both = Sp1DeepCheckRequest {
            precompile_check: true,
            ..full(2)
        };
        assert_eq!(both.peak_bytes(&p), two.max(pre.peak_bytes(&p)));
    }

    #[test]
    fn a_summary_sizes_by_the_worst_tier_and_says_what_was_checked() {
        let s = Sp1CheckSummary {
            identity: "x".into(),
            precompile_capped: false,
            precompile_events: 0,
            full_check: FullCheckOutcome::OverCap {
                predicted_cpu_secs: 900,
            },
            tiers: vec![
                TierArea {
                    threshold: 67_108_864,
                    shards: 826,
                    area: 54_900,
                },
                TierArea {
                    threshold: 402_653_184,
                    shards: 2,
                    area: 980,
                },
            ],
            check_secs: 2.0,
            full_check_secs: 0.0,
            threads: 16,
            precompile_checked: false,
            deep: Some(prediction(0, 1)),
        };
        assert!(!s.fully_checked());
        assert!(s.worst_tier_ratio() > 50.0);
        assert_eq!(s.cpu_secs(), 32.0);
        let plain = Sp1CheckSummary {
            tiers: vec![],
            full_check: FullCheckOutcome::Passed,
            ..s
        };
        assert!(plain.fully_checked());
        assert_eq!(plain.worst_tier_ratio(), 1.0);
    }

    #[test]
    fn settings_are_read_only_from_a_server_that_reports_them_and_compared_with_the_check() {
        assert_eq!(
            proving_settings("socket-from-env\nfailure-cause-v1\n"),
            None
        );
        let out = "socket-from-env\nfailure-cause-v1\nproving-settings-v1\n\
                   setting=SP1_GPU_ELEMENT_THRESHOLD=268435456\nsetting=SP1_GPU_TRACEGEN=none\n";
        let settings = proving_settings(out).unwrap();
        assert_eq!(settings.len(), 2);
        let tiers = [134_217_728, 268_435_456, 402_653_184];
        assert!(settings_outside_check(&settings, &tiers).is_empty());
        // A tier the check did not cover.
        assert_eq!(
            settings_outside_check(&settings, &[134_217_728]),
            vec!["SP1_GPU_ELEMENT_THRESHOLD=268435456".to_string()]
        );
        // A compress arity, whatever its value.
        let arity = proving_settings(
            "proving-settings-v1\nsetting=SP1_WORKER_MAX_COMPOSE_ARITY=4\nsetting=junk\n",
        )
        .unwrap();
        assert_eq!(
            settings_outside_check(&arity, &tiers),
            vec!["SP1_WORKER_MAX_COMPOSE_ARITY=4".to_string()]
        );
        // A threshold that is not a number is outside too.
        let bad = vec![(
            crate::types::SP1_ELEMENT_THRESHOLD_ENV.to_string(),
            "big".to_string(),
        )];
        assert_eq!(settings_outside_check(&bad, &tiers).len(), 1);
    }
}
