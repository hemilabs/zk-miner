//! The SP1 fork's pre-claim provability check and its typed proof failures, as this worker uses
//! them (`sp1_sdk::provability`).
//!
//! **The check** comes in two phases. The measurement's own execution
//! (`SP1ContextBuilder::provability_check`) runs the cheap layers: the executor's notes,
//! completeness, the shape pass at every tier a card of this host may prove the job at
//! ([`SP1_CHECK_TIERS_ENV`]) and the final-state memory check, whose memory beside the guest is
//! small and fixed; and it prices the deeper layers from its shape plan (`DeepPrediction`). A deep
//! check (`WorkerCommand::Sp1DeepCheck`) executes the job again with the deeper layers the host
//! asked for: the precompile check, and the full check of every shard when its predicted cost is
//! under the host's cap. [`read_report`] turns the fork's report into this worker's verdict:
//! - any refusal of a layer is a refusal of the job, before any claim, with the layer's typed
//!   reason; so is a layer that was asked for and did not run, and a report that is missing (the
//!   check fails closed: what was not checked does not pass);
//! - a cap is not a refusal: the precompile layer stopping at its event cap, or the full check
//!   priced above its CPU cap, are reported to the host ([`Sp1CheckSummary`]), which decides what
//!   the job gets. A cap never refuses a job that may be provable.
//!
//! **Threads and priority.** The check runs on every logical CPU unless the host names fewer, and
//! the measurement's process runs at a lower priority than the proofs ([`lower_priority`]): a
//! running proof takes the CPU it asks for, and the check takes what is left.
//!
//! **Typed failures.** A server that lists `failure-cause-v1` names a failed proof's cause in the
//! fork's closed wire table; [`typed_failure`] reads it from the server's own error payload only
//! (never from the folded text of the client error) by whole-string equality
//! (`ProofFailed::from_wire`), and maps the fork's types onto the protocol's.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use sp1_sdk::provability as fork;
use zkminer_prover_protocol::sp1_check::{
    parse_tiers, proving_settings, settings_outside_check, DeepPrediction, FailureCause,
    FailureStage, FullCheckOutcome, ProvingFailure, Sp1CheckRequest, Sp1CheckSummary,
    Sp1DeepCheckRequest, TierArea, FAILURE_CAUSE_CAPABILITY, SP1_CHECK_TIERS_ENV,
};

/// What one execution asks the fork's provability check to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckOpts {
    /// Element thresholds the shape pass replays the splicer at: every tier a card of this host
    /// may prove the job at, step-downs included ([`SP1_CHECK_TIERS_ENV`]).
    pub tiers: Vec<u64>,
    /// The layers beyond the measurement's that run, and their bounds: none in a measurement, the
    /// host's choice in a deep check (`WorkerCommand::Sp1DeepCheck`).
    pub depth: Sp1DeepCheckRequest,
    /// A measurement: it prices the deeper layers for the host (`Sp1CheckSummary::deep`).
    pub measurement: bool,
}

impl CheckOpts {
    /// A measurement's check (`Execute::sp1_check`; `None`: the standard one) at the tiers this
    /// worker was started with: the measurement's layers only, the precompile check and the full
    /// check left to a deep check.
    pub(crate) fn measurement(request: Option<Sp1CheckRequest>) -> Self {
        let r = request.unwrap_or_default();
        Self {
            tiers: parse_tiers(std::env::var(SP1_CHECK_TIERS_ENV).ok().as_deref()),
            depth: Sp1DeepCheckRequest {
                precompile_check: false,
                all_precompile_codes: r.all_precompile_codes,
                interactions: false,
                precompile_event_cap: 0,
                max_core_shards: r.max_core_shards,
                threads: r.threads,
                full_check_cpu_secs: 0,
                full_check_records: Sp1DeepCheckRequest::default().full_check_records,
            },
            measurement: true,
        }
    }

    /// A check with the deeper layers `depth` asks for beside the measurement's, at the tiers this
    /// worker was started with: a deep check's, or the witness execute's (whose sandbox holds the
    /// precompile layer up to a cap of its own).
    pub(crate) fn with_layers(depth: Sp1DeepCheckRequest) -> Self {
        Self {
            tiers: parse_tiers(std::env::var(SP1_CHECK_TIERS_ENV).ok().as_deref()),
            depth,
            measurement: false,
        }
    }

    /// The threads the check runs on: the request's, else every logical CPU.
    pub(crate) fn threads(&self) -> usize {
        match self.depth.threads {
            0 => std::thread::available_parallelism().map_or(4, |n| n.get()),
            n => n as usize,
        }
    }

    /// The precompile check a run of these codes and interactions does when it runs.
    fn precompile_check_when_run(&self) -> fork::PrecompileCheck {
        if self.depth.interactions {
            fork::PrecompileCheck::ConstraintsAndInteractions
        } else {
            fork::PrecompileCheck::Constraints
        }
    }

    /// The precompile codes it checks.
    fn codes(&self) -> fork::PrecompileCodes {
        if self.depth.all_precompile_codes {
            fork::PrecompileCodes::All
        } else {
            fork::PrecompileCodes::FieldArithmetic
        }
    }

    /// The fork's options for this check.
    pub(crate) fn provability_opts(&self) -> fork::ProvabilityOpts {
        let r = &self.depth;
        fork::ProvabilityOpts {
            tiers: self.tiers.clone(),
            max_core_shards: u64::from(r.max_core_shards.max(1)),
            precompile_check: if r.precompile_check {
                self.precompile_check_when_run()
            } else {
                fork::PrecompileCheck::Off
            },
            precompile_codes: self.codes(),
            precompile_event_cap: (r.precompile_check && r.precompile_event_cap > 0)
                .then_some(r.precompile_event_cap),
            notes: true,
            full_constraints: r.full_check_cpu_secs > 0,
            full_check: fork::FullCheckSetting {
                // The largest tier: the cheapest to check, row-local faults show at any tier, and
                // the shape pass covers the tier-dependent ones at every tier.
                tier: None,
                cpu_secs_cap: Some(u64::from(r.full_check_cpu_secs)),
                // As the GPU provers count their lookups.
                dependencies_in_trace: true,
                records_in_flight: usize::from(r.full_check_records.max(1)),
            },
            // Not with the full check: given a thread count, the fork builds each shard's record on
            // a pool of its own, outside the async runtime its in-memory artifact client needs, and
            // a precompile shard's record then panics ("no reactor running"), which reads as a
            // refusal of a provable job. Without one it builds them where the runtime is, and
            // traces on the process's pool, every logical CPU (the measure worker's whole process
            // runs below the proofs' priority).
            threads: (r.full_check_cpu_secs == 0).then(|| self.threads()),
            ..Default::default()
        }
    }

    /// What a verdict of this check holds for (`Sp1CheckSummary::identity`): this worker's build
    /// (its version and the SP1 fork commit) and a digest of the fork's options that decide what a
    /// layer checks when it runs (the tiers, the codes, the layers' settings). Left out: the
    /// threads, and the switches and caps that decide whether a layer runs, which the summary says
    /// itself; so a measurement and a deep check of the same work and options share it, and the
    /// host keeps a deep check's verdict under the key its measurement looks up. Empty when the
    /// build does not know its fork commit: such a verdict is not to be cached.
    pub(crate) fn identity(&self) -> String {
        if crate::WORKER_VERSION.ends_with("unknown") {
            return String::new();
        }
        let mut opts = self.provability_opts();
        opts.threads = None;
        opts.precompile_check = self.precompile_check_when_run();
        opts.precompile_event_cap = None;
        opts.full_constraints = false;
        opts.full_check.cpu_secs_cap = None;
        opts.full_check.records_in_flight = 0;
        let Ok(bytes) = bincode::serialize(&opts) else {
            return String::new();
        };
        use sha2::Digest;
        let digest = sha2::Sha256::digest(&bytes);
        let hex: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
        format!("{}/{hex}", crate::WORKER_VERSION)
    }

    /// What the deeper layers would cost for the job `report` planned: its precompile events (every
    /// code, and the codes these options check) and the fork's price of the full check at the
    /// largest planned tier, with one record in flight. `None` without a plan at that tier, which
    /// the host reads as nothing known (not checked).
    fn predict(&self, report: &fork::ProvabilityReport) -> Option<DeepPrediction> {
        let plan = report
            .tier_plans
            .iter()
            .filter(|p| p.error.is_none())
            .max_by_key(|p| p.element_threshold)?;
        let codes = self.codes();
        let (all, checked) =
            plan.precompiles
                .iter()
                .fold((0u64, 0u64), |(all, checked), (code, events, _)| {
                    (
                        all.saturating_add(*events),
                        if codes.checks(*code) {
                            checked.saturating_add(*events)
                        } else {
                            checked
                        },
                    )
                });
        let full = fork::predict(plan, &fork::CostModel::default(), 1);
        Some(DeepPrediction {
            precompile_events: all,
            checked_precompile_events: checked,
            full_check_tier: plan.element_threshold,
            full_check_cpu_secs: full.cpu_secs.max(0.0),
            full_check_record_bytes: full.peak_bytes,
        })
    }
}

/// Asks the execute `context` is built for to run the check `opts` describes.
pub(crate) fn request_check(context: &mut sp1_sdk::SP1ContextBuilder, opts: &CheckOpts) {
    context.provability_check(opts.provability_opts());
}

/// The layers every check asks for, and the ones `opts` adds: each must be in the report, as a
/// verdict (ran, or refused).
fn layers_asked(opts: &fork::ProvabilityOpts) -> Vec<fork::Layer> {
    use fork::Layer as L;
    [
        L::Notes,
        L::Completeness,
        L::ShapePlan,
        L::FinalStateBalance,
        L::Precompiles,
        L::FullCheck,
    ]
    .into_iter()
    .filter(|l| opts.requests(*l))
    .collect()
}

/// This worker's verdict on a measurement's provability `report` (`None`: the execute returned
/// none), for the check `opts` asked for, `check_secs` its wall time: the summary for the host, or
/// the refusal (the first refusing layer's typed reason) that refuses the job before any claim.
pub(crate) fn read_report(
    report: Option<&fork::ProvabilityReport>,
    opts: &CheckOpts,
    check_secs: f64,
) -> Result<Sp1CheckSummary, String> {
    let Some(report) = report else {
        return Err("the provability check was asked for and returned no report".to_string());
    };
    let fork_opts = opts.provability_opts();
    for layer in layers_asked(&fork_opts) {
        if report.layer(layer).is_none() {
            return Err(format!(
                "the provability check's report has no verdict of the {layer:?} layer"
            ));
        }
    }
    let precompile_capped = report
        .layers
        .iter()
        .any(|l| matches!(l.refusal, Some(fork::Refusal::PrecompileCap { .. })));
    let mut full_check = if fork_opts.full_constraints {
        FullCheckOutcome::NotRun
    } else {
        FullCheckOutcome::NotAsked
    };
    for verdict in &report.layers {
        match &verdict.refusal {
            None => {
                if verdict.layer == fork::Layer::FullCheck && verdict.ran {
                    full_check = FullCheckOutcome::Passed;
                }
            }
            // A cap is the host's to route, never a refusal.
            Some(fork::Refusal::PrecompileCap { .. }) => {}
            Some(fork::Refusal::FullCheckCap {
                predicted_cpu_secs, ..
            }) => {
                full_check = FullCheckOutcome::OverCap {
                    predicted_cpu_secs: *predicted_cpu_secs,
                };
            }
            // The full check did not run because the precompile layer stopped at its cap first:
            // the same cap, not a refusal of its own.
            Some(fork::Refusal::LayerNotRun(fork::Layer::FullCheck)) if precompile_capped => {}
            Some(refusal) => return Err(refusal.to_string()),
        }
    }
    let mut tiers: Vec<TierArea> = report
        .tier_plans
        .iter()
        .map(|p| TierArea {
            threshold: p.element_threshold,
            shards: p.shards(),
            area: p.area(),
        })
        .collect();
    tiers.sort_by_key(|t| t.threshold);
    let full_check_secs = report
        .layer(fork::Layer::FullCheck)
        .map_or(0.0, |l| l.micros as f64 / 1e6);
    // The precompile layer ran over every event and refused nothing (the loop above returned on
    // any refusal but its cap).
    let precompile_checked = fork_opts.requests(fork::Layer::Precompiles)
        && !precompile_capped
        && report
            .layer(fork::Layer::Precompiles)
            .is_some_and(|l| l.ran && l.refusal.is_none());
    Ok(Sp1CheckSummary {
        identity: opts.identity(),
        precompile_capped,
        precompile_events: report.precompile_events,
        full_check,
        tiers,
        check_secs,
        full_check_secs,
        threads: opts.threads() as u32,
        precompile_checked,
        deep: if opts.measurement {
            opts.predict(report)
        } else {
            None
        },
    })
}

/// Logs what each layer of the check found and cost.
pub(crate) fn log_report(report: Option<&fork::ProvabilityReport>) {
    let Some(r) = report else {
        return;
    };
    for l in &r.layers {
        tracing::info!(
            "provability {:?}: ran {} in {} us{}{}",
            l.layer,
            l.ran,
            l.micros,
            l.refusal
                .as_ref()
                .map(|why| format!(", refused: {why}"))
                .unwrap_or_default(),
            if l.detail.is_empty() {
                String::new()
            } else {
                format!(" ({})", l.detail)
            }
        );
    }
}

/// Runs this process below the proofs' priority: Below Normal on Windows (the whole process), nice
/// 10 elsewhere (every thread it has, and so every thread they start). A running proof then gets
/// the CPU it asks for and the check uses what is left; an idle host loses nothing. Best effort: a
/// failure is logged once, and the check runs at the normal priority.
pub(crate) fn lower_priority() {
    lower_priority_with(lower_priority_now);
}

/// [`lower_priority`] for a process that still has one thread, which opens no file to find its
/// others (the sandboxed witness execute): the calling thread, which every later thread inherits
/// it from. Its seccomp filter allows `setpriority` on the caller itself.
pub(crate) fn lower_priority_single_threaded() {
    lower_priority_with(lower_priority_caller);
}

fn lower_priority_with(how: fn() -> std::io::Result<()>) {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::Relaxed) {
        return;
    }
    if let Err(e) = how() {
        tracing::warn!("the pre-claim check runs at the normal priority: {e}");
    }
}

#[cfg(target_os = "linux")]
fn lower_priority_caller() -> std::io::Result<()> {
    // SAFETY: no pointers; `who` 0 is the calling thread.
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, CHECK_NICE) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn lower_priority_caller() -> std::io::Result<()> {
    lower_priority_now()
}

/// The nice value [`lower_priority`] sets off Windows.
#[cfg(unix)]
pub(crate) const CHECK_NICE: i32 = 10;

#[cfg(windows)]
fn lower_priority_now() -> std::io::Result<()> {
    type Handle = *mut core::ffi::c_void;
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn SetPriorityClass(process: Handle, class: u32) -> i32;
    }
    const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
    // SAFETY: the pseudo-handle of this process, which needs no rights and is never closed.
    if unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn lower_priority_now() -> std::io::Result<()> {
    // A Linux nice value is each thread's: lower the threads there are (`who` = a thread id), and
    // the calling one last, whose later threads inherit it.
    if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
        for tid in tasks
            .flatten()
            .filter_map(|t| t.file_name().to_str()?.parse::<libc::id_t>().ok())
        {
            // SAFETY: no pointers; a thread that has ended since is an error, ignored.
            unsafe { libc::setpriority(libc::PRIO_PROCESS, tid, CHECK_NICE) };
        }
    }
    lower_priority_caller()
}

#[cfg(all(unix, not(target_os = "linux")))]
fn lower_priority_now() -> std::io::Result<()> {
    // SAFETY: no pointers; `who` 0 is this process.
    if unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, CHECK_NICE) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn lower_priority_now() -> std::io::Result<()> {
    Ok(())
}

/// Whether this worker's server listed [`FAILURE_CAUSE_CAPABILITY`] when last asked
/// (`--capabilities`): only then are its failures' causes read.
static SERVER_NAMES_CAUSES: AtomicBool = AtomicBool::new(false);

/// The proving settings the server last reported that the pre-claim check did not run under
/// (`sp1_check::settings_outside_check`), for the decline.
static SETTINGS_OUTSIDE: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Records what the server's `--capabilities` listed (`stdout`, one capability a line): whether
/// it names its failures' causes, and the proving settings it reports, compared with the tiers
/// this worker's checks run at.
pub(crate) fn note_server_capabilities(stdout: &str) {
    let listed = stdout
        .lines()
        .any(|line| line.trim() == FAILURE_CAUSE_CAPABILITY);
    SERVER_NAMES_CAUSES.store(listed, Ordering::Relaxed);
    let tiers = parse_tiers(std::env::var(SP1_CHECK_TIERS_ENV).ok().as_deref());
    let outside = proving_settings(stdout)
        .map(|settings| settings_outside_check(&settings, &tiers))
        .unwrap_or_default();
    *SETTINGS_OUTSIDE.lock().unwrap_or_else(|p| p.into_inner()) = outside;
}

/// Why the server must not prove: it reported proving settings the pre-claim check did not run
/// under, so a job the check passed could be cut or checked otherwise when proven. `None`: it runs
/// under what the check covered (or reports no settings: its environment is this worker's, whose
/// SP1 settings the dispatcher sets).
pub(crate) fn settings_refusal() -> Option<String> {
    let outside = SETTINGS_OUTSIDE.lock().unwrap_or_else(|p| p.into_inner());
    (!outside.is_empty()).then(|| {
        format!(
            "the sp1-gpu-server would prove under settings the pre-claim provability check did not \
             run under ({}): unset them, or set the element threshold to one of the tiers the \
             check covers",
            outside.join(", ")
        )
    })
}

/// Whether the server names its failures' causes.
pub(crate) fn server_names_causes() -> bool {
    SERVER_NAMES_CAUSES.load(Ordering::Relaxed)
}

/// The protocol's cause for the fork's.
fn cause_of(c: fork::FailureCause) -> FailureCause {
    match c {
        fork::FailureCause::GuestDeterministic => FailureCause::Job,
        fork::FailureCause::Unknown => FailureCause::Ambiguous,
        fork::FailureCause::Resource => FailureCause::Resource,
        fork::FailureCause::Hardware => FailureCause::Hardware,
    }
}

/// The protocol's stage for the fork's.
fn stage_of(s: fork::FailureStage) -> FailureStage {
    match s {
        fork::FailureStage::Splice => FailureStage::Splice,
        fork::FailureStage::Completeness => FailureStage::Completeness,
        fork::FailureStage::MemoryBoundary => FailureStage::MemoryBoundary,
        fork::FailureStage::ShardInteractions => FailureStage::ShardInteractions,
        fork::FailureStage::ShardConstraints => FailureStage::ShardConstraints,
    }
}

/// The typed cause of a failed proof, when the server names causes and its error's payload is
/// exactly one of the fork's closed table's texts; else `None`, and the failure is classified as a
/// legacy one.
pub(crate) fn typed_failure(e: &crate::SdkError) -> Option<ProvingFailure> {
    typed_failure_of(server_names_causes(), e.server_error_payload())
}

/// [`typed_failure`] from its parts: whether the server names causes, and its error's payload.
fn typed_failure_of(names_causes: bool, payload: Option<&str>) -> Option<ProvingFailure> {
    if !names_causes {
        return None;
    }
    let (cause, stage) = fork::ProofFailed::from_wire(payload?)?;
    Some(ProvingFailure {
        cause: cause_of(cause),
        stage: stage_of(stage),
    })
}

/// A failed proof whose server named its cause: carried by type from where the SDK's error is read
/// (`sdk_error`) to the arm that answers the host, which reports it with the cause's kind
/// (`sp1_check::error_kind_for`) instead of classifying the text.
#[derive(Debug)]
pub(crate) struct ServerProofFailed {
    pub failure: ProvingFailure,
}

impl std::fmt::Display for ServerProofFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.failure.wire())
    }
}

impl std::error::Error for ServerProofFailed {}

#[cfg(test)]
mod tests {
    use super::*;
    use zkminer_prover_protocol::sp1_check::SP1_ALL_TIERS;

    fn verdict(
        layer: fork::Layer,
        ran: bool,
        refusal: Option<fork::Refusal>,
    ) -> fork::LayerVerdict {
        fork::LayerVerdict {
            layer,
            ran,
            refusal,
            micros: 1_000,
            detail: String::new(),
        }
    }

    /// A report as the fork assembles it for `opts`, every asked layer passing.
    fn passing(opts: &CheckOpts) -> fork::ProvabilityReport {
        let f = opts.provability_opts();
        fork::ProvabilityReport {
            layers: layers_asked(&f)
                .into_iter()
                .map(|l| verdict(l, true, None))
                .collect(),
            ..Default::default()
        }
    }

    fn with(
        mut r: fork::ProvabilityReport,
        layer: fork::Layer,
        v: fork::LayerVerdict,
    ) -> fork::ProvabilityReport {
        match r.layers.iter_mut().find(|l| l.layer == layer) {
            Some(l) => *l = v,
            None => r.layers.push(v),
        }
        r
    }

    /// A deep check with the precompile layer and, for `full` > 0, the full check under that cap.
    fn opts(full: u32) -> CheckOpts {
        CheckOpts {
            tiers: SP1_ALL_TIERS.to_vec(),
            depth: Sp1DeepCheckRequest {
                precompile_check: true,
                full_check_cpu_secs: full,
                threads: 8,
                ..Default::default()
            },
            measurement: false,
        }
    }

    /// A measurement's check.
    fn measurement() -> CheckOpts {
        CheckOpts {
            tiers: SP1_ALL_TIERS.to_vec(),
            ..CheckOpts::measurement(Some(Sp1CheckRequest {
                threads: 8,
                ..Default::default()
            }))
        }
    }

    #[test]
    fn the_fork_options_follow_the_request() {
        let o = opts(150).provability_opts();
        assert_eq!(o.tiers, SP1_ALL_TIERS.to_vec());
        assert!(o.full_constraints && o.notes && o.final_state_balance);
        assert_eq!(o.full_check.cpu_secs_cap, Some(150));
        assert!(o.full_check.dependencies_in_trace);
        // The full check runs without a thread count (see `provability_opts`).
        assert_eq!(o.threads, None);
        assert_eq!(opts(0).provability_opts().threads, Some(8));
        assert_eq!(o.precompile_event_cap, Some(300_000));
        assert_eq!(o.precompile_codes, fork::PrecompileCodes::FieldArithmetic);
        let o = opts(0).provability_opts();
        assert!(!o.full_constraints);
        // No thread count named: every logical CPU, not a fixed few.
        let all = CheckOpts {
            depth: Sp1DeepCheckRequest::default(),
            ..opts(0)
        };
        assert_eq!(
            all.threads(),
            std::thread::available_parallelism().map_or(4, |n| n.get())
        );
    }

    #[test]
    fn a_passing_report_is_a_summary_and_the_full_check_is_told_apart() {
        let o = opts(150);
        let s = read_report(Some(&passing(&o)), &o, 2.0).unwrap();
        assert_eq!(s.full_check, FullCheckOutcome::Passed);
        assert!(s.fully_checked() && !s.precompile_capped);
        assert_eq!(s.threads, 8);
        let o0 = opts(0);
        let s = read_report(Some(&passing(&o0)), &o0, 2.0).unwrap();
        assert_eq!(s.full_check, FullCheckOutcome::NotAsked);
    }

    #[test]
    fn a_refusing_layer_refuses_with_its_reason() {
        let o = opts(150);
        let r = with(
            passing(&o),
            fork::Layer::Completeness,
            verdict(
                fork::Layer::Completeness,
                true,
                Some(fork::Refusal::Completeness("the run never commits".into())),
            ),
        );
        let e = read_report(Some(&r), &o, 1.0).unwrap_err();
        assert!(e.starts_with("completeness:"), "{e}");
        let r = with(
            passing(&o),
            fork::Layer::FullCheck,
            verdict(
                fork::Layer::FullCheck,
                true,
                Some(fork::Refusal::FullCheck("a shard's constraints".into())),
            ),
        );
        assert!(read_report(Some(&r), &o, 1.0)
            .unwrap_err()
            .starts_with("full check:"));
    }

    #[test]
    fn the_check_fails_closed() {
        let o = opts(150);
        // No report at all.
        assert!(read_report(None, &o, 1.0).is_err());
        // A layer that was asked for and did not run.
        for layer in layers_asked(&o.provability_opts()) {
            let r = with(
                passing(&o),
                layer,
                verdict(layer, false, Some(fork::Refusal::LayerNotRun(layer))),
            );
            assert!(read_report(Some(&r), &o, 1.0).is_err(), "{layer:?}");
            // And one missing from the report.
            let mut r = passing(&o);
            r.layers.retain(|l| l.layer != layer);
            assert!(read_report(Some(&r), &o, 1.0).is_err(), "{layer:?}");
        }
    }

    #[test]
    fn a_cap_is_routed_by_the_host_not_refused() {
        let o = opts(150);
        // The full check priced over its cap: the cheaper layers passed.
        let r = with(
            passing(&o),
            fork::Layer::FullCheck,
            verdict(
                fork::Layer::FullCheck,
                false,
                Some(fork::Refusal::FullCheckCap {
                    predicted_cpu_secs: 900,
                    cap: 150,
                }),
            ),
        );
        let s = read_report(Some(&r), &o, 1.0).unwrap();
        assert_eq!(
            s.full_check,
            FullCheckOutcome::OverCap {
                predicted_cpu_secs: 900
            }
        );
        assert!(!s.fully_checked());
        // The precompile layer at its event cap: the full check did not run after it.
        let r = with(
            with(
                passing(&o),
                fork::Layer::Precompiles,
                verdict(
                    fork::Layer::Precompiles,
                    true,
                    Some(fork::Refusal::PrecompileCap { cap: 10 }),
                ),
            ),
            fork::Layer::FullCheck,
            verdict(
                fork::Layer::FullCheck,
                false,
                Some(fork::Refusal::LayerNotRun(fork::Layer::FullCheck)),
            ),
        );
        let s = read_report(Some(&r), &o, 1.0).unwrap();
        assert!(s.precompile_capped && !s.precompile_checked);
        assert_eq!(s.full_check, FullCheckOutcome::NotRun);
        // But the full check not running without a cap before it is a refusal.
        let r = with(
            passing(&o),
            fork::Layer::FullCheck,
            verdict(
                fork::Layer::FullCheck,
                false,
                Some(fork::Refusal::LayerNotRun(fork::Layer::FullCheck)),
            ),
        );
        assert!(read_report(Some(&r), &o, 1.0).is_err());
    }

    /// The measurement runs the cheap layers only: no precompile check, no full check, whatever
    /// the host's request; a report without them is complete, and its summary prices them.
    #[test]
    fn a_measurement_runs_the_cheap_layers_and_prices_the_deep_ones() {
        let m = measurement();
        let f = m.provability_opts();
        assert_eq!(f.precompile_check, fork::PrecompileCheck::Off);
        assert_eq!(f.precompile_event_cap, None);
        assert!(!f.full_constraints && f.notes && f.final_state_balance);
        assert_eq!(f.tiers, SP1_ALL_TIERS.to_vec());
        assert_eq!(
            layers_asked(&f),
            vec![
                fork::Layer::Notes,
                fork::Layer::Completeness,
                fork::Layer::ShapePlan,
                fork::Layer::FinalStateBalance
            ]
        );
        let mut r = passing(&m);
        use sp1_core_executor::SyscallCode as S;
        let plan = |threshold, core_area_max, precompiles| fork::TierPlan {
            element_threshold: threshold,
            core_shards: 2,
            core_area: 2 * core_area_max,
            core_area_max,
            precompiles,
            ..Default::default()
        };
        r.tier_plans = vec![
            plan(134_217_728, 100_000_000, vec![(S::SECP256K1_ADD, 7, 1)]),
            plan(
                402_653_184,
                300_000_000,
                vec![(S::SECP256K1_ADD, 7, 1), (S::KECCAK_PERMUTE, 5, 1)],
            ),
        ];
        let s = read_report(Some(&r), &m, 1.0).unwrap();
        assert_eq!(s.full_check, FullCheckOutcome::NotAsked);
        assert!(!s.precompile_checked && !s.precompile_capped);
        let d = s.deep.expect("a measurement prices the deep layers");
        // At the largest tier: every code's events, and the field codes' (Keccak is a hash).
        assert_eq!((d.precompile_events, d.checked_precompile_events), (12, 7));
        assert_eq!(d.full_check_tier, 402_653_184);
        // One record: a shard as large as the tier, the job's area being more than one tier's, at
        // 12 bytes a cell (the fork's `predict`).
        assert_eq!(d.full_check_record_bytes, 402_653_184 * 12);
        assert!(d.full_check_cpu_secs > 0.0);
        // The hashes are checked when the host asks for every code.
        let all = CheckOpts {
            tiers: SP1_ALL_TIERS.to_vec(),
            ..CheckOpts::measurement(Some(Sp1CheckRequest {
                all_precompile_codes: true,
                ..Default::default()
            }))
        };
        let d = read_report(Some(&r), &all, 1.0).unwrap().deep.unwrap();
        assert_eq!(d.checked_precompile_events, 12);
        // No plan: nothing predicted, which the host reads as nothing known.
        r.tier_plans.clear();
        assert_eq!(read_report(Some(&r), &m, 1.0).unwrap().deep, None);
        // A deep check prices nothing, and says its precompile layer ran over every event.
        let o = opts(0);
        let s = read_report(Some(&passing(&o)), &o, 1.0).unwrap();
        assert!(s.deep.is_none() && s.precompile_checked);
    }

    #[test]
    fn the_identity_changes_with_the_options_not_the_threads() {
        let a = opts(150);
        let b = CheckOpts {
            depth: Sp1DeepCheckRequest {
                threads: 2,
                ..a.depth.clone()
            },
            ..a.clone()
        };
        assert_eq!(a.identity(), b.identity());
        // The full check's cap says whether it runs, which the summary says: the same identity.
        assert_eq!(a.identity(), opts(0).identity());
        let all_codes = CheckOpts {
            depth: Sp1DeepCheckRequest {
                all_precompile_codes: true,
                ..a.depth.clone()
            },
            ..a.clone()
        };
        // A measurement of the same work and options keeps its verdict under the same key as a
        // deep check: whether a layer ran is the summary's to say.
        assert_eq!(measurement().identity(), a.identity());
        let interactions = CheckOpts {
            depth: Sp1DeepCheckRequest {
                interactions: true,
                ..a.depth.clone()
            },
            ..a.clone()
        };
        assert_ne!(a.identity(), interactions.identity());
        assert_ne!(a.identity(), all_codes.identity());
        let fewer = CheckOpts {
            tiers: vec![134_217_728],
            ..a.clone()
        };
        assert_ne!(a.identity(), fewer.identity());
        if !crate::WORKER_VERSION.ends_with("unknown") {
            assert!(a.identity().starts_with(crate::WORKER_VERSION));
        }
    }

    #[test]
    fn a_cause_is_read_only_from_a_server_that_names_causes_and_only_whole() {
        let wire = "controller task failed (cause: job/completeness)";
        let f = ProvingFailure {
            cause: FailureCause::Job,
            stage: FailureStage::Completeness,
        };
        assert_eq!(typed_failure_of(true, Some(wire)), Some(f));
        // An old server's identical-looking text is never read.
        assert_eq!(typed_failure_of(false, Some(wire)), None);
        assert_eq!(typed_failure_of(true, None), None);
        assert_eq!(
            typed_failure_of(
                true,
                Some("controller task failed (cause: job/completeness)!")
            ),
            None
        );
        // Every entry of the fork's table reads back as the protocol's same entry.
        for cause in FailureCause::ALL {
            for stage in FailureStage::ALL {
                let f = ProvingFailure { cause, stage };
                assert_eq!(typed_failure_of(true, Some(&f.wire())), Some(f));
            }
        }
    }

    /// A typed cause sets the answer's kind, whatever the text says: a `job` cause behind an
    /// out-of-memory phrase is still the job's, and an `ambiguous` one is never read as memory.
    #[test]
    fn the_answer_kind_comes_from_the_cause_not_the_text() {
        use zkminer_prover_protocol::ErrorKind;
        let typed = |cause, stage| {
            anyhow::Error::new(ServerProofFailed {
                failure: ProvingFailure { cause, stage },
            })
            .context("out of memory (a guest's text)")
        };
        let kind = |e: &anyhow::Error| {
            crate::typed_failure_kind(e).unwrap_or(crate::prove_error_kind(&format!("{e:#}")))
        };
        assert!(matches!(
            kind(&typed(FailureCause::Job, FailureStage::ShardConstraints)),
            ErrorKind::JobUnprovable
        ));
        assert!(matches!(
            kind(&typed(
                FailureCause::Ambiguous,
                FailureStage::ShardInteractions
            )),
            ErrorKind::ProofFailed
        ));
        assert!(matches!(
            kind(&typed(
                FailureCause::Hardware,
                FailureStage::ShardConstraints
            )),
            ErrorKind::CardFault
        ));
        assert!(matches!(
            kind(&typed(FailureCause::Resource, FailureStage::Splice)),
            ErrorKind::ResourceExhausted
        ));
        // No typed cause: the reading of this binary's own phrases stands.
        assert!(matches!(
            kind(&anyhow::anyhow!(
                "controller task failed (cause: job/completeness)"
            )),
            ErrorKind::ProofFailed
        ));
    }

    #[test]
    fn the_capability_lines_must_be_listed_alone_and_settings_compared() {
        note_server_capabilities("socket-from-env\nfailure-cause-v1\n");
        assert!(server_names_causes());
        assert_eq!(settings_refusal(), None);
        note_server_capabilities("socket-from-env\nfailure-cause-v1x\n");
        assert!(!server_names_causes());
        note_server_capabilities("socket-from-env\n  failure-cause-v1  \r\n");
        assert!(server_names_causes());
        // A setting the check does not run under is a reason not to prove.
        note_server_capabilities(
            "failure-cause-v1\nproving-settings-v1\nsetting=SP1_WORKER_MAX_REDUCE_ARITY=2\n",
        );
        assert!(settings_refusal().is_some_and(|r| r.contains("SP1_WORKER_MAX_REDUCE_ARITY=2")));
        note_server_capabilities("");
        assert!(!server_names_causes());
        assert_eq!(settings_refusal(), None);
    }

    #[test]
    fn the_check_covers_every_tier_when_the_host_named_none() {
        // Read under the test's environment, which the dispatcher has not set.
        if std::env::var_os(SP1_CHECK_TIERS_ENV).is_none() {
            let opts = CheckOpts::measurement(None);
            assert_eq!(opts.tiers, SP1_ALL_TIERS.to_vec());
            assert!(opts.measurement && !opts.depth.asks_deep_layers());
            assert_eq!(
                opts.depth.max_core_shards,
                Sp1CheckRequest::default().max_core_shards
            );
        }
    }
}
