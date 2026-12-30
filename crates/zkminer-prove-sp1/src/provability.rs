//! The SP1 fork's pre-claim provability check and its typed proof failures, as this worker uses
//! them (`sp1_sdk::provability`).
//!
//! **The check** rides the measurement's own execution (`SP1ContextBuilder::provability_check`):
//! the executor's notes, completeness, the shape pass at every tier a card of this host may prove
//! the job at ([`SP1_CHECK_TIERS_ENV`]), the final-state memory check, the precompile check at the
//! depth and event cap the host chose, and the full check of every shard when its predicted cost
//! is under the host's cap. [`read_report`] turns the fork's report into this worker's verdict:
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
    parse_tiers, proving_settings, settings_outside_check, FailureCause, FailureStage,
    FullCheckOutcome, ProvingFailure, Sp1CheckRequest, Sp1CheckSummary, TierArea,
    FAILURE_CAUSE_CAPABILITY, SP1_CHECK_TIERS_ENV,
};

/// What one measurement asks the fork's provability check to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckOpts {
    /// Element thresholds the shape pass replays the splicer at: every tier a card of this host
    /// may prove the job at, step-downs included ([`SP1_CHECK_TIERS_ENV`]).
    pub tiers: Vec<u64>,
    /// The depth and bounds the host chose for this job (`Execute::sp1_check`), or the standard
    /// depth when it named none.
    pub request: Sp1CheckRequest,
}

impl CheckOpts {
    /// The tiers this worker was started with, at `request`'s depth (the standard one for `None`).
    pub(crate) fn from_env(request: Option<Sp1CheckRequest>) -> Self {
        Self {
            tiers: parse_tiers(std::env::var(SP1_CHECK_TIERS_ENV).ok().as_deref()),
            request: request.unwrap_or_default(),
        }
    }

    /// The threads the check runs on: the request's, else every logical CPU.
    pub(crate) fn threads(&self) -> usize {
        match self.request.threads {
            0 => std::thread::available_parallelism().map_or(4, |n| n.get()),
            n => n as usize,
        }
    }

    /// The fork's options for this check.
    pub(crate) fn provability_opts(&self) -> fork::ProvabilityOpts {
        let r = &self.request;
        fork::ProvabilityOpts {
            tiers: self.tiers.clone(),
            max_core_shards: u64::from(r.max_core_shards.max(1)),
            precompile_check: if r.interactions {
                fork::PrecompileCheck::ConstraintsAndInteractions
            } else {
                fork::PrecompileCheck::Constraints
            },
            precompile_codes: if r.all_precompile_codes {
                fork::PrecompileCodes::All
            } else {
                fork::PrecompileCodes::FieldArithmetic
            },
            precompile_event_cap: (r.precompile_event_cap > 0).then_some(r.precompile_event_cap),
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
            threads: Some(self.threads()),
            ..Default::default()
        }
    }

    /// What a verdict of this check holds for (`Sp1CheckSummary::identity`): this worker's build
    /// (its version and the SP1 fork commit) and a digest of the fork's options that decide what a
    /// layer checks (the tiers, the codes, the layers' settings). Left out: the threads, and the
    /// caps and the full check's switch, which decide whether a layer runs, which the summary says
    /// itself. Empty when the build does not know its fork commit: such a verdict is not to be
    /// cached.
    pub(crate) fn identity(&self) -> String {
        if crate::WORKER_VERSION.ends_with("unknown") {
            return String::new();
        }
        let mut opts = self.provability_opts();
        opts.threads = None;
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
    Ok(Sp1CheckSummary {
        identity: opts.identity(),
        precompile_capped,
        precompile_events: report.precompile_events,
        full_check,
        tiers,
        check_secs,
        full_check_secs,
        threads: opts.threads() as u32,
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

    fn opts(full: u32) -> CheckOpts {
        CheckOpts {
            tiers: SP1_ALL_TIERS.to_vec(),
            request: Sp1CheckRequest {
                full_check_cpu_secs: full,
                threads: 8,
                ..Default::default()
            },
        }
    }

    #[test]
    fn the_fork_options_follow_the_request() {
        let o = opts(150).provability_opts();
        assert_eq!(o.tiers, SP1_ALL_TIERS.to_vec());
        assert!(o.full_constraints && o.notes && o.final_state_balance);
        assert_eq!(o.full_check.cpu_secs_cap, Some(150));
        assert!(o.full_check.dependencies_in_trace);
        assert_eq!(o.threads, Some(8));
        assert_eq!(o.precompile_event_cap, Some(300_000));
        assert_eq!(o.precompile_codes, fork::PrecompileCodes::FieldArithmetic);
        let o = opts(0).provability_opts();
        assert!(!o.full_constraints);
        // No thread count named: every logical CPU, not a fixed few.
        let all = CheckOpts {
            request: Sp1CheckRequest::default(),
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
        assert!(s.precompile_capped);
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

    #[test]
    fn the_identity_changes_with_the_options_not_the_threads() {
        let a = opts(150);
        let b = CheckOpts {
            request: Sp1CheckRequest {
                threads: 2,
                ..a.request.clone()
            },
            ..a.clone()
        };
        assert_eq!(a.identity(), b.identity());
        // The full check's cap says whether it runs, which the summary says: the same identity.
        assert_eq!(a.identity(), opts(0).identity());
        let all_codes = CheckOpts {
            request: Sp1CheckRequest {
                all_precompile_codes: true,
                ..a.request.clone()
            },
            ..a.clone()
        };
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
            let opts = CheckOpts::from_env(None);
            assert_eq!(opts.tiers, SP1_ALL_TIERS.to_vec());
            assert_eq!(opts.request, Sp1CheckRequest::default());
        }
    }
}
