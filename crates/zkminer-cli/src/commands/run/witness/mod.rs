//! Witness-construction jobs in the miner loop (docs/witness-construction-jobs.md §5, §15, §18).
//!
//! A job whose `inputData` starts with `WITNESS_JOB_TAG_V1` is a witness job. It never reaches the
//! inline path (the measure path, the inline caches, the inline claim and lifecycle): the brain
//! routes it here ([`route`]), and a witness job that slips through anyway is recognised where the
//! inline path first sees its descriptor (`measure_cycles`, the watch-only inspector, the
//! lifecycle's pre-claim gate, its recovery re-drive) and dropped there with [`note_class`].
//!
//! On Linux and Windows, [`WitnessRuntime`] (`runtime.rs`) serves them: it simulates each one in the sandbox
//! before any lock (`zkminer_witness_host::pipeline`), runs the claim gate, pins the bundle in the
//! retention store before the claim intent is journaled and before the lock is signed, locks it
//! exactly as the inline path claims, proves the bundle (execute, compare, prove), fulfils with
//! `fulfillJobHashed` under the DA rules, and deletes the bundle once the job is terminal. Recovery
//! re-drives witness locks from the store's pins, never from the chain's descriptor or the lock
//! journal. The pure decisions live in [`policy`].
//!
//! **The journal-prefix marker.** The inline path refuses jobs whose binding carries the prefix
//! marker `0xffffffff` (its guest input would have to be `abi.encode(jobId, prover) ‖ inputData`).
//! Witness jobs are routed away before those refusals, and the pipeline builds the guest input as
//! `prefix ‖ W` (`guest_input_prefix`), so for risc0 witness jobs the refusal is lifted; the SP1
//! proof-nonce marker `0xfffffffe` and every non-risc0 proof system stay refused (the pipeline's
//! static gates).
//!
//! On Windows the sandbox is the AppContainer one (`zkminer-witness-winsandbox`: the builder runner,
//! the execute worker and the broker each in an AppContainer and a job object), there are no
//! cgroups to delegate, and the sandbox self-test is `zkminer_witness_host::sandbox_check`; the
//! runtime is otherwise the same.
//!
//! Elsewhere (macOS) the sandbox and the store do not exist: `[witness] enabled` is refused at
//! startup with a page, witness jobs are recognised and skipped, and no runtime is built.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use alloy::primitives::B256;

pub(super) mod policy;

#[cfg(any(target_os = "linux", windows))]
mod runtime;
#[cfg(any(target_os = "linux", windows))]
pub(super) use runtime::{ReleaseClaim, WitnessRuntime};

#[cfg(not(any(target_os = "linux", windows)))]
mod stub;
#[cfg(not(any(target_os = "linux", windows)))]
pub(super) use stub::{ReleaseClaim, WitnessRuntime};

/// How the brain treats a candidate job this tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    /// An inline job (or not known yet to be anything else): the inline path as before.
    Inline,
    /// A witness job the witness path serves (being classified, simulated or locked, or waiting
    /// for a card): not the inline path's.
    #[cfg(any(target_os = "linux", windows, test))]
    Witness,
    /// A witness job this host does not serve now (no runtime, serving off, its caller not admitted,
    /// journal-bound jobs off, a verdict that holds): the brain sets it aside for `wait`, as the
    /// inline path sets aside a job it cannot claim, so it neither keeps its price rank in the
    /// capped Open set nor takes a slot of the per-tick cut. `why` is what the status line counts it
    /// under.
    WitnessUnserved {
        wait: std::time::Duration,
        why: &'static str,
    },
}

/// Why a witness job is set aside ([`Route::WitnessUnserved`]), as the status line counts it.
pub(super) const UNSERVED_SERVING_OFF: &str = "a witness job (witness serving is off)";
#[cfg(any(target_os = "linux", windows, test))]
pub(super) const UNSERVED_CALLER: &str = "a witness job from a caller not on [witness] callers";
#[cfg(any(target_os = "linux", windows))]
pub(super) const UNSERVED_HELD: &str = "a witness job (new witness work is held back)";
#[cfg(any(target_os = "linux", windows))]
pub(super) const UNSERVED_NO_SP1_EXECUTE: &str = "an SP1 witness job (no SP1 execute worker)";
#[cfg(any(target_os = "linux", windows))]
pub(super) const UNSERVED_PREDICATE: &str =
    "a witness job (claim_predicate_jobs is off: witness jobs are journal-bound)";
#[cfg(any(target_os = "linux", windows))]
pub(super) const UNSERVED_RETRY: &str = "a witness job waiting to be looked at again";
#[cfg(any(target_os = "linux", windows))]
pub(super) const UNSERVED_DECLINED: &str = "a witness job its verdict declines";
pub(super) const UNSERVED_WATCH_ONLY: &str = "a witness job (watch-only simulates none)";
#[cfg(any(target_os = "linux", windows))]
pub(super) const UNSERVED_POST_LOCK: &str =
    "a witness job from a caller with too many post-lock failures";
#[cfg(any(target_os = "linux", windows))]
pub(super) const UNSERVED_RATE_EXPIRED: &str =
    "a witness job (the [witness] HEMI/ETH rate has expired)";
#[cfg(any(target_os = "linux", windows))]
pub(super) const UNSERVED_CLOCK_SKEW: &str =
    "a witness job (this host's clock is behind the chain's by more than the broker's head_fresh_secs)";
#[cfg(any(target_os = "linux", windows))]
pub(super) const UNSERVED_NO_PROVE_WORKER: &str =
    "a witness job (no prove worker of its proof system here)";

/// What a job's `inputData` says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Class {
    #[cfg(any(target_os = "linux", windows, test))]
    Inline,
    Witness,
}

/// Jobs classified so far, bounded (the oldest forgotten first: a forgotten job is classified again,
/// by one descriptor read, and a forgotten witness job is caught again where the inline path sees
/// its descriptor).
type ClassMemory = (HashMap<B256, Class>, VecDeque<B256>);
static CLASSES: Mutex<Option<ClassMemory>> = Mutex::new(None);
const CLASSES_CAP: usize = 65_536;

/// Records what `job_id`'s descriptor says it is.
pub(super) fn note_class(job_id: B256, class: Class) {
    let mut g = CLASSES.lock().unwrap_or_else(|e| e.into_inner());
    let (map, order) = g.get_or_insert_with(Default::default);
    if map.insert(job_id, class).is_none() {
        order.push_back(job_id);
        while order.len() > CLASSES_CAP {
            if let Some(old) = order.pop_front() {
                map.remove(&old);
            }
        }
    }
}

/// What `job_id` is known to be, if it was classified.
pub(super) fn known_class(job_id: B256) -> Option<Class> {
    CLASSES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|(m, _)| m.get(&job_id).copied())
}

/// The brain's routing of one candidate (§18 "Classify and route"). With a runtime, a known witness
/// job is offered to it, and an unknown job from an allowlisted caller is classified first (one
/// descriptor read) and held off the inline path meanwhile. Without one (witness serving off or not
/// available here), a known witness job is set aside, and everything else is inline: the inline
/// path's own descriptor read recognises a witness job and stops there.
pub(super) fn route(
    rt: Option<&std::sync::Arc<WitnessRuntime>>,
    job: &zkminer_tui::state::TrackedJob,
    descriptor_hash: B256,
    claim_predicate_jobs: bool,
) -> Route {
    match rt {
        Some(rt) => rt.route(job, descriptor_hash, claim_predicate_jobs),
        None => match known_class(job.info.job_id) {
            Some(Class::Witness) => Route::WitnessUnserved {
                wait: policy::UNSERVED_SET_ASIDE,
                why: if super::watch_only() {
                    UNSERVED_WATCH_ONLY
                } else {
                    UNSERVED_SERVING_OFF
                },
            },
            _ => Route::Inline,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_are_remembered_and_bounded() {
        let id = |i: u64| B256::from(alloy::primitives::U256::from(i));
        note_class(id(1), Class::Witness);
        note_class(id(2), Class::Inline);
        assert_eq!(known_class(id(1)), Some(Class::Witness));
        assert_eq!(known_class(id(2)), Some(Class::Inline));
        assert_eq!(known_class(id(3)), None);
        // A reclassification overwrites (the inline path's own read catching a witness job).
        note_class(id(2), Class::Witness);
        assert_eq!(known_class(id(2)), Some(Class::Witness));
        for i in 10..(10 + CLASSES_CAP as u64 + 5) {
            note_class(id(i), Class::Inline);
        }
        assert_eq!(
            known_class(id(1)),
            None,
            "the oldest are forgotten past the cap"
        );
        assert_eq!(
            known_class(id(10 + CLASSES_CAP as u64 + 4)),
            Some(Class::Inline)
        );
    }

    #[test]
    fn without_a_runtime_known_witness_jobs_are_set_aside() {
        let job = |id: B256| zkminer_tui::state::TrackedJob {
            info: zkminer_chain::jobs::JobInfo {
                job_id: id,
                ..Default::default()
            },
            status: zkminer_tui::state::MinerJobStatus::Open,
            current_price: 0,
            gpu_bus_id: None,
            prover_backend: String::new(),
            estimated_cycles: 0,
        };
        let (w, i) = (B256::repeat_byte(0xa1), B256::repeat_byte(0xa2));
        note_class(w, Class::Witness);
        assert_eq!(
            route(None, &job(w), B256::ZERO, true),
            Route::WitnessUnserved {
                wait: policy::UNSERVED_SET_ASIDE,
                why: UNSERVED_SERVING_OFF,
            },
            "unserved: set aside, as the inline path set it aside before witness jobs were served"
        );
        assert_eq!(
            route(None, &job(i), B256::ZERO, true),
            Route::Inline,
            "unknown: inline, which catches it"
        );
    }
}
