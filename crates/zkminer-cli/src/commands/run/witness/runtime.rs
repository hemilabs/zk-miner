//! The witness runtime (Linux and Windows): what serves witness-construction jobs in a running miner
//! (docs/witness-construction-jobs.md §5.2, §15, §17, §18).
//!
//! **Windows.** The sandboxed children (the builder runner, the execute worker, the broker) run in
//! AppContainers and job objects (`zkminer-witness-winsandbox`), each job object holding its own
//! limits: there is no delegated cgroup to find, and the host's calls that take a cgroup root get an
//! empty path they ignore. The sandbox self-test is `zkminer_witness_host::sandbox_check::self_test`
//! (`zkminer-witness-winsandbox-probe` in every role), run on a thread of its own at startup and
//! hourly, exactly where Linux runs `zkminer_witness_sandbox::self_test`; serving stays off unless it
//! passes. Everything else is the same code.
//!
//! - **Startup** ([`WitnessRuntime::start`]): the retention store is opened whenever `[retention]` is
//!   configured (held witness locks are proven from it even with serving off). Serving needs
//!   `[witness] enabled`, a configuration that validates now, the delegated cgroup, the spawner
//!   thread, the sandboxed binaries, a passing sandbox self-test, the broker process and its own
//!   self-test. Any failure leaves serving off with
//!   `PAGE: WITNESS-DISABLED <reason>`; inline jobs are unaffected. Serving starts in the background
//!   (the brain does not wait for it), each self-test is bounded, and they run again hourly and
//!   switch serving off (aborting running simulations) and back on with their result. A broker
//!   that exited on its own (a crash, an out-of-memory kill) is replaced by a new one, at once the
//!   first time and after a growing wait when brokers keep exiting early; one the miner cut off
//!   and killed for breaking a protocol is never replaced (serving stays off until a restart).
//!   A broker self-test that failed only because an endpoint did not answer (after the broker
//!   asked it three times) switches serving off like any other, but the self-tests run again
//!   after 5 minutes (doubling up to the hour), not at the next hourly round; a wrong chain id,
//!   a sandbox check or a floor check waits for the hourly round as before.
//! - **Routing and single flight** ([`WitnessRuntime::route`]): one task per jobId, from the first
//!   simulation to the terminal state; a job with a live verdict, or a pending or held claim of
//!   ours, is not simulated again. A witness job this host does not serve is set aside by the brain
//!   (`Route::WitnessUnserved`).
//! - **Simulation**: `pipeline::simulate_witness_job`, with [`Hooks`] supplying the chain gates
//!   (submission form, deployment, claimability, governance, the reservation), the guest ELF (fetched
//!   only after those passed, its image id derived on a measure worker), the artifact budget and the
//!   abort token (the governance watcher's `JobCancelled`, `JobClaimed` by another prover and
//!   `BidSubmitted`, serving switched off, and shutdown). A bundle already published for the job is
//!   reused after revalidation instead of simulating again.
//! - **The claim gate** (the proving-time estimate against the per-attempt watchdog and the window,
//!   the operator's session cap, funds, segment disk reserved for the job, host RAM, the
//!   reservation; sized only on cards not quarantined for witness proofs), the **lock**
//!   (revalidate at the cards' current po2 set, re-check pause, risc0, serving, a jammed signer,
//!   funds and a free card that is not quarantined, pin with the lock's evidence, journal,
//!   claimability, claim), the **prove** (only at an executed po2, on a quarantined device only
//!   when no other finishes it in time, by a pending verifier swap's `readyAt`; a journal
//!   divergence is re-versioned once and proven on
//!   the slot that diverged), the **fulfil** (`fulfillJobHashed` under the DA nonce rule), and the
//!   **terminal cleanup** (unpin, delete).
//! - **Proof systems** (`pipeline::proof_system_served`): `risczero.groth16.v1` and the Keccak STARK
//!   ids, `risczero.keccak-stark.v1.r2` and the hybrid `risczero.groth16+keccak-stark.v1.r2`, all
//!   proven by the risc0 workers from the same bundle. A Keccak STARK job is admitted as the inline
//!   path admits one (`run::pq_gate`: its holds and uploader keys, its modelled on-chain cost in
//!   place of the gas term, the time its stage and upload need after the proof, its route and the
//!   CPU unit verified), proven to the succinct receipt (`OutputKindScope`), then staged on the CPU
//!   unit and uploaded to the Facts registry (`run::pq_share`, one stage per claim, resuming a
//!   session recorded under `pq-seals/<job>` before a restart) before its fulfil, which carries
//!   the single leg's selector or the hybrid's Groth16 seal.
//! - **Recovery**: the store's pins are the index of witness locks; a periodic pass re-drives the
//!   held ones from their bundles, unpins locks that provably ended (a terminal read, a risen reopen
//!   count, a read at or after the lock block showing another prover, or a claim that never landed:
//!   a read from a block mined past the claim-intent age since the pin), deletes bundles of terminal
//!   jobs, and, once a full pass has completed and the
//!   brain's first recovery pass with a complete chain scan has handed over every witness lock it
//!   decided and each is pinned, enables eviction (sparing the bundles of the jobs that pass left
//!   undecided). A lock with no readable pin is found by the brain's chain scan and re-pinned
//!   from the store's latest version for it.
//! - **Post-lock failures** (§16): a lock released after it failed records a final verdict for its
//!   job, a tally for its caller (admission stops at a limit) and one for the device and failure
//!   class (a device with two of a class proves no witness lock), all persisted in the store.
//!
//! Lanes: pre-claim chain reads run in `Lane::PreClaim`, the lock transaction (and the claimability
//! read right before it) in `Lane::Lock`, and everything for a lock already held in
//! `Lane::HeldLock`. Witness locks never feed the program-wide marks (the vkey-mismatch and
//! unsatisfiable-binding marks, the divergence breaker): post-lock failures are counted per caller.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy::primitives::{keccak256, Address, Bytes, B256};
use alloy::sol_types::SolValue;
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use zkminer_chain::auction::{
    risc_zero_groth16_v1_id, risc_zero_hybrid_v1_id, risc_zero_keccak_stark_v1_id, ProofSystem,
    PROVER_GRACE_SECS,
};
use zkminer_chain::binding::check_journal_binding;
use zkminer_chain::client::ChainClient;
use zkminer_chain::da::{
    estimate_fulfil_da_bytes, Backlog, BacklogReading, BacklogSource, DaCapPolicy, Decision,
    NonceRuleConfig, SealSpec,
};
use zkminer_chain::descriptor::{
    compute_descriptor_hash, fetch_job_descriptor_checked_with_form, FetchedDescriptor,
    SubmissionForm,
};
use zkminer_chain::governance::{
    AbortReason as GovAbort, GovernanceConfig, GovernanceView, GovernanceWatcher,
};
use zkminer_chain::jobs::{
    fulfill_gas_formula, ClaimOutcome, ClaimQuote, FulfilDa, HashedFulfil, JobInfo,
    JOB_STATUS_FULFILLED, JOB_STATUS_LOCKED, JOB_STATUS_OPEN, MAX_JOURNAL_BYTES, MAX_REOPEN_COUNT,
};
use zkminer_chain::rpc_meter::{with_lane, Lane};
use zkminer_config::witness::RetentionConfig;
#[cfg(target_os = "linux")]
use zkminer_config::witness::SandboxModeConfig;
use zkminer_config::witness::{effective_summary, rate_expiry, validate, WitnessConfig};
use zkminer_config::ZkMinerConfig;
use zkminer_contracts::bindings::{JobDescriptor, JobRecord};
use zkminer_prover::dispatcher::{JournalDivergence, WitnessProveOutcome};
use zkminer_prover::engine::ProofOutput;
use zkminer_prover_protocol::{WitnessProve, GUEST_EXIT_HALTED};
use zkminer_tui::state::{LogLevel, MinerJobStatus, SharedState, TrackedJob};
use zkminer_witness::bundle::{BundleV1, GuestExit, PinRecord, Po2Result};
use zkminer_witness::ipc::SelfTestCheck;
use zkminer_witness::verdict::{PostLockFailureClass, SkipReason, VerdictRecord};
use zkminer_witness_broker::client::{ArtifactCharge, BrokerClient};
use zkminer_witness_host::abort::{AbortReason, AbortToken};
use zkminer_witness_host::broker_proc::BrokerProcess;
use zkminer_witness_host::paths;
#[cfg(target_os = "linux")]
use zkminer_witness_host::pipeline::execute_worker_build_of;
use zkminer_witness_host::pipeline::{
    descriptor_hash_of_abi, eviction_by_age, execute_worker_build, is_sp1_proof_system,
    risc0_build_id, simulate_witness_job, sp1_build_id, sys_rand_rule, verify_bundle, CycleJudging,
    HookFuture, HostContext, JobInput, PipelineHooks, ProgramIdFn, Simulated, Skip, Sp1Execute,
    SP1_PO2,
};
use zkminer_witness_host::spawner::Spawner;
use zkminer_witness_host::store_open::open_store;
use zkminer_witness_store::{
    revalidate, BundleKey, BundleRef, HostProfile, Store, StoreError, TerminalProof, TerminalState,
    BUNDLE_JSON_ALLOWANCE,
};

use super::super as run;

/// The sandbox self-test's probe binary, beside the miner's other binaries.
#[cfg(target_os = "linux")]
const PROBE_BINARY: &str = zkminer_witness_sandbox::probe::PROBE_BINARY;
#[cfg(windows)]
const PROBE_BINARY: &str = paths::PROBE_BINARY;
use super::policy::{
    caller_admitted, caller_outside_tally_key, caller_tally_key, card_room, claim_cards,
    claims_held_reason, deadline_fits, device_caller_tally_key, device_tally_key,
    divergence_reusable, elf_image_id_outcome, eligible_cards, estimate_prove_secs,
    fixed_allowance_secs, fulfils_besides, funds_cover, gate_refusal_reason, held_lock_prove_sizes,
    host_max_guest_cycles, host_max_guest_cycles_over, is_witness_input, lasts_until_terminal,
    not_claimable_reason, parse_session_cap, pin_lock_gone, pin_read_needs_time,
    post_lock_counted_key, proving_cutoff, rate_secs_left, reservation_wei, segment_need,
    session_cap_admits, short, tally_count, verdict_expires_at, verdict_plan, verdict_set_aside,
    watchdog_admits, ArtifactBudget, Blame, CardPlan, PinFacts, PinRead, ProgramIdCache, ProvePlan,
    ReservationInputs, Sp1VkeyBudget, Sp1VkeyEnd, HOST_FAILURES_PER_STRIKE, POST_LOCK_CALLER_LIMIT,
    POST_LOCK_CLASSES, POST_LOCK_DEVICE_LIMIT, POST_LOCK_TALLY_TTL_SECS,
    RISC0_CPU_CONSERVATIVE_CPS, SERVING_OFF_SET_ASIDE, UNSERVED_SET_ASIDE, VERDICT_UNTIL_TERMINAL,
};
use super::{known_class, note_class, Class, Route};
use crate::journal::WitnessBundleRef;

/// The largest builder artifact this host reads (the broker also enforces its own).
const MAX_ARTIFACT_BYTES: u64 = zkminer_witness_host::pipeline::DEFAULT_MAX_ARTIFACT_BYTES;
/// Wall clock of one sandboxed execute (every po2 of the host's set).
const EXECUTE_TIMEOUT: Duration = zkminer_witness_host::pipeline::DEFAULT_EXECUTE_TIMEOUT;
/// Wall clock of the execute worker's build handshake (it loads its binary and answers).
const EXECUTE_BUILD_TIMEOUT: Duration = Duration::from_secs(60);
/// Bound on the builder runner's build handshake (a first launch may wait on a scanner).
const RUNNER_BUILD_TIMEOUT: Duration = Duration::from_secs(60);

/// The builder runner `bin`'s build, checked against this miner's
/// (`zkminer_witness_host::builder_run::check_runner_build`), off the async threads.
async fn runner_build(bin: &Path) -> Result<zkminer_witness::ipc::RunnerBuild, String> {
    let bin = bin.to_path_buf();
    tokio::task::spawn_blocking(move || {
        zkminer_witness_host::builder_run::check_runner_build(&bin, RUNNER_BUILD_TIMEOUT)
    })
    .await
    .map_err(|e| format!("the builder runner's build handshake: {e}"))?
}
/// How often the sandbox and broker self-tests run again (and a serving start that failed is tried
/// again).
const SELF_TEST_EVERY: Duration = Duration::from_secs(3600);
/// How often, between those rounds, the broker's process is looked at: one that exited on its own
/// is replaced ([`WitnessRuntime::watch_broker`]).
const BROKER_WATCH_EVERY: Duration = Duration::from_secs(15);
/// A broker that had run this long when it exited is replaced at once; one that exited sooner,
/// after a wait that grows with every such exit in a row ([`broker_restart_wait`]).
const BROKER_STABLE_AFTER: Duration = SELF_TEST_EVERY;
/// The wait before the second broker in a row that exited early is replaced; doubled for each one
/// after it, up to [`SELF_TEST_EVERY`].
const BROKER_RESTART_WAIT: Duration = Duration::from_secs(60);
/// The wait before the self-tests run again after the broker's failed only because an endpoint did
/// not answer; doubled for each such failure in a row, up to [`SELF_TEST_EVERY`].
const ENDPOINT_RETRY_WAIT: Duration = Duration::from_secs(300);
/// How often the configuration file is read again for `[witness] enabled` (the kill switch, §20.4).
const CONFIG_CHECK_EVERY: Duration = Duration::from_secs(15);
/// Bound on one self-test (sandbox or broker): one that does not finish is a failure, so a wedged
/// broker or spawner never holds serving (or the miner's start) hostage.
const SELF_TEST_TIMEOUT: Duration = Duration::from_secs(120);
/// How often `PAGE: RATE-EXPIRED` is logged again while the `[witness]` rate stays expired.
const RATE_PAGE_EVERY_SECS: u64 = 3600;

/// Whether the expired rate's page is due at `now` (unix seconds), noting it in `last` when it
/// is: the first time, then once per [`RATE_PAGE_EVERY_SECS`], whichever caller asks first.
fn rate_page_due(last: &AtomicU64, now: u64) -> bool {
    let prior = last.load(Ordering::SeqCst);
    (prior == 0 || now.saturating_sub(prior) >= RATE_PAGE_EVERY_SECS)
        && last
            .compare_exchange(prior, now.max(1), Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
}
/// How often the retention store is reconciled with the chain.
const STORE_PASS_EVERY: Duration = Duration::from_secs(300);
/// Simulations at once (each runs a builder and executes the guest at every po2, on the CPU).
const MAX_CONCURRENT_SIMULATIONS: usize = 2;
/// Descriptor reads for classification at once.
const MAX_CONCURRENT_CLASSIFICATIONS: usize = 4;
/// A classification that failed is tried again after this long (the job stays off the inline path
/// meanwhile: the inline path could not read its descriptor either).
const CLASSIFY_RETRY: Duration = Duration::from_secs(30);

/// How soon a job ready to claim but waiting for its collateral room ([`CapWait`]) is looked at
/// again: often enough to take the room its reservation keeps once the held locks settle, well
/// inside the reservation's lifetime (`run::collateral::RESERVATION_TTL`), which each retry renews.
const CAP_WAIT_RETRY_SECS: u64 = 10;
/// Bound on one descriptor or ELF fetch before a simulation.
const FETCH_BUDGET: Duration = Duration::from_secs(120);
/// risc0's default keccak po2, used unless `RISC0_KECCAK_PO2` says otherwise (the workers read the
/// same variable).
const DEFAULT_KECCAK_PO2: u8 = 17;
/// `jobs().status` of a cancelled job (Open 0, Locked 1, Fulfilled 2, Cancelled 3).
const JOB_STATUS_CANCELLED: u8 = 3;
/// Job records one store pass reads at most (the rest wait for the next pass).
const STORE_PASS_MAX_READS: usize = 64;
/// `PAGE: RETENTION-LOW` above this share of the store's byte quota.
const RETENTION_LOW_SHARE: f64 = 0.8;
/// Reads of a just-fulfilled job's record before its terminal cleanup is left to the store pass (a
/// lagging replica may still show it Locked).
const TERMINAL_READS: u32 = 4;
/// Bound on deriving one ELF's image id, waiting for a measure worker included (the derivation is
/// milliseconds of work; the measure workers may all be busy measuring inline jobs).
const IMAGE_ID_TIMEOUT: Duration = Duration::from_secs(120);
/// The same for an SP1 ELF's vkey hash: SP1's `setup` on a measure worker's CPU takes minutes for a
/// large program (owner decision 5: paid once per new ELF, before its builder runs).
const SP1_VKEY_TIMEOUT: Duration = Duration::from_secs(900);
/// How often a derivation that found every measure worker busy tries again.
const IMAGE_ID_RETRY: Duration = Duration::from_millis(250);
/// The program ids kept per backend (`ProgramIdCache`).
const PROGRAM_ID_CACHE_ENTRIES: usize = 1024;
/// A device (its PCI bus id, or the slot for a card without one) named for the post-lock tallies.
fn device_of_slot(slot: &str) -> String {
    zkminer_prover::engine::worker_pool()
        .and_then(|p| p.bus_id_for_slot(slot))
        .unwrap_or_else(|| slot.to_string())
}
/// Bounds on the per-job memories of the runtime (the oldest are dropped past them).
const PER_JOB_CAP: usize = 16_384;
/// SP1 simulations of one job that ran their builder and then could not run their execute (no host
/// RAM for its charge, or the charge taken back by a claimed proof) before the next one is a
/// `ProveResources` verdict (a backoff with a bounded count) rather than another deferral: each
/// re-runs the builder from scratch.
const SP1_EXECUTE_DEFERRALS_MAX: u32 = 3;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now_unix() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

fn shutting_down() -> bool {
    run::SHUTTING_DOWN.load(Ordering::SeqCst)
}

/// Runs store I/O, hashing and image-id derivation off the async runtime.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| anyhow!("blocking task: {e}"))
}

/// What the runtime knows of a job's task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Before the lock: aborted by the governance watcher's events and by shutdown.
    Simulating,
    /// Between the card check right before the claim intent and the claim: the task has taken a
    /// card for its proof (it counts against the cards like a held lock), and is still aborted like
    /// a simulation until the claim is sent. Back to `Simulating` when it does not claim.
    Claiming,
    /// A lock is held (or being recovered): never aborted, driven to a terminal state or released.
    Locked,
    /// A held lock whose proof is over: its Keccak STARK stage, fulfil and cleanup run on, never
    /// aborted, but its card is free. Still booked there, it kept every other witness claim off the
    /// card (and its queue, and an SP1 claim's warm-server credit) through a fulfil that can be held
    /// for the whole window.
    Proved,
    /// The brain's recovery is releasing the lock ([`WitnessRuntime::claim_release`]): nothing else
    /// drives it meanwhile. Holds no card.
    Releasing,
}

impl Phase {
    /// Whether the task holds a card: a lock held or being claimed.
    fn holds_card(self) -> bool {
        matches!(self, Phase::Claiming | Phase::Locked)
    }

    /// Whether an abort token still reaches the task (nothing of its claim is on chain yet).
    fn abortable(self) -> bool {
        matches!(self, Phase::Simulating | Phase::Claiming)
    }
}

struct Task {
    token: AbortToken,
    phase: Phase,
    /// The card (benchmark device id) [`take_card`] booked for its proof, while it holds one: no
    /// other witness claim takes that card meanwhile. `None`: any card (the job fits every one).
    card: Option<String>,
    /// Its proof's estimate on that card (seconds), while it holds one: what a claim queued behind
    /// it there counts for it.
    prove_secs: u64,
    /// Its card was busy when it was booked: the claim queued behind the proof running there
    /// ([`take_card`]).
    queued: bool,
}

impl Task {
    fn new(token: AbortToken, phase: Phase) -> Self {
        Task {
            token,
            phase,
            card: None,
            prove_secs: 0,
            queued: false,
        }
    }
}

/// What a witness claim may queue behind busy cards with ([`take_card`]): its window, the wait it
/// allows for before its card is free, and its proof's estimate when it fits any card.
#[derive(Debug, Clone, Copy)]
struct QueueTerms {
    /// The job's `fulfillmentTimeout`: a lock taken now ends this long after.
    window: u64,
    /// The longest its card can stay busy before its proof starts ([`queue_wait_secs`]).
    wait_secs: u64,
    /// Its proof's estimate over every card, for a job that fits any card (`fits` empty).
    prove_secs: u64,
    /// What the job still needs inside its window once its proof is done: a Keccak STARK or hybrid
    /// job's stage and upload (the claim gate's `after_proof`); 0 for every other job.
    post_proof_secs: u64,
}

/// The longest a witness proof may wait for a busy card before it starts: the proof running there,
/// and one inline proof that cannot wait behind it (it would miss its latest start: the card line
/// lets it go first, `with_card_priority`), each at most the per-attempt proving cap
/// (`proving_timeout_secs`, which the watchdog enforces). Other witness proofs booked on the card
/// count on top ([`take_card`]); inline work queued behind it does not, since a witness proof goes
/// first in the card line.
fn queue_wait_secs(proving_timeout_secs: u64) -> u64 {
    proving_timeout_secs.saturating_mul(2)
}

/// Takes a card for `jid`'s claim, in one step with the check that one is free or that the claim
/// may queue for one. Under the tasks lock, a task that is simulating becomes `Claiming` (its card
/// booked) when:
///
/// - a card is free for it: the inline jobs needing a card (`cards`, the brain's latest view) and
///   every task already holding one leave room under the cap, and, when the job fits only some
///   cards (`fits`, benchmark device ids with its estimate there, fastest first; empty: any card),
///   one of those is neither proving an inline job (`busy`, the brain's view) nor booked by another
///   witness claim. A count alone claimed a job that fits only the busy 5090 while the 4070 was
///   free, and its proof waited there past its cutoff. Two simulations that finish together can
///   then never both claim the host's last card; or
/// - none is, and `queue` lets it wait for one: on a card it fits, the wait its terms allow for
///   ([`queue_wait_secs`]), the witness proofs already booked there, its own proof and what it
///   needs after the proof (a Keccak STARK stage and upload) fit its window with the margins every
///   claim keeps ([`deadline_fits`]). It goes first in the card line
///   once locked (`with_card_priority`), so inline work claimed after it does not hold it back. At
///   most `max_concurrent` claims wait so at once. A witness proof is small next to its window
///   (seconds against hours): claiming only on a free card left it behind every inline job claimed
///   meanwhile, for half an hour on one busy card.
///
/// `true` also when the task already holds one; `false` when neither holds, the brain has not said
/// yet, or `jid` has no task.
fn take_card(
    tasks: &mut HashMap<B256, Task>,
    cards: Option<(usize, usize)>,
    busy: &[String],
    jid: B256,
    fits: &[(String, u64)],
    queue: Option<QueueTerms>,
) -> bool {
    match tasks.get(&jid).map(|t| t.phase) {
        None => return false,
        Some(p) if p.holds_card() => return true,
        Some(_) => {}
    }
    let Some((inline, max)) = cards else {
        return false;
    };
    let holding: Vec<&Task> = tasks.values().filter(|t| t.phase.holds_card()).collect();
    let booked: Vec<&String> = holding.iter().filter_map(|t| t.card.as_ref()).collect();
    let any_card_secs = queue.map_or(0, |q| q.prove_secs);
    // A card free now.
    let free = if !card_room(inline, holding.len(), max) {
        None
    } else if fits.is_empty() {
        Some((None, any_card_secs))
    } else {
        fits.iter()
            .find(|(d, _)| !busy.contains(d) && !booked.contains(&d))
            .map(|(d, secs)| (Some(d.clone()), *secs))
    };
    let (card, prove_secs, queued) = match free {
        Some((card, secs)) => (card, secs, false),
        None => {
            let Some(q) = queue else {
                return false;
            };
            if holding.iter().filter(|t| t.queued).count() >= max.max(1) {
                return false;
            }
            // The witness proofs booked on `card` (one booked for any card may land there too).
            let ahead = |card: Option<&String>| -> u64 {
                holding
                    .iter()
                    .filter(|t| card.is_none() || t.card.is_none() || t.card.as_ref() == card)
                    .map(|t| t.prove_secs)
                    .fold(0u64, u64::saturating_add)
            };
            let options: Vec<(Option<String>, u64)> = if fits.is_empty() {
                vec![(None, any_card_secs)]
            } else {
                fits.iter()
                    .map(|(d, secs)| (Some(d.clone()), *secs))
                    .collect()
            };
            let Some((card, secs, _)) = options
                .into_iter()
                .map(|(card, secs)| {
                    let need = q
                        .wait_secs
                        .saturating_add(ahead(card.as_ref()))
                        .saturating_add(secs)
                        .saturating_add(q.post_proof_secs);
                    (card, secs, need)
                })
                .filter(|(_, _, need)| {
                    deadline_fits(
                        q.window,
                        *need,
                        run::DEADLINE_FULFILL_MARGIN_SECS,
                        run::MIN_ATTEMPT_BUDGET_SECS,
                    )
                })
                .min_by_key(|(_, _, need)| *need)
            else {
                return false;
            };
            (card, secs, true)
        }
    };
    if let Some(t) = tasks.get_mut(&jid) {
        t.phase = Phase::Claiming;
        t.card = card;
        t.prove_secs = prove_secs;
        t.queued = queued;
    }
    true
}

/// For a claim that queued for its card ([`take_card`]): what it needs before its proof ends, as
/// `take_card` counted it: `wait_secs`, the witness proofs booked on its card besides its own (one
/// booked for any card may land there too), and its own proof's estimate there. `None` when `jid`
/// did not queue (its card was free).
fn queued_before_stage_secs(tasks: &HashMap<B256, Task>, jid: B256, wait_secs: u64) -> Option<u64> {
    let t = tasks.get(&jid).filter(|t| t.queued)?;
    let ahead = tasks
        .iter()
        .filter(|(j, o)| **j != jid && o.phase.holds_card())
        .filter(|(_, o)| t.card.is_none() || o.card.is_none() || o.card == t.card)
        .map(|(_, o)| o.prove_secs)
        .fold(0u64, u64::saturating_add);
    Some(wait_secs.saturating_add(ahead).saturating_add(t.prove_secs))
}

/// Gives back the card [`take_card`] took for `jid` when its claim is not sent (a held lock keeps
/// its card).
fn give_back_card(tasks: &mut HashMap<B256, Task>, jid: B256) {
    if let Some(t) = tasks.get_mut(&jid) {
        if t.phase == Phase::Claiming {
            t.phase = Phase::Simulating;
            t.card = None;
            t.prove_secs = 0;
            t.queued = false;
        }
    }
}

/// What a release of a lock by the brain's recovery finds in the witness runtime
/// ([`WitnessRuntime::claim_release`]).
pub(crate) enum ReleaseClaim {
    /// A witness task owns the job (it drives the lock, or a store pass just took it up): no release
    /// beside it.
    Owned,
    /// Not a witness lock this runtime knows of.
    NotWitness,
    /// A witness lock, now the release's: until it is dropped no store pass re-drives the job.
    Witness(WitnessRelease),
}

/// A witness lock the brain's recovery is releasing; its job's task entry goes when this is dropped.
pub(crate) struct WitnessRelease {
    rt: Arc<WitnessRuntime>,
    jid: B256,
}

impl WitnessRelease {
    /// Records the job's post-lock verdict, before the release is sent (§16): the job is not locked
    /// here again until it is terminal, a restart included.
    pub(crate) async fn record_verdict(&self, why: &str) {
        self.rt.record_release_verdict(self.jid, why).await;
    }
}

impl Drop for WitnessRelease {
    fn drop(&mut self) {
        let mut tasks = lock(&self.rt.tasks);
        if tasks
            .get(&self.jid)
            .is_some_and(|t| t.phase == Phase::Releasing)
        {
            tasks.remove(&self.jid);
        }
    }
}

/// Gives back the card a claim took ([`take_card`]) when the claim is not sent, however
/// [`WitnessRuntime::lock`] returns.
struct CardTaken<'a> {
    rt: &'a WitnessRuntime,
    jid: B256,
}

impl Drop for CardTaken<'_> {
    fn drop(&mut self) {
        self.rt.give_back_card(self.jid);
    }
}

/// Removes a job's task entry when its task ends, however it ends (a panic included), so a job is
/// never left looking in flight.
struct TaskEntry {
    rt: Arc<WitnessRuntime>,
    job_id: B256,
}

impl Drop for TaskEntry {
    fn drop(&mut self) {
        let held_card = lock(&self.rt.tasks)
            .remove(&self.job_id)
            .is_some_and(|t| t.phase.holds_card());
        // A witness lock that ends frees its card for a claim waiting for one.
        if held_card {
            self.rt.wake_card_waits();
        }
    }
}

/// The brain's ends of its bookkeeping: a witness lock holds an `in_flight` slot from its lock to
/// its end, like an inline one.
#[derive(Clone)]
struct BrainLink {
    /// A held lock: its job, collateral, cycles and backend (the brain counts it as that backend's
    /// work).
    held: mpsc::UnboundedSender<(B256, u128, u64, &'static str)>,
    done: mpsc::UnboundedSender<B256>,
}

/// How long the miner waits before it starts a new broker in place of one that exited on its own,
/// when `early_exits` brokers before it had exited early in a row: none for the first (one crash
/// costs seconds of serving, not an hour), then [`BROKER_RESTART_WAIT`] doubling up to
/// [`SELF_TEST_EVERY`], so a broker that cannot stay up is not restarted in a tight loop (each
/// start runs the sandbox self-test and the broker's).
fn broker_restart_wait(early_exits: u32) -> Duration {
    match early_exits {
        0 => Duration::ZERO,
        n => BROKER_RESTART_WAIT
            .saturating_mul(1u32 << (n - 1).min(16))
            .min(SELF_TEST_EVERY),
    }
}

/// How long until the self-tests run again after `unanswered` broker self-tests in a row before
/// this one failed only because an endpoint did not answer: [`ENDPOINT_RETRY_WAIT`], doubling up
/// to [`SELF_TEST_EVERY`]. An endpoint that is down for hours is then tested (and paged) hourly, as
/// before; one that was throttled for a moment costs minutes of serving, not an hour.
fn endpoint_retry_wait(unanswered: u32) -> Duration {
    ENDPOINT_RETRY_WAIT
        .saturating_mul(1u32 << unanswered.min(16))
        .min(SELF_TEST_EVERY)
}

/// Whether every check that failed (and one did) says only that an endpoint did not answer: the
/// sandbox, the floor, the connector and the chain ids the endpoints gave all passed.
fn only_unanswered(checks: &[(SelfTestCheck, bool)]) -> bool {
    let mut failed = checks.iter().filter(|(_, ok)| !ok).map(|(c, _)| *c);
    let unanswered = |c: SelfTestCheck| {
        matches!(
            c,
            SelfTestCheck::EndpointsReachable | SelfTestCheck::ArtifactEndpointReachable
        )
    };
    failed.next().is_some_and(unanswered) && failed.all(unanswered)
}

/// Why the broker's self-test failed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BrokerTestFailure {
    why: String,
    /// Only because an endpoint did not answer ([`only_unanswered`]).
    unanswered_only: bool,
}

/// What serving does sooner than the hourly round: the replacement of a broker that exited on its
/// own (never of one the miner cut off), and the self-tests again after one that failed only
/// because an endpoint did not answer.
#[derive(Debug, Default)]
struct BrokerRestarts {
    /// Brokers in a row that exited before they had run for [`BROKER_STABLE_AFTER`].
    early_exits: u32,
    /// When the next broker is started, while one is owed.
    due: Option<Instant>,
    /// Broker self-tests in a row that failed only because an endpoint did not answer.
    unanswered: u32,
    /// When the self-tests run again ahead of the hourly round, after such a failure.
    round_due: Option<Instant>,
}

impl BrokerRestarts {
    /// The broker's self-test failed at `now` only because an endpoint did not answer: how long
    /// until the self-tests run again.
    fn endpoints_unanswered(&mut self, now: Instant) -> Duration {
        let wait = endpoint_retry_wait(self.unanswered);
        self.unanswered = self.unanswered.saturating_add(1);
        self.round_due = Some(now + wait);
        wait
    }

    /// The broker's self-test passed, or failed for another reason: the hourly round is next.
    fn endpoints_settled(&mut self) {
        self.unanswered = 0;
        self.round_due = None;
    }

    /// Whether a round ahead of the hourly one is due at `now`; it is then no longer owed.
    fn early_round(&mut self, now: Instant) -> bool {
        let due = self.round_due.is_some_and(|at| now >= at);
        if due {
            self.round_due = None;
        }
        due
    }

    /// A broker that had run for `ran` exited at `now`: how long until its replacement is started.
    fn exited(&mut self, ran: Duration, now: Instant) -> Duration {
        if ran >= BROKER_STABLE_AFTER {
            self.early_exits = 0;
        }
        let wait = broker_restart_wait(self.early_exits);
        self.early_exits = self.early_exits.saturating_add(1);
        self.due = Some(now + wait);
        wait
    }
}

/// The started serving side: the spawner thread, the broker, the binaries.
struct Serving {
    spawner: Spawner,
    /// When its broker passed its first self-test.
    started: Instant,
    broker: Mutex<BrokerProcess>,
    broker_client: Arc<BrokerClient>,
    /// The miner's connector: every connection the broker makes (review r2 F5).
    connector: Arc<zkminer_witness_broker::connector::Connector>,
    cgroup_root: PathBuf,
    builder_binary: PathBuf,
    execute_binary: PathBuf,
    probe_binary: PathBuf,
    /// The SP1 execute worker (`zkminer-prove-sp1 --witness-execute`), when it exists: `None`
    /// serves no SP1 witness job (risc0 ones are unaffected). Whether it passed its checks is
    /// `sp1_execute_build`, which each self-test round re-checks.
    sp1_execute_binary: Option<PathBuf>,
    /// The broker's strictest head freshness ([`BrokerProcess::head_fresh`]).
    head_fresh: Duration,
}

/// One job ready for the claim gate: a freshly simulated bundle, or a retained one revalidated.
struct Candidate {
    bundle: BundleRef,
    record: BundleV1,
    journal: Vec<u8>,
    /// Per executed po2: (po2, sized cycles, segment bytes, the execute's peak host bytes or 0).
    per_po2: Vec<(u32, u64, u64, u64)>,
    /// Seconds the simulation took (0 for a retained bundle: already paid).
    simulation_secs: f64,
    /// Seconds one po2's execute took (for the prove's execute allowance).
    execute_secs_per_po2: u64,
    elf: Vec<u8>,
}

impl Candidate {
    fn from_sim(s: Simulated, elf: Vec<u8>) -> Self {
        let n = s.per_po2.len().max(1) as u64;
        let execute_ms = s
            .record
            .execute_ms_per_po2
            .unwrap_or_else(|| (s.timings.execute.as_millis() as u64).div_ceil(n));
        Self {
            bundle: s.bundle,
            journal: s.journal,
            per_po2: s
                .per_po2
                .iter()
                .map(|p| (p.po2, p.cycles, p.segment_bytes, p.peak_host_bytes))
                .collect(),
            simulation_secs: (s.timings.builder + s.timings.execute).as_secs_f64(),
            execute_secs_per_po2: execute_ms.div_ceil(1000),
            record: s.record,
            elf,
        }
    }

    fn cycles(&self) -> u64 {
        self.per_po2.iter().map(|p| p.1).max().unwrap_or(0)
    }
}

/// How witness proofs on this host are planned: each card that may prove one, with the operator's
/// `deadline_safety_margin` (see `prove_plan`).
struct WitnessPlan {
    /// Every enabled risc0 card that may prove a witness job.
    cards: Vec<CardPlan>,
    margin: f64,
    /// The plan when no card is enabled (the floor rate at the host's sizes).
    floor: ProvePlan,
}

impl WitnessPlan {
    /// Over every card: the slowest rate and the largest fixed allowance.
    fn all(&self) -> ProvePlan {
        ProvePlan::over(
            self.cards.iter().map(|c| (c.cps, c.fixed_secs)),
            self.margin,
        )
        .unwrap_or(self.floor)
    }

    /// The plan a proof of `cycles` (its execute `execute_secs`) is sized at, and the cards it may run
    /// on, fastest first: those whose own estimate fits the watchdog and `fits_window`
    /// ([`eligible_cards`]), and the plan over them. No card fits: the plan over every card, which the
    /// gates then refuse, as before, and no cards (any card may take it).
    fn for_job(
        &self,
        cycles: u64,
        execute_secs: u64,
        proving_timeout_secs: u64,
        fits_window: impl Fn(u64) -> bool,
    ) -> (ProvePlan, Vec<CardPlan>) {
        let eligible = eligible_cards(
            &self.cards,
            self.margin,
            cycles,
            execute_secs,
            proving_timeout_secs,
            fits_window,
        );
        match ProvePlan::over(eligible.iter().map(|c| (c.cps, c.fixed_secs)), self.margin) {
            Some(plan) => (plan, eligible),
            None => (self.all(), Vec::new()),
        }
    }

    /// The host's `maxGuestCycles` when the operator sets none: the most any card can prove inside the
    /// watchdog, or the floor plan's without a card.
    fn max_guest_cycles(&self, proving_timeout_secs: u64) -> u64 {
        if self.cards.is_empty() {
            host_max_guest_cycles(&self.floor, proving_timeout_secs)
        } else {
            host_max_guest_cycles_over(&self.cards, self.margin, proving_timeout_secs)
        }
    }
}

/// Whether a verdict of `reason` leaves a job's collateral reservation in place: a deferral of
/// this host's for the moment (a card, the signer), not a judgement of the job. A backoff reason
/// (disk or RAM, an endpoint, the host) is retried after minutes: holding room through that would
/// keep it from other claims for nothing.
fn keeps_reservation(reason: SkipReason) -> bool {
    matches!(reason, SkipReason::NotAdmitted | SkipReason::HostBusy)
}

/// The claim gate's answer for a job that passed every gate but the collateral room its claim
/// needs, which locks held here take for now: what it would lock, and why it does not fit yet.
struct CapWait {
    exposure: run::collateral::Exposure,
    /// The caps it was decided under: its reservation waits for every share they refuse it now.
    caps: run::collateral::Caps,
    why: String,
}

/// What the claim gate established.
struct GateOk {
    /// The job's `proofSystemId`: a Keccak STARK id is re-checked claimable at the lock.
    proof_system_id: B256,
    reservation: u128,
    /// The job's `fulfillmentTimeout` (from its record): a lock taken now ends this long after.
    window: u64,
    /// The fulfil's gas limit the gate funded.
    fulfil_gas: u64,
    /// What the claim may lock, and whose job it is, for the collateral cap (`run::collateral`).
    exposure: run::collateral::Exposure,
    /// The cards (benchmark device ids) it fits, fastest first, with its proof's estimate on each
    /// (seconds); empty: any card. Its claim needs one of them free, or to fit its window queued
    /// behind one ([`take_card`]).
    fits: Vec<(String, u64)>,
    /// Its proof's estimate over the cards it fits (every card when `fits` is empty), seconds.
    prove_secs: u64,
    /// What it needs inside its window after the proof (a Keccak STARK job's stage and upload),
    /// seconds; 0 for every other job. A claim that queues for a card must fit it too.
    post_proof_secs: u64,
    /// The po2s its bundle's guest halted at (`halted_po2s`): a risc0 lock proves at one of them on
    /// each card (`witness_prove_sizes`), which the card check before the claim reads it at.
    executed_po2s: Vec<u32>,
    /// What its host-memory check judged it by, judged again as its card is taken
    /// ([`WitnessRuntime::take_card`]); `None` where host memory was not checked (no worker pool, or
    /// its figures unreadable).
    host_room: Option<HostRoomTerms>,
}

/// What a witness claim's host-memory check ([`host_room_refusal`]) judges its proof by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostRoomTerms {
    backend: &'static str,
    /// What its proof is charged in host RAM.
    peak: u64,
    /// The size its commit is charged at (`claim_short_of_commit`): the largest a risc0 bundle
    /// halted at; `None` for SP1.
    po2: Option<u8>,
    /// The jobs outstanding here besides it, all of them and those of its backend
    /// ([`outstanding_on`]). None of its backend: the warm worker it lands on is credited.
    outstanding: usize,
    same_backend: usize,
}

/// Why a witness proof with `t`'s terms does not fit host memory now, as the inline gate and the
/// proof's dispatch judge one ([`host_room_verdict`]); `None` when it fits, or its figures cannot
/// be read (fail open, as the dispatcher does).
fn host_room_refusal(
    pool: &zkminer_prover::dispatcher::WorkerPool,
    t: &HostRoomTerms,
    max_concurrent: usize,
) -> Option<String> {
    let (Some(available), Some(total)) = (
        pool.admission_available(),
        zkminer_prover::memory::mem_total_bytes(),
    ) else {
        return None;
    };
    let resident = if t.same_backend == 0 {
        pool.warm_host_bytes_for_backend(t.backend)
    } else {
        0
    };
    host_room_verdict(
        cfg!(windows),
        t.peak,
        (resident, pool.reserved_host_memory(), available, total),
        || {
            pool.claim_short_of_commit(
                t.peak,
                t.backend,
                t.outstanding,
                t.same_backend,
                max_concurrent,
                t.po2,
                None,
            )
        },
    )
}

/// [`host_room_refusal`] on figures read: a `peak`-byte proof against host RAM (`memory::can_admit`
/// of what the warm worker it lands on holds, what is reserved, what is free less what admitted
/// proofs have still to take, and the RAM), then, on Windows, against what can be committed
/// (`commit_short`, the dispatcher's `claim_short_of_commit`). Without the commit half an SP1 proof
/// that commits 63 GB with far less of it in RAM passed here, and its dispatch's commit reservation
/// then refused it: it waited for memory and was released at the host's expense.
fn host_room_verdict(
    windows: bool,
    peak: u64,
    (resident, reserved, available, total): (u64, u64, u64, u64),
    commit_short: impl FnOnce() -> bool,
) -> Option<String> {
    if !zkminer_prover::memory::can_admit(
        peak,
        resident,
        reserved,
        available,
        total,
        zkminer_prover::memory::DEFAULT_HOST_RESERVE_BYTES,
    ) {
        return Some(format!("host RAM: a {peak}-byte proof does not fit now"));
    }
    if windows && commit_short() {
        return Some(format!(
            "host commit: a {peak}-byte proof does not fit what Windows can commit now (RAM plus \
             page file; a larger page file would let it)"
        ));
    }
    None
}

/// The po2s a bundle's guest halted with 0 at: the sizes a witness lock of it may be proven at.
fn halted_po2s(record: &BundleV1) -> Vec<u32> {
    record
        .po2_results
        .iter()
        .filter(|r| r.exit == GuestExit::Halted(0))
        .map(|r| r.po2)
        .collect()
}

/// Each risc0 card (slot, benchmark device id, card po2) with the size a witness lock of a bundle
/// that halted at `executed` proves at there (`witness_prove_sizes`, as the prove loop picks it):
/// `None` where no executed size fits the card, which the lock cannot prove on.
fn witness_card_sizes(
    cards: &[(String, String, u8)],
    executed: &[u32],
) -> Vec<(String, String, Option<u8>)> {
    cards
        .iter()
        .map(|(slot, device, po2)| {
            let size =
                super::policy::witness_prove_sizes(&[(slot.clone(), *po2)], executed).remove(slot);
            (slot.clone(), device.clone(), size)
        })
        .collect()
}

/// A held witness lock, as the prove and fulfil steps need it.
struct LockCtx {
    job_id: B256,
    caller: Address,
    descriptor: JobDescriptor,
    bundle: BundleRef,
    record: BundleV1,
    elf: Vec<u8>,
    lock_block: u64,
    lock_deadline: u64,
    locked_collateral: u128,
    cycles: u64,
    /// The simulation's measured execute peak (host bytes), which an SP1 proof's dispatch charges as
    /// an inline SP1 job's (`execute_peak_bytes`): a retained or recovered SP1 bundle's recorded
    /// peak, or the SP1 sandbox's cap where it records none (`sp1_bundle_peak`), never 0. 0 for a
    /// risc0 lock (not charged).
    execute_peak_bytes: u64,
    /// How the lock failed, for the post-lock tallies (set before every `Err` that is not a hand-back).
    failure: Option<LockFailure>,
}

/// A held witness lock's proof, and where it ran.
struct Proved {
    proof: ProofOutput,
    slot: Option<String>,
    /// Its device was quarantined then (no other card proved the lock).
    on_quarantined: bool,
}

/// How a held witness lock failed (§16): the class, the device it failed on, and whether the caller's
/// tally counts it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LockFailure {
    /// The slot the failing proof attempt (or the rejected proof) ran on: its device is tallied.
    slot: Option<String>,
    class: PostLockFailureClass,
    /// Whether the caller's tally counts it: only when a proof attempt of the caller's guest ran on a
    /// device that was not quarantined then. Not when no attempt ran (no card proved it, the window
    /// had no room left), when the device was quarantined (the device's doing), or when a pending
    /// verifier swap's `readyAt` cut the lock short (governance's).
    caller: bool,
    /// The dispatcher typed it as this host's (memory another program took, a proof another
    /// program's VRAM pushed off its card, a worker that declined, a full segment volume), or the
    /// miner refused what its worker returned: neither the caller's nor the device's. A compromised
    /// worker can make a failure read so, so the caller's such failures are counted apart, every
    /// [`HOST_FAILURES_PER_STRIKE`] of them a strike.
    outside: bool,
}

impl LockFailure {
    /// A failure on `slot` (quarantined or not when the attempt ran) of the caller's guest.
    fn on(
        slot: Option<String>,
        class: PostLockFailureClass,
        quarantined: &HashSet<String>,
    ) -> Self {
        let caller = slot.as_ref().is_some_and(|s| !quarantined.contains(s));
        Self {
            slot,
            class,
            caller,
            outside: false,
        }
    }

    /// A failure no device or caller caused: this host's (no card, no time left) or governance's.
    fn host(class: PostLockFailureClass) -> Self {
        Self {
            slot: None,
            class,
            caller: false,
            outside: false,
        }
    }

    /// A failure on `slot` that was this host's by the dispatcher's own typing, or a proof the
    /// miner refused from its worker (see `outside`).
    fn outside(slot: Option<String>, class: PostLockFailureClass) -> Self {
        Self {
            slot,
            class,
            caller: false,
            outside: true,
        }
    }
}

/// The chain gates' inputs for one job (§5.3).
#[derive(Clone)]
struct ChainGateInput {
    job_id: B256,
    proof_system_id: B256,
    /// The job's descriptor (a Keccak STARK job's terms read its fulfil's extras).
    descriptor: JobDescriptor,
    caller: Address,
    form: SubmissionForm,
    /// The job's `fulfillmentTimeout`: a lock taken now ends `window` + grace from now.
    window: u64,
    /// The job's `callbackGasLimit` (a Keccak STARK job's terms price its callback's gas).
    callback_gas_limit: u32,
    /// The simulation's expected CPU seconds, for the pre-simulation reservation.
    expected_simulation_secs: f64,
}

pub(crate) struct WitnessRuntime {
    client: ChainClient,
    state: SharedState,
    journal: run::SharedJournal,
    witness: WitnessConfig,
    retention: Option<RetentionConfig>,
    rate_expires: Option<i64>,
    /// When `PAGE: RATE-EXPIRED` was last logged (unix seconds; 0: not yet).
    rate_paged_at: AtomicU64,
    /// When `PAGE: CLOCK-SKEW` for witness jobs was last logged (unix seconds; 0: not yet).
    skew_paged_at: AtomicU64,
    /// Jobs whose fulfil this runtime saw mined: never driven again, nor released, on a read
    /// (of a lagging replica) that still shows them locked by us. Bounded as the other per-job
    /// memories are.
    fulfilled: Mutex<HashSet<B256>>,
    secret_path: PathBuf,
    store: Mutex<Option<Arc<Store>>>,
    serving: Mutex<Option<Arc<Serving>>>,
    /// The replacement of a broker that exited on its own ([`Self::watch_broker`]).
    restarts: Mutex<BrokerRestarts>,
    /// The last self-test passed (and serving started).
    enabled: AtomicBool,
    gov: GovernanceView,
    backlog: BacklogSource,
    da_policy: DaCapPolicy,
    tasks: Mutex<HashMap<B256, Task>>,
    /// Classifications in flight (`None`) or to retry after an instant.
    classifying: Mutex<HashMap<B256, Option<Instant>>>,
    descriptors: Mutex<HashMap<B256, FetchedDescriptor>>,
    /// Unix seconds until which a job's verdict holds (a cache of the store's verdicts).
    verdict_until: Mutex<HashMap<B256, u64>>,
    /// The jobs in `verdict_until` whose verdict lasts (final, until this host changes, until the
    /// job is terminal): what the status line counts as declined rather than waiting.
    verdict_lasting: Mutex<HashSet<B256>>,
    blame: Mutex<Blame>,
    /// Program ids derived so far, by backend and keccak of the ELF (`ProgramIdCache`).
    program_ids: Arc<Mutex<ProgramIdCache>>,
    /// The pre-claim derivations of new SP1 ELFs' vkeys: one at a time, a budget per caller, and
    /// the ELFs whose derivation failed (`Sp1VkeyBudget`).
    sp1_vkeys: Arc<Mutex<Sp1VkeyBudget>>,
    brain: Mutex<Option<BrainLink>>,
    sim_slots: Arc<tokio::sync::Semaphore>,
    classify_slots: Arc<tokio::sync::Semaphore>,
    /// The per-attempt proving cap in seconds: the startup value, then the brain's each pass
    /// (`note_proving_timeout`), which reads the Settings screen's. Read through `proving_timeout`.
    proving_timeout_secs: AtomicU64,
    keccak_po2: u8,
    scan_complete: AtomicBool,
    /// Jobs a one-off notice was logged for (not admitted, needs claim_predicate_jobs).
    noticed: Mutex<HashSet<(B256, &'static str)>>,
    store_pass_running: AtomicBool,
    /// The execute worker's build, from its handshake when serving started, before any guest ran in
    /// it (`None` until serving started): never from a response of a process that ran a guest.
    execute_build: Mutex<Option<String>>,
    /// The SP1 execute worker's build, as `execute_build` is the risc0 one's: `None` while no SP1
    /// execute worker passed its checks (no SP1 witness job is served then).
    sp1_execute_build: Mutex<Option<String>>,
    /// Each classified witness job's `proofSystemId`, so routing and the holds can tell the backend a
    /// job needs before its descriptor is read again.
    job_systems: Mutex<HashMap<B256, B256>>,
    /// The brain's view of the cards, each tick: inline jobs still needing a card, and the cap.
    cards: Mutex<Option<(usize, usize)>>,
    /// The cards (benchmark device ids) inline risc0 jobs are proving on, each tick (the brain's
    /// view). Busy for every witness claim, of either backend ([`Self::busy_cards_now`]).
    busy_cards: Mutex<Vec<String>>,
    /// The same for inline SP1 jobs: as busy, for a claim of either backend.
    busy_sp1_cards: Mutex<Vec<String>>,
    /// Inline SP1 jobs claimed and not proved yet, as the brain last counted them.
    inline_sp1_waiting: AtomicUsize,
    /// Jobs whose claim found no card it could take or queue for ([`take_card`]): their deferral
    /// ends as a card frees ([`WitnessRuntime::wake_card_waits`]), not after its fixed retry.
    card_waits: Mutex<HashSet<B256>>,
    /// Jobs a freed card woke: their next look passes over their deferral once (`verdict_holds`).
    /// Kept apart from the verdict itself, so a card that frees before the deferral is recorded
    /// still wakes the job.
    woken: Mutex<HashSet<B256>>,
    /// SP1 simulations, by job, that ran the builder and then could not run the execute
    /// ([`SP1_EXECUTE_DEFERRALS_MAX`]).
    sp1_execute_deferrals: Mutex<HashMap<B256, u32>>,
    /// A brain recovery pass with a complete chain scan has handed over every witness lock it decided.
    brain_recovered: AtomicBool,
    /// Witness locks recovery handed over whose bundle is not pinned yet: eviction waits for them.
    unpinned_recoveries: Mutex<HashSet<B256>>,
    /// Jobs the brain's latest complete recovery pass left undecided: their bundles are spared from
    /// eviction (re-applied to a store opened later).
    undecided: Mutex<HashSet<B256>>,
    /// Image-id derivations that could not run (no measure worker free within the bound).
    image_id_unavailable: Arc<AtomicU64>,
    /// Callers' post-lock failure counts as last read or written here, with when they expire.
    post_lock_callers: Mutex<HashMap<Address, (u8, u64)>>,
    /// Post-lock tallies when no store is open (counted for this process only).
    tallies: Mutex<HashMap<B256, (u8, u64)>>,
    /// The miner is shutting down ([`Self::shutdown`]): held locks are the drain's, nothing re-drives one.
    stopping: AtomicBool,
    /// What a serving start needs, kept for a retry: the configuration the miner started with (when it
    /// enables serving).
    serve: Mutex<Option<Arc<ZkMinerConfig>>>,
    /// A serving start is running.
    starting: AtomicBool,
    /// The configuration file says `[witness] enabled = false` now (the kill switch): serving stays
    /// off whatever the self-tests say, until it says `true` again.
    switched_off: AtomicBool,
    /// A sandbox self-test thread is running (one that did not finish in its bound keeps it).
    sandbox_test_running: Arc<AtomicBool>,
    /// Held across one post-lock failure's tally updates (each a read and a write of store records),
    /// so two failures recorded at once never both count the same caller as new on a device.
    tally_updates: tokio::sync::Mutex<()>,
}

impl WitnessRuntime {
    // ── startup ───────────────────────────────────────────────────────────────

    /// Builds the runtime when `[witness] enabled` or a `[retention]` store is configured (not in
    /// watch-only, which never runs builders and holds no locks). See the module docs.
    pub(crate) async fn start(
        config: &ZkMinerConfig,
        config_path: Option<&Path>,
        client: &ChainClient,
        state: &SharedState,
        journal: &run::SharedJournal,
        proving_timeout: Duration,
    ) -> Option<Arc<Self>> {
        let w = &config.witness;
        if run::watch_only() {
            if w.enabled {
                tracing::info!(
                    "witness jobs: watch-only never runs builders; each is reported, not simulated"
                );
            }
            return None;
        }
        if !w.enabled && config.retention.is_none() {
            return None;
        }
        let backlog = match config.dev_da_backlog_bytes() {
            Some(b) => {
                tracing::warn!(
                    "[dev] da_backlog_bytes = {b}: witness claim gates and fulfils use this fixed DA \
                     backlog instead of reading the chain (a local test network only)"
                );
                BacklogSource::Fixed(BacklogReading::fixed(Backlog::Known(b), Some(0)))
            }
            // The miner's one reader: inline fulfils, the Keccak STARK claim gate and the session
            // uploader read through the same cache.
            None => BacklogSource::Reader(client.backlog_reader()),
        };
        let mut da_policy = DaCapPolicy::new(w.fulfil_da_cap_bytes).unwrap_or_default();
        da_policy.hold_backlog_bytes = w.da_backlog_hold_bytes;

        let watcher = GovernanceWatcher::new(
            client.clone(),
            // Every proof system a witness job is served on (`pipeline::proof_system_served`).
            GovernanceConfig::new(
                client.address,
                vec![
                    risc_zero_groth16_v1_id(),
                    risc_zero_keccak_stark_v1_id(),
                    risc_zero_hybrid_v1_id(),
                    zkminer_chain::auction::sp1_groth16_v1_id(),
                ],
            ),
        );
        let gov = watcher.view();
        tokio::spawn(with_lane(Lane::Default, async move {
            if let Err(e) = watcher.run().await {
                tracing::error!("witness: the governance watcher stopped: {e:#}");
            }
        }));

        let keccak_po2 = std::env::var("RISC0_KECCAK_PO2")
            .ok()
            .and_then(|v| v.parse::<u8>().ok())
            .unwrap_or(DEFAULT_KECCAK_PO2);
        let rt = Arc::new(Self::new(
            client,
            state,
            journal,
            config,
            config_path
                .map(PathBuf::from)
                .unwrap_or_else(ZkMinerConfig::default_path),
            gov,
            backlog,
            da_policy,
            proving_timeout,
            keccak_po2,
        ));
        rt.open_store().await;
        if w.enabled {
            // §19: the effective configuration, whether or not serving then starts.
            tracing::info!(
                "{}",
                effective_summary(w, config.retention.as_ref(), config.broker.as_ref())
            );
            // In the background: the self-tests and the broker start take seconds (minutes, bounded,
            // when something is wedged), and the brain and every inline job go on meanwhile. A start
            // that fails is tried again with the hourly self-tests.
            *lock(&rt.serve) = Some(Arc::new(config.clone()));
            let rt2 = rt.clone();
            tokio::spawn(async move { rt2.try_start_serving().await });
        } else {
            tracing::info!(
                "witness serving is off ([witness] enabled = false): witness jobs are not simulated; \
                 witness locks already held are still proven from the retention store"
            );
        }
        tokio::spawn(rt.clone().abort_loop());
        tokio::spawn(rt.clone().self_test_loop());
        tokio::spawn(rt.clone().config_watch_loop());
        Some(rt)
    }

    /// The runtime's state before anything starts: no store open, serving off, no task.
    #[allow(clippy::too_many_arguments)]
    fn new(
        client: &ChainClient,
        state: &SharedState,
        journal: &run::SharedJournal,
        config: &ZkMinerConfig,
        secret_path: PathBuf,
        gov: GovernanceView,
        backlog: BacklogSource,
        da_policy: DaCapPolicy,
        proving_timeout: Duration,
        keccak_po2: u8,
    ) -> Self {
        let w = &config.witness;
        Self {
            client: client.clone(),
            state: state.clone(),
            journal: journal.clone(),
            witness: w.clone(),
            retention: config.retention.clone(),
            rate_expires: w
                .hemi_per_eth_expires
                .as_deref()
                .and_then(|s| rate_expiry(s).ok()),
            rate_paged_at: AtomicU64::new(0),
            skew_paged_at: AtomicU64::new(0),
            fulfilled: Mutex::new(HashSet::new()),
            secret_path,
            store: Mutex::new(None),
            serving: Mutex::new(None),
            restarts: Mutex::new(BrokerRestarts::default()),
            enabled: AtomicBool::new(false),
            gov,
            backlog,
            da_policy,
            tasks: Mutex::new(HashMap::new()),
            classifying: Mutex::new(HashMap::new()),
            descriptors: Mutex::new(HashMap::new()),
            verdict_until: Mutex::new(HashMap::new()),
            verdict_lasting: Mutex::new(HashSet::new()),
            blame: Mutex::new(Blame::default()),
            program_ids: Arc::new(Mutex::new(ProgramIdCache::new(PROGRAM_ID_CACHE_ENTRIES))),
            sp1_vkeys: Arc::new(Mutex::new(Sp1VkeyBudget::default())),
            brain: Mutex::new(None),
            sim_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SIMULATIONS)),
            classify_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CLASSIFICATIONS)),
            proving_timeout_secs: AtomicU64::new(proving_timeout.as_secs()),
            keccak_po2,
            scan_complete: AtomicBool::new(false),
            noticed: Mutex::new(HashSet::new()),
            store_pass_running: AtomicBool::new(false),
            execute_build: Mutex::new(None),
            sp1_execute_build: Mutex::new(None),
            job_systems: Mutex::new(HashMap::new()),
            cards: Mutex::new(None),
            busy_cards: Mutex::new(Vec::new()),
            busy_sp1_cards: Mutex::new(Vec::new()),
            inline_sp1_waiting: AtomicUsize::new(0),
            card_waits: Mutex::new(HashSet::new()),
            woken: Mutex::new(HashSet::new()),
            sp1_execute_deferrals: Mutex::new(HashMap::new()),
            brain_recovered: AtomicBool::new(false),
            unpinned_recoveries: Mutex::new(HashSet::new()),
            undecided: Mutex::new(HashSet::new()),
            image_id_unavailable: Arc::new(AtomicU64::new(0)),
            post_lock_callers: Mutex::new(HashMap::new()),
            tallies: Mutex::new(HashMap::new()),
            stopping: AtomicBool::new(false),
            serve: Mutex::new(None),
            starting: AtomicBool::new(false),
            switched_off: AtomicBool::new(false),
            sandbox_test_running: Arc::new(AtomicBool::new(false)),
            tally_updates: tokio::sync::Mutex::new(()),
        }
    }

    /// Opens the retention store (never creating it). Unavailable: every witness lock is kept,
    /// paged, and the store is tried again on each store pass.
    async fn open_store(&self) {
        let Some(r) = self.retention.clone() else {
            return;
        };
        let (chain, router, prover) = (
            self.client.chain_id,
            self.client.hemi_prove,
            self.client.address,
        );
        // Windows: who else can reach the store, read BEFORE it is opened and paged whether or not
        // it opens: a store another user planted a tree in is refused (`BadLayout`), and its
        // RETENTION-UNAVAILABLE needs this page to say why. Opened whoever can reach it, every held
        // lock is still proven; new witness jobs are refused while others can write it
        // (`start_serving`).
        #[cfg(windows)]
        {
            let r = r.clone();
            let found = blocking(move || {
                run::store_access::check(&[
                    ("retention store", r.dir.as_path()),
                    ("segment directory", r.segment_dir.as_path()),
                ])
            })
            .await
            .unwrap_or_default();
            for f in found {
                match f {
                    Ok(e) => tracing::error!("PAGE: RETENTION-EXPOSED {}", e.text),
                    Err(why) => tracing::warn!("witness: {why}"),
                }
            }
        }
        let held_path = store_held_path();
        let uuid = r.store_uuid.clone();
        let held = load_store_held(&held_path, &uuid);
        match blocking(move || open_store(&r, chain, router, prover, held)).await {
            Ok(Ok(s)) => {
                save_store_held(&held_path, &uuid, s.usage().inodes);
                let report = s.open_report();
                tracing::info!(
                    "witness: retention store at {} open (uuid {}, {} leftover writes removed)",
                    s.root().display(),
                    s.identity().store_uuid,
                    report.tmp_entries_removed
                );
                s.spare_jobs(lock(&self.undecided).iter().copied());
                *lock(&self.store) = Some(Arc::new(s));
            }
            Ok(Err(e)) => tracing::error!(
                "PAGE: RETENTION-UNAVAILABLE the retention store cannot be opened ({e}): every witness \
                 lock is kept, none is proven until it opens; retried every {} s",
                STORE_PASS_EVERY.as_secs()
            ),
            Err(e) => tracing::error!("PAGE: RETENTION-UNAVAILABLE opening the retention store: {e:#}"),
        }
    }

    fn disable(&self, why: String) {
        self.enabled.store(false, Ordering::SeqCst);
        tracing::error!(
            "PAGE: WITNESS-DISABLED {} — witness jobs are not simulated or claimed; inline jobs are \
             unaffected",
            zkminer_chain::programs::sanitize_log(&why)
        );
        // §19: switching serving off aborts the running simulations; held locks continue.
        self.abort_simulations(AbortReason::Disabled);
    }

    /// Fires every running simulation's abort token (a held lock's task is never aborted).
    fn abort_simulations(&self, reason: AbortReason) {
        self.abort_simulations_where(reason, |_| true);
    }

    /// [`Self::abort_simulations`], of the jobs `which` picks.
    fn abort_simulations_where(&self, reason: AbortReason, which: impl Fn(B256) -> bool) {
        for (jid, t) in lock(&self.tasks).iter() {
            if t.phase.abortable() && which(*jid) && t.token.abort(reason) {
                tracing::info!(
                    "witness job {}: simulation aborted ({reason:?})",
                    short(*jid)
                );
            }
        }
    }

    /// Starts serving from the configuration the miner started with, unless a start is running, the
    /// configuration file switched serving off, or it was never enabled. `true` when it ran.
    async fn try_start_serving(self: &Arc<Self>) -> bool {
        let Some(config) = lock(&self.serve).clone() else {
            return false;
        };
        if self.switched_off.load(Ordering::SeqCst) || self.starting.swap(true, Ordering::SeqCst) {
            return false;
        }
        self.start_serving(&config).await;
        self.starting.store(false, Ordering::SeqCst);
        true
    }

    async fn start_serving(self: &Arc<Self>, config: &ZkMinerConfig) {
        let w = &config.witness;
        if let Err(e) = validate(
            w,
            config.retention.as_ref(),
            config.broker.as_ref(),
            chrono::Utc::now().timestamp(),
        ) {
            return self.disable(e.to_string());
        }
        // §5.3: witness jobs only on a deployment whose core code this host verified.
        if zkminer_chain::deployment::code_pins_skipped() {
            return self.disable(
                "ZKMINER_SKIP_CODE_PINS is set: the deployment's core code is not verified, and witness \
                 jobs are served only on a verified deployment"
                    .into(),
            );
        }
        let Some(broker_section) = config.broker.clone() else {
            return self.disable("no [broker] section".into());
        };
        // Windows: every sandboxed process (an AppContainer) reads this user's registry
        // environment, so none starts beside a copy of the key there (a `setx` copy), nor beside
        // a secret Low processes could read; looked at again before each one starts.
        #[cfg(windows)]
        if let Err(why) = blocking(zkminer_prover::windows_sandbox::secrets_closed_to_sandboxes)
            .await
            .unwrap_or_else(|e| Err(format!("{e:#}")))
        {
            return self.disable(format!(
                "something the witness sandboxes could read is open to them: {why}"
            ));
        }
        #[cfg(target_os = "linux")]
        let root = match blocking(zkminer_witness_sandbox::delegated_root).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return self.disable(format!("the delegated cgroup: {e}")),
            Err(e) => return self.disable(format!("the delegated cgroup: {e:#}")),
        };
        // Windows: no cgroups; each sandboxed child's job object holds its limits.
        #[cfg(windows)]
        let root = PathBuf::new();
        let spawner = match Spawner::new() {
            Ok(s) => s,
            Err(e) => return self.disable(format!("the spawner thread: {e}")),
        };
        if lock(&self.store).is_none() {
            return self.disable("the retention store is unavailable".into());
        }
        if let Some(r) = &self.retention {
            // Windows: made this account's alone (`store_access`), as the store's own directories
            // are on Linux (mode 0700).
            #[cfg(windows)]
            let made = zkminer_config::wallet::create_private_dir(&r.segment_dir).map(drop);
            #[cfg(not(windows))]
            let made = std::fs::create_dir_all(&r.segment_dir);
            if let Err(e) = made {
                return self.disable(format!(
                    "the segment directory {}: {e}",
                    r.segment_dir.display()
                ));
            }
            // Windows: no new witness job while another user of the PC can change the store or
            // the segment directory (the held locks are still proven from the store).
            #[cfg(windows)]
            {
                let r = r.clone();
                let found = blocking(move || {
                    run::store_access::check(&[
                        ("retention store", r.dir.as_path()),
                        ("segment directory", r.segment_dir.as_path()),
                    ])
                })
                .await
                .unwrap_or_default();
                // An ACL that cannot be read (FAT, exFAT, a share) is refused too: nothing then says
                // who else can write the store.
                for f in found {
                    match f {
                        Ok(e) if e.refuse => return self.disable(e.text),
                        Ok(_) => {}
                        Err(why) => {
                            return self.disable(format!(
                                "{why}: witness serving needs a store whose access this host can \
                                 read (an NTFS directory set up by `zkminer witness init-store`)"
                            ))
                        }
                    }
                }
            }
        }
        let bin = |configured: Option<&Path>, name: &str| -> Result<PathBuf, String> {
            let p = paths::binary(configured, name).map_err(|e| format!("locating {name}: {e}"))?;
            if !p.is_file() {
                return Err(format!("{} does not exist", p.display()));
            }
            // Windows: held to the rule every program the miner starts is held to.
            #[cfg(windows)]
            if let Some(why) = zkminer_prover_protocol::trust::start_refusal(&p) {
                return Err(format!("not running {}: {why}", p.display()));
            }
            Ok(p)
        };
        let binaries = (|| {
            Ok::<_, String>((
                bin(w.builder_binary.as_deref(), paths::BUILDER_BINARY)?,
                bin(w.execute_binary.as_deref(), paths::EXECUTE_BINARY)?,
                bin(broker_section.binary.as_deref(), paths::BROKER_BINARY)?,
                bin(None, PROBE_BINARY)?,
            ))
        })();
        let (builder_binary, execute_binary, broker_binary, probe_binary) = match binaries {
            Ok(b) => b,
            Err(e) => return self.disable(e),
        };
        if let Err(why) = bounded_self_test("sandbox", self.sandbox_self_test(&probe_binary)).await
        {
            return self.disable(why);
        }
        // The execute worker's build, asked before any requester's guest runs in it: what every bundle
        // records as the build its journals came from, and what a retained bundle is revalidated
        // against (so one published before a restart is reused, not simulated again).
        match execute_worker_build(&execute_binary, &root, EXECUTE_BUILD_TIMEOUT).await {
            Ok(build) => {
                tracing::info!("witness: the execute worker is {build}");
                *lock(&self.execute_build) = Some(build);
            }
            Err(e) => return self.disable(format!("the execute worker's build handshake: {e}")),
        }
        // The builder runner's, before any requester's builder runs in it: a runner of another
        // release would end runs with exit codes this miner reads by other rules.
        match runner_build(&builder_binary).await {
            Ok(b) => tracing::info!(
                "witness: the builder runner is version {} (runner protocol {})",
                b.version,
                b.protocol
            ),
            Err(e) => return self.disable(e),
        }
        let sp1_execute_binary = self.sp1_execute_worker(&root).await;
        // Windows: the broker's configuration (its endpoints, provider keys, egress and DNS
        // settings) and the key files it names, held to the rule the miner's own configuration is
        // (`run::broker_replace_refusal`): no witness serving with ones someone else could replace.
        #[cfg(windows)]
        if let Some(why) = run::broker_replace_refusal(config) {
            return self.disable(why);
        }
        // The broker writes below its `spool_dir`: never among the miner's own directories.
        if let Err(e) = zkminer_witness_host::broker_proc::check_spool_dir(
            &broker_section.config,
            config,
            &self.secret_path,
        ) {
            return self.disable(format!("{e:#}"));
        }
        let broker = match BrokerProcess::start(
            &spawner,
            &broker_binary,
            &broker_section.config,
            &root,
            broker_section.memory_bytes,
            config,
        ) {
            Ok(b) => b,
            Err(e) => return self.disable(format!("starting the broker: {e:#}")),
        };
        let broker_client = broker.client.clone();
        let connector = broker.connector.clone();
        let head_fresh = broker.head_fresh;
        if let Err(failure) = broker_self_test(&broker_client, &connector).await {
            return self.broker_test_failed(failure);
        }
        lock(&self.restarts).endpoints_settled();
        if self.switched_off.load(Ordering::SeqCst) {
            tracing::warn!(
                "witness serving did not start: [witness] enabled = false in the configuration now"
            );
            return;
        }
        *lock(&self.serving) = Some(Arc::new(Serving {
            spawner,
            started: Instant::now(),
            broker: Mutex::new(broker),
            broker_client,
            connector,
            cgroup_root: root,
            builder_binary,
            execute_binary,
            probe_binary,
            sp1_execute_binary,
            head_fresh,
        }));
        self.enabled.store(true, Ordering::SeqCst);
        tracing::info!(
            "witness serving is on: {} allowlisted caller(s), sandbox and broker self-tests passed",
            w.callers.len()
        );
    }

    /// The SP1 execute worker, when SP1 witness jobs can be served here: `[witness]
    /// sp1_execute_binary` (default `zkminer-prove-sp1` beside the miner), which must start in the
    /// execute worker's sandbox and answer its build handshake as the SP1 worker (Windows:
    /// `sandbox_check::sp1_execute_check`, since a program fails there by what it loads), asked
    /// before any requester's guest ran in it. Its build is what SP1 bundles record. Any failure
    /// leaves SP1 witness jobs unserved, with a warning; risc0 ones are unaffected. A binary that
    /// exists is returned even when its checks fail (a handshake past its bound on a loaded host, a
    /// first launch held up by a scanner), so each self-test round checks it again, as it does one
    /// that fails later; only one that is missing or cannot be located is left out for good.
    async fn sp1_execute_worker(&self, root: &Path) -> Option<PathBuf> {
        let configured = self.witness.sp1_execute_binary.as_deref();
        let unserved = |why: &str| {
            if configured.is_some() {
                tracing::warn!(
                    "witness: sp1.groth16.v1 witness jobs are not served: the SP1 execute worker failed its checks ({why})"
                );
            } else {
                tracing::info!("witness: sp1.groth16.v1 witness jobs are not served ({why})");
            }
        };
        *lock(&self.sp1_execute_build) = None;
        let bin = match paths::binary(configured, paths::SP1_EXECUTE_BINARY) {
            // Windows: held to the rule every program the miner starts is held to.
            #[cfg(windows)]
            Ok(bin)
                if bin.is_file()
                    && zkminer_prover_protocol::trust::start_refusal(&bin).is_some() =>
            {
                let why = zkminer_prover_protocol::trust::start_refusal(&bin).unwrap_or_default();
                unserved(&format!("not running {}: {why}", bin.display()));
                return None;
            }
            Ok(bin) if bin.is_file() => bin,
            Ok(bin) => {
                unserved(&format!("{} does not exist", bin.display()));
                return None;
            }
            Err(e) => {
                unserved(&format!("locating {}: {e}", paths::SP1_EXECUTE_BINARY));
                return None;
            }
        };
        match sp1_execute_build(&bin, root).await {
            Ok(build) => {
                tracing::info!(
                    "witness: the SP1 execute worker is {build} ({}); sp1.groth16.v1 witness jobs are served",
                    bin.display()
                );
                *lock(&self.sp1_execute_build) = Some(build);
                // A cap the host-RAM ledger can never charge skips every SP1 witness job
                // (`sp1_execute_room`): say so once, at start, with the figure that would work.
                if let Some(warning) = zkminer_prover::memory::mem_total_bytes().and_then(|t| {
                    sp1_execute_cap_warning(
                        self.witness.sp1_execute_memory_bytes,
                        zkminer_prover::memory::max_admissible_budget(t),
                    )
                }) {
                    tracing::warn!("{warning}");
                }
            }
            Err(why) => unserved(&format!(
                "{why}; checked again at each sandbox self-test round"
            )),
        }
        Some(bin)
    }

    /// The sandbox self-test, on a thread of its own (its probes die with that thread, which lives
    /// until they are reaped): one that does not finish in its bound never holds the spawner thread,
    /// which every builder, execute and broker start needs. While a test that did not finish still
    /// runs, the next one fails at once instead of piling threads up.
    #[cfg(target_os = "linux")]
    async fn sandbox_self_test(&self, probe: &Path) -> Result<(), String> {
        let mode = match self.witness.sandbox_mode {
            SandboxModeConfig::System => zkminer_witness_sandbox::SandboxMode::System,
            SandboxModeConfig::Rootless => zkminer_witness_sandbox::SandboxMode::Rootless,
        };
        if self.sandbox_test_running.swap(true, Ordering::SeqCst) {
            return Err("the previous sandbox self-test has not finished".into());
        }
        let (probe, secret, running) = (
            probe.to_path_buf(),
            self.secret_path.clone(),
            self.sandbox_test_running.clone(),
        );
        let (tx, rx) = tokio::sync::oneshot::channel();
        let spawned = std::thread::Builder::new()
            .name("witness-sandbox-self-test".into())
            .spawn(move || {
                let report = zkminer_witness_sandbox::self_test(mode, &probe, &secret);
                running.store(false, Ordering::SeqCst);
                let _ = tx.send(report);
            });
        if let Err(e) = spawned {
            self.sandbox_test_running.store(false, Ordering::SeqCst);
            return Err(format!("the sandbox self-test thread: {e}"));
        }
        let report = rx
            .await
            .map_err(|_| "the sandbox self-test thread is gone".to_string())?;
        if report.passed() {
            tracing::info!(
                "witness: sandbox self-test passed ({} checks)",
                report.checks.len()
            );
            Ok(())
        } else {
            Err(report
                .failures()
                .map(|c| format!("{}: {}", c.name, c.detail))
                .collect::<Vec<_>>()
                .join("; "))
        }
    }

    /// Windows: the sandbox self-test (`zkminer_witness_host::sandbox_check::self_test`: the probe in
    /// every role's AppContainer and job object, refused the miner's config, key file and `.env`
    /// and, but in the broker's, the broker's config and key files), on a thread of its own as on
    /// Linux, with the same one-at-a-time rule.
    #[cfg(windows)]
    async fn sandbox_self_test(&self, probe: &Path) -> Result<(), String> {
        if self.sandbox_test_running.swap(true, Ordering::SeqCst) {
            return Err("the previous sandbox self-test has not finished".into());
        }
        let (probe, running) = (probe.to_path_buf(), self.sandbox_test_running.clone());
        let (config, config_path) = (lock(&self.serve).clone(), self.secret_path.clone());
        let (tx, rx) = tokio::sync::oneshot::channel();
        let spawned = std::thread::Builder::new()
            .name("witness-sandbox-self-test".into())
            .spawn(move || {
                use zkminer_witness_host::sandbox_check::{secrets_of, Secrets};
                let secrets = match &config {
                    Some(config) => secrets_of(config, Some(&config_path)),
                    None => Secrets {
                        miner: vec![config_path]
                            .into_iter()
                            .filter(|p| p.is_file())
                            .collect(),
                        broker: Vec::new(),
                    },
                };
                let report = zkminer_witness_host::sandbox_check::self_test(&probe, &secrets);
                running.store(false, Ordering::SeqCst);
                let _ = tx.send(report);
            });
        if let Err(e) = spawned {
            self.sandbox_test_running.store(false, Ordering::SeqCst);
            return Err(format!("the sandbox self-test thread: {e}"));
        }
        let passed = rx
            .await
            .map_err(|_| "the sandbox self-test thread is gone".to_string())??;
        tracing::info!(
            "witness: sandbox self-test passed ({} checks in {} roles)",
            passed.checks,
            passed.roles
        );
        Ok(())
    }

    /// Every hour, a [`Self::self_test_round`] (§10.3); between them, every
    /// [`BROKER_WATCH_EVERY`], a look at the broker's process ([`Self::watch_broker`]).
    async fn self_test_loop(self: Arc<Self>) {
        let mut round_due = Instant::now() + SELF_TEST_EVERY;
        loop {
            tokio::time::sleep(BROKER_WATCH_EVERY).await;
            if self.stopping() {
                return;
            }
            // The hourly round, or one owed sooner (an endpoint did not answer the last one).
            let early = lock(&self.restarts).early_round(Instant::now());
            if early || Instant::now() >= round_due {
                self.self_test_round().await;
                round_due = Instant::now() + SELF_TEST_EVERY;
            } else {
                self.watch_broker().await;
            }
        }
    }

    /// Serving goes off for a failed broker self-test (paged, running simulations aborted). When
    /// the only checks that failed say an endpoint did not answer, the self-tests run again after
    /// [`endpoint_retry_wait`] instead of at the next hourly round: nothing is wrong with the
    /// sandbox or the floor, and a provider that throttled one request is back in minutes.
    fn broker_test_failed(&self, failure: BrokerTestFailure) {
        if !failure.unanswered_only {
            lock(&self.restarts).endpoints_settled();
            return self.disable(failure.why);
        }
        let wait = lock(&self.restarts).endpoints_unanswered(Instant::now());
        self.disable(format!(
            "{}: an endpoint did not answer when asked three times (the sandbox and network-floor checks \
             passed); the self-tests run again in {} min",
            failure.why,
            wait.as_secs() / 60
        ));
    }

    /// The broker of `s` exited with `status` without being cut off: it ended on its own (a crash,
    /// an out-of-memory kill, its control channel lost), which is this host's failure and no sign
    /// of a broker that broke a protocol. Serving goes off (paged, running simulations aborted),
    /// `s` is dropped so that nothing more is asked of a broker that is gone, and a new one is owed
    /// ([`BrokerRestarts`]). Nothing if `s` is no longer the serving side.
    fn broker_exited(&self, s: &Arc<Serving>, status: std::process::ExitStatus) {
        {
            let mut serving = lock(&self.serving);
            if !serving.as_ref().is_some_and(|now| Arc::ptr_eq(now, s)) {
                return;
            }
            *serving = None;
        }
        let wait = lock(&self.restarts).exited(s.started.elapsed(), Instant::now());
        self.disable(format!(
            "the witness broker exited ({status}) after {} s: a new one is started {}",
            s.started.elapsed().as_secs(),
            match wait.as_secs() {
                0 => "now".to_string(),
                secs => format!("in {secs} s (brokers before it exited early too)"),
            }
        ));
    }

    /// Between self-test rounds: a broker that exited on its own is replaced, when its wait is
    /// over ([`broker_restart_wait`]). A broker the miner cut off stays as it is: [`Self::serving`]
    /// and the next round page it, and nothing replaces a broker killed as compromised. Nothing
    /// while the configuration file switched serving off.
    async fn watch_broker(self: &Arc<Self>) {
        if self.switched_off.load(Ordering::SeqCst) {
            return;
        }
        if let Some(s) = lock(&self.serving).clone() {
            let (exited, cut_off) = {
                let mut b = lock(&s.broker);
                (b.exited(), b.cut_off())
            };
            match exited {
                Some(status) if !cut_off => self.broker_exited(&s, status),
                _ => {
                    // A broker is there (or was cut off): none is owed.
                    lock(&self.restarts).due = None;
                    return;
                }
            }
        }
        let due = lock(&self.restarts).due;
        if due.is_some_and(|at| Instant::now() >= at) && self.try_start_serving().await {
            // Started, or failed with its own page: a start that failed is tried again with the
            // hourly round, as any other.
            lock(&self.restarts).due = None;
        }
    }

    /// Serving follows the self-tests: a start that failed (or never finished) is tried again; once
    /// started, both self-tests run again and switch serving off or back on with their result. A
    /// broker found exited (and not cut off) is not tested: serving goes off and a new broker is
    /// owed ([`Self::broker_exited`]). Nothing while the configuration file switched serving off.
    async fn self_test_round(self: &Arc<Self>) -> SelfTestRound {
        if self.switched_off.load(Ordering::SeqCst) {
            return SelfTestRound::SwitchedOff;
        }
        let Some(s) = lock(&self.serving).clone() else {
            if lock(&self.serve).is_none() {
                return SelfTestRound::NotEnabled;
            }
            tracing::warn!("witness serving did not start: trying again");
            return if self.try_start_serving().await {
                SelfTestRound::StartRetried
            } else {
                SelfTestRound::Starting
            };
        };
        let (exited, cut_off) = {
            let mut b = lock(&s.broker);
            (b.exited(), b.cut_off())
        };
        // Set when the broker's self-test failed only because an endpoint did not answer.
        let mut unanswered_only = false;
        let result = match exited {
            _ if cut_off => Err(
                "the connector cut the broker off (it broke the connector protocol) and killed it"
                    .into(),
            ),
            // Not left off for good: replaced (the next look at the broker starts the new one).
            Some(status) => {
                self.broker_exited(&s, status);
                return SelfTestRound::BrokerExited;
            }
            None => {
                match bounded_self_test("sandbox", self.sandbox_self_test(&s.probe_binary)).await {
                    Err(why) => Err(why),
                    Ok(()) => broker_self_test(&s.broker_client, &s.connector)
                        .await
                        .map_err(|failure| {
                            unanswered_only = failure.unanswered_only;
                            failure.why
                        }),
                }
            }
        };
        // The execute worker's build again (its binary may have been replaced in place): new bundles
        // record it, and retained ones are revalidated against it.
        let result = match result {
            Ok(()) => {
                match execute_worker_build(&s.execute_binary, &s.cgroup_root, EXECUTE_BUILD_TIMEOUT)
                    .await
                {
                    Ok(build) => {
                        let before = lock(&self.execute_build).replace(build.clone());
                        if before.is_some_and(|b| b != build) {
                            tracing::warn!("witness: the execute worker is now {build}");
                        }
                        Ok(())
                    }
                    Err(e) => Err(format!("the execute worker's build handshake: {e}")),
                }
            }
            Err(why) => Err(why),
        };
        // The builder runner's too (one replaced in place may be another release's).
        let result = match result {
            Ok(()) => runner_build(&s.builder_binary).await.map(|_| ()),
            Err(why) => Err(why),
        };
        // The SP1 execute worker's too: one that fails now serves no SP1 job until it passes again
        // (risc0 serving does not depend on it).
        if let (Ok(()), Some(bin)) = (&result, s.sp1_execute_binary.as_ref()) {
            match sp1_execute_build(bin, &s.cgroup_root).await {
                Ok(build) => {
                    let before = lock(&self.sp1_execute_build).replace(build.clone());
                    if before.as_ref() != Some(&build) {
                        tracing::warn!("witness: the SP1 execute worker is now {build}");
                    }
                }
                Err(why) => {
                    if lock(&self.sp1_execute_build).take().is_some() {
                        tracing::warn!(
                            "witness: sp1.groth16.v1 witness jobs are not served until the SP1 execute worker passes its checks again ({why})"
                        );
                    }
                    // The SP1 simulations running in the worker just judged unfit stop too (risc0
                    // ones go on), and none of them locks (`lock` requires a passing SP1 execute
                    // worker of the bundle's build).
                    self.abort_simulations_where(AbortReason::Disabled, |jid| {
                        self.job_backend(jid) == zkminer_prover_protocol::BACKEND_SP1
                    });
                }
            }
        }
        match result {
            Ok(()) => {
                lock(&self.restarts).endpoints_settled();
                // Not over a kill switch thrown while the tests ran.
                if !self.switched_off.load(Ordering::SeqCst)
                    && !self.enabled.swap(true, Ordering::SeqCst)
                {
                    tracing::warn!("witness serving is back on: the self-tests passed");
                }
                SelfTestRound::Passed
            }
            Err(why) => {
                self.broker_test_failed(BrokerTestFailure {
                    why,
                    unanswered_only,
                });
                if unanswered_only {
                    SelfTestRound::EndpointsUnanswered
                } else {
                    SelfTestRound::Failed
                }
            }
        }
    }

    /// Reads `[witness] enabled` from the configuration file again every [`CONFIG_CHECK_EVERY`]
    /// (§20.4: the kill switch is hot). A file that is gone or does not parse changes nothing.
    async fn config_watch_loop(self: Arc<Self>) {
        let mut warned = false;
        loop {
            tokio::time::sleep(CONFIG_CHECK_EVERY).await;
            if self.stopping() {
                return;
            }
            let path = self.secret_path.clone();
            match blocking(move || configured_witness_enabled(&path)).await {
                Ok(Ok(enabled)) => {
                    warned = false;
                    self.apply_enabled(enabled);
                }
                Ok(Err(e)) => {
                    if !warned {
                        warned = true;
                        tracing::warn!(
                            "witness: the configuration file cannot be read again ({e:#}); [witness] enabled keeps \
                             its last value"
                        );
                    }
                }
                Err(_) => {}
            }
        }
    }

    /// `[witness] enabled` as the configuration file says it now. `false` switches serving off at once
    /// (no new admission, running simulations aborted, held locks continue) and keeps it off; `true`
    /// again runs the self-tests (or the start) now and serves on their result, for a miner started
    /// with serving enabled (one started with it off needs a restart).
    fn apply_enabled(self: &Arc<Self>, enabled: bool) {
        if !enabled {
            if !self.switched_off.swap(true, Ordering::SeqCst) && lock(&self.serve).is_some() {
                self.enabled.store(false, Ordering::SeqCst);
                tracing::warn!(
                    "witness serving switched off ([witness] enabled = false): no new witness job is admitted, \
                     running simulations are aborted, held witness locks continue"
                );
                self.abort_simulations(AbortReason::Disabled);
            }
            return;
        }
        if !self.switched_off.swap(false, Ordering::SeqCst) {
            return;
        }
        if lock(&self.serve).is_none() {
            if self.notice(B256::ZERO, "enable-needs-restart") {
                tracing::warn!(
                    "[witness] enabled = true in the configuration, but this miner started with witness serving \
                     off: restart it to serve witness jobs"
                );
            }
            return;
        }
        tracing::warn!("witness serving switched back on ([witness] enabled = true): running the self-tests first");
        let rt = self.clone();
        tokio::spawn(async move {
            rt.self_test_round().await;
        });
    }

    fn serving(&self) -> Option<Arc<Serving>> {
        if !self.enabled.load(Ordering::SeqCst) {
            return None;
        }
        let s = lock(&self.serving).clone()?;
        // A broker the connector cut off is treated as compromised: no more witness work until
        // the next self-test (which then fails) or a restart.
        if lock(&s.broker).cut_off() {
            self.disable(
                "the connector cut the broker off (it broke the connector protocol) and killed it"
                    .into(),
            );
            return None;
        }
        Some(s)
    }

    fn serving_enabled(&self) -> bool {
        self.serving().is_some()
    }

    fn store(&self) -> Option<Arc<Store>> {
        lock(&self.store).clone()
    }

    // ── the brain ─────────────────────────────────────────────────────────────

    /// The brain's bookkeeping channels; also starts the store passes (which may re-drive held
    /// locks, so only once the brain can account for them).
    pub(crate) fn attach_brain(
        self: &Arc<Self>,
        held: mpsc::UnboundedSender<(B256, u128, u64, &'static str)>,
        done: mpsc::UnboundedSender<B256>,
    ) {
        let first = lock(&self.brain)
            .replace(BrainLink { held, done })
            .is_none();
        if first {
            tokio::spawn(self.clone().store_pass_loop());
        }
    }

    /// Every job a witness task owns (recovery leaves them alone).
    pub(crate) fn owned_jobs(&self) -> HashSet<B256> {
        lock(&self.tasks).keys().copied().collect()
    }

    /// Whether a witness task owns `jid` now (recovery re-checks it right before it releases a lock:
    /// a task may have taken the job since its pass began).
    pub(crate) fn owns(&self, jid: B256) -> bool {
        lock(&self.tasks).contains_key(&jid)
    }

    /// Whether a witness task drives a claim or a lock of `jid` now (its claim intent journaled, a
    /// claim in flight, a lock held or being released): what the drain waits for. A task that is
    /// still simulating holds no collateral and is aborted at shutdown.
    pub(crate) fn drives_lock(&self, jid: B256) -> bool {
        lock(&self.tasks)
            .get(&jid)
            .is_some_and(|t| !matches!(t.phase, Phase::Simulating))
    }

    /// The brain's view of the cards this tick: inline jobs still needing a card, the concurrency
    /// cap, and the cards (benchmark device ids) inline jobs are proving on. A witness lock is taken
    /// only while a card is free for it (see [`card_room`] and [`take_card`]).
    /// The per-attempt proving cap the brain uses this pass (the Settings screen can change it while
    /// the miner runs): what a witness job is sized against and proven under from now on. A proof
    /// already running keeps the cap it started with, as an inline one does.
    pub(crate) fn note_proving_timeout(&self, timeout: Duration) {
        self.proving_timeout_secs
            .store(timeout.as_secs(), Ordering::Relaxed);
    }

    /// The per-attempt proving cap now (see `proving_timeout_secs`).
    fn proving_timeout(&self) -> Duration {
        Duration::from_secs(self.proving_timeout_secs.load(Ordering::Relaxed))
    }

    /// A card freed since the brain's last view (an inline proof ended, or fewer inline jobs need
    /// one) wakes the claims waiting for one ([`Self::wake_card_waits`]).
    pub(crate) fn note_cards(
        &self,
        inline_needing: usize,
        max_concurrent: usize,
        busy: Vec<String>,
        busy_sp1: Vec<String>,
    ) {
        let freed = {
            let mut cards = lock(&self.cards);
            let mut busy_now = lock(&self.busy_cards);
            let mut busy_sp1_now = lock(&self.busy_sp1_cards);
            let freed = cards
                .is_some_and(|(inline, max)| inline_needing < inline || max_concurrent > max)
                || busy_now.iter().any(|c| !busy.contains(c))
                || busy_sp1_now.iter().any(|c| !busy_sp1.contains(c));
            *busy_now = busy;
            *busy_sp1_now = busy_sp1;
            *cards = Some((inline_needing, max_concurrent));
            freed
        };
        if freed {
            self.wake_card_waits();
        }
    }

    /// The inline SP1 jobs claimed and not proved yet (the brain's `sp1_in_flight`, less its proved
    /// jobs and the witness locks it counts there), for [`Self::sp1_claim_held_back`].
    pub(crate) fn note_inline_sp1_waiting(&self, waiting: usize) {
        self.inline_sp1_waiting.store(waiting, Ordering::Relaxed);
    }

    /// The jobs outstanding here besides `jid`, all of them and those of `backend`
    /// ([`outstanding_on`]): unfinished inline jobs and other witness locks holding a card. With
    /// none of `backend`'s, a proof of `jid` lands on a warm worker of `backend` that nothing else
    /// is using.
    async fn outstanding_besides(&self, backend: &str, jid: B256) -> (usize, usize) {
        let holding: Vec<B256> = lock(&self.tasks)
            .iter()
            .filter(|(j, t)| **j != jid && t.phase.holds_card())
            .map(|(j, _)| *j)
            .collect();
        // A witness lock is in the brain's jobs too, with no backend until its proof starts: counted
        // once, as the witness lock it is.
        let unfinished: Vec<String> = {
            let st = self.state.read().await;
            st.active_jobs
                .iter()
                .filter(|j| {
                    j.info.job_id != jid
                        && !holding.contains(&j.info.job_id)
                        && !proof_finished(&j.status)
                })
                .map(|j| j.prover_backend.clone())
                .collect()
        };
        let witness: Vec<&str> = holding.iter().map(|j| self.job_backend(*j)).collect();
        outstanding_on(backend, &unfinished, &witness)
    }

    /// Why one more SP1 witness claim (`jid`'s) must wait, as the inline SP1 gate decides one: the
    /// SP1 claims made here and not proved yet (inline ones, and witness ones holding a card whose
    /// proof has not finished, the one proving now included, as the inline gate counts its own), against
    /// the proofs the host's RAM can stage beside the warm server (`sp1_concurrent_capacity`): two
    /// claims that each fit the RAM alone, claimed together, would wait for the same memory, and the
    /// one that does not get it is released with a strike that is the miner's own doing.
    async fn sp1_claim_held_back(&self, jid: B256) -> Option<String> {
        let room = zkminer_prover::engine::worker_pool()?
            .sp1_concurrent_capacity()
            .unwrap_or(usize::MAX);
        let (proving, proved): (bool, HashSet<B256>) = {
            let st = self.state.read().await;
            let sp1 = format!("{}:", zkminer_prover_protocol::BACKEND_SP1);
            (
                st.active_jobs.iter().any(|j| {
                    matches!(j.status, MinerJobStatus::Proving { .. })
                        && j.prover_backend.starts_with(&sp1)
                }),
                st.active_jobs
                    .iter()
                    .filter(|j| proof_finished(&j.status))
                    .map(|j| j.info.job_id)
                    .collect(),
            )
        };
        let holding: Vec<B256> = lock(&self.tasks)
            .iter()
            .filter(|(j, t)| **j != jid && t.phase.holds_card())
            .map(|(j, _)| *j)
            .collect();
        let witness = holding
            .into_iter()
            .filter(|j| {
                self.job_backend(*j) == zkminer_prover_protocol::BACKEND_SP1 && !proved.contains(j)
            })
            .count();
        let inline = self.inline_sp1_waiting.load(Ordering::Relaxed);
        sp1_claims_queued(inline, witness, room, proving)
    }

    /// Ends the deferral of every claim that found no card ([`take_card`]): a card may be free for it
    /// now, and the brain's next tick looks at it again (`woken`).
    fn wake_card_waits(&self) {
        let jids: Vec<B256> = lock(&self.card_waits).drain().collect();
        if jids.is_empty() {
            return;
        }
        tracing::debug!(
            "witness: a card freed; {} claim(s) waiting for one looked at again",
            jids.len()
        );
        let mut woken = lock(&self.woken);
        if woken.len() >= PER_JOB_CAP {
            woken.clear();
        }
        woken.extend(jids);
    }

    /// Witness locks held (or being recovered) or being claimed here: each holds a card.
    #[cfg(test)]
    fn witness_locks(&self) -> usize {
        lock(&self.tasks)
            .values()
            .filter(|t| t.phase.holds_card())
            .count()
    }

    /// The cards inline proofs hold, of either backend: a device id names a physical card
    /// (`benchmark_device_id` drops the backend), and the dispatcher's per-card lock runs a risc0
    /// and an SP1 proof on one card one after the other, so a card proving an inline proof of the
    /// other backend is as busy for a witness claim as one proving its own.
    fn busy_cards_now(&self) -> Vec<String> {
        let mut busy = lock(&self.busy_cards).clone();
        for c in lock(&self.busy_sp1_cards).iter() {
            if !busy.contains(c) {
                busy.push(c.clone());
            }
        }
        busy
    }

    /// [`take_card`] on this runtime's tasks and the brain's latest view of the cards, for a job
    /// with `gate`'s terms. A job it turns away waits for a card to free ([`Self::wake_card_waits`]).
    ///
    /// `uncredited`: for a job whose claim gate credited the warm worker of its backend (nothing else
    /// of it was outstanding), that backend and, if its proof does not fit host memory without the
    /// credit, why. `Err(why)` when another witness claim of the backend took a card since: the
    /// credit is that claim's, which the gate could not see, as the two gates ran side by side. Judged
    /// under the tasks' lock, as the card is taken, so of two such claims one alone keeps the credit.
    fn take_card(
        &self,
        jid: B256,
        gate: &GateOk,
        fits: &[(String, u64)],
        uncredited: Option<(&str, Option<String>)>,
    ) -> Result<bool, String> {
        let cards = *lock(&self.cards);
        let busy = self.busy_cards_now();
        let queue = QueueTerms {
            window: gate.window,
            wait_secs: queue_wait_secs(self.proving_timeout().as_secs()),
            prove_secs: gate.prove_secs,
            post_proof_secs: gate.post_proof_secs,
        };
        let took = {
            let mut tasks = lock(&self.tasks);
            let had = tasks.get(&jid).is_some_and(|t| t.phase.holds_card());
            if let Some((backend, Some(why))) = uncredited.filter(|_| !had) {
                if warm_credit_taken(&tasks, jid, |j| self.job_backend(j) == backend) {
                    drop(tasks);
                    lock(&self.card_waits).insert(jid);
                    return Err(why);
                }
            }
            let took = take_card(&mut tasks, cards, &busy, jid, fits, Some(queue));
            if let Some(t) = tasks.get(&jid).filter(|t| took && !had && t.queued) {
                tracing::info!(
                    "witness job {}: no card free; its claim queues behind the proof on {} (~{} s to prove, {} s window, up to {} s wait allowed for)",
                    short(jid),
                    t.card.as_deref().unwrap_or("any card"),
                    t.prove_secs,
                    queue.window,
                    queue.wait_secs
                );
            }
            took
        };
        let mut waits = lock(&self.card_waits);
        if took {
            waits.remove(&jid);
        } else {
            waits.insert(jid);
        }
        Ok(took)
    }

    /// [`give_back_card`] on this runtime's tasks.
    fn give_back_card(&self, jid: B256) {
        give_back_card(&mut lock(&self.tasks), jid);
    }

    /// The brain finished a recovery pass. `scan_complete`: its chain scan covered the whole lookback
    /// window, so every lock of ours was either decided by it (each witness lock handed to
    /// [`Self::drive_recovered`]) or is among `undecided` (unreadable just now, a claim that may still
    /// be pending, the pass cut short). After the first such pass eviction waits only for the
    /// handed-over locks to be pinned (§15.2: nothing is evicted before one full recovery scan), and
    /// it spares the bundles of the undecided jobs until a later pass decides them: a pass deferred
    /// over one unreadable job no longer holds eviction back for every other bundle.
    pub(crate) fn note_recovery_pass(&self, scan_complete: bool, undecided: Vec<B256>) {
        if !scan_complete {
            return;
        }
        if let Some(store) = self.store() {
            store.spare_jobs(undecided.iter().copied());
        }
        *lock(&self.undecided) = undecided.into_iter().collect();
        if !self.brain_recovered.swap(true, Ordering::SeqCst) {
            tracing::info!(
                "witness: the brain's recovery pass handed over every witness lock it decided"
            );
        }
    }

    /// Whether a lock of ours is a witness lock this runtime knows: the journal references its
    /// bundle, or the store holds a pin for it.
    pub(crate) fn is_witness_lock(&self, job_id: B256) -> bool {
        if lock(&self.journal).witness_bundle(job_id).is_some() {
            return true;
        }
        self.store()
            .is_some_and(|s| s.pins().iter().any(|p| p.job_id == job_id))
    }

    /// Takes a lock the brain's recovery is about to release (its room rule: too close to the deadline
    /// to drive) away from every other witness path, in one step with the check that no task owns it,
    /// so a store pass that re-drives it and the release never both go: whichever comes first wins.
    pub(crate) fn claim_release(self: &Arc<Self>, jid: B256) -> ReleaseClaim {
        let witness = self.is_witness_lock(jid) || known_class(jid) == Some(Class::Witness);
        let mut tasks = lock(&self.tasks);
        // Fulfilled here (its lock ended with the fulfil): nothing to release.
        if tasks.contains_key(&jid) || lock(&self.fulfilled).contains(&jid) {
            return ReleaseClaim::Owned;
        }
        if !witness {
            return ReleaseClaim::NotWitness;
        }
        tasks.insert(jid, Task::new(AbortToken::new(), Phase::Releasing));
        ReleaseClaim::Witness(WitnessRelease {
            rt: self.clone(),
            jid,
        })
    }

    /// Before a lock of `jid` is released other than by its own failure (the brain's room rule, a
    /// shutdown): a witness lock's job gets its post-lock verdict, so this host never locks it again
    /// until it is terminal (what ended the lock, a lost store or bundle or a held fulfil, may recur;
    /// each job is released here at most once). Nothing for an inline lock.
    pub(crate) async fn note_release(&self, jid: B256, why: &str) {
        if self.is_witness_lock(jid) || known_class(jid) == Some(Class::Witness) {
            self.record_release_verdict(jid, why).await;
        }
    }

    /// The post-lock verdict of a witness lock released without a failure of its proof: final for
    /// the job, counted against no caller or device. Once per job (a verdict already lasting until
    /// the job is terminal stays as it is).
    async fn record_release_verdict(&self, jid: B256, why: &str) {
        if let Some(s) = self.store() {
            let held = blocking(move || s.verdict(jid))
                .await
                .ok()
                .and_then(|r| r.ok())
                .flatten();
            if held.is_some_and(|v| lasts_until_terminal(v.reason, v.expires_at)) {
                return;
            }
        }
        self.record_verdict(jid, Address::ZERO, SkipReason::PostLockFailure, why)
            .await;
    }

    /// Fires every simulation's abort token (shutdown). Held locks are left to the drain: from here no
    /// store pass or recovery re-drives one beside it.
    pub(crate) fn shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.abort_simulations(AbortReason::Shutdown);
    }

    /// Shutdown has begun (this runtime's [`Self::shutdown`], or the miner's flag).
    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst) || shutting_down()
    }

    /// See [`super::route`].
    pub(crate) fn route(
        self: &Arc<Self>,
        job: &TrackedJob,
        descriptor_hash: B256,
        claim_predicate_jobs: bool,
    ) -> Route {
        let jid = job.info.job_id;
        if lock(&self.tasks).contains_key(&jid) {
            // Its task is at it (perhaps queued for a simulation slot): a reservation it holds stays.
            run::collateral::renew(jid);
            return Route::Witness;
        }
        match known_class(jid) {
            Some(Class::Inline) => Route::Inline,
            Some(Class::Witness) => self.offer(job, descriptor_hash, claim_predicate_jobs),
            None => {
                if !self.serving_enabled()
                    || !caller_admitted(&self.witness.callers, job.info.caller)
                {
                    return Route::Inline;
                }
                self.classify(job, descriptor_hash, claim_predicate_jobs);
                Route::Witness
            }
        }
    }

    /// Reads an allowlisted caller's job's descriptor (with its submission form) to tell a witness
    /// job from an inline one.
    fn classify(
        self: &Arc<Self>,
        job: &TrackedJob,
        descriptor_hash: B256,
        claim_predicate_jobs: bool,
    ) {
        let jid = job.info.job_id;
        {
            let mut c = lock(&self.classifying);
            match c.get(&jid) {
                Some(None) => return,
                Some(Some(t)) if Instant::now() < *t => return,
                _ => {}
            }
            if c.len() >= PER_JOB_CAP {
                c.retain(|_, v| v.is_none());
            }
            c.insert(jid, None);
        }
        let (rt, job) = (self.clone(), job.clone());
        tokio::spawn(async move {
            let _permit = rt.classify_slots.clone().acquire_owned().await;
            let fetched = with_lane(
                Lane::PreClaim,
                tokio::time::timeout(
                    FETCH_BUDGET,
                    fetch_job_descriptor_checked_with_form(&rt.client, jid, descriptor_hash),
                ),
            )
            .await;
            match fetched {
                Ok(Ok(f)) => {
                    lock(&rt.classifying).remove(&jid);
                    if is_witness_input(&f.descriptor.inputData) {
                        note_class(jid, Class::Witness);
                        rt.note_job_system(jid, f.descriptor.proofSystemId);
                        {
                            let mut d = lock(&rt.descriptors);
                            if d.len() >= PER_JOB_CAP {
                                d.clear();
                            }
                            d.insert(jid, f);
                        }
                        tracing::info!(
                            "witness job {}: classified (caller {})",
                            short(jid),
                            job.info.caller
                        );
                        rt.offer(&job, descriptor_hash, claim_predicate_jobs);
                    } else {
                        note_class(jid, Class::Inline);
                    }
                }
                Ok(Err(e))
                    if e.downcast_ref::<zkminer_chain::descriptor::UndecodableDescriptor>()
                        .is_some() =>
                {
                    // Not decodable from its submit transaction: never a witness job this host can
                    // serve. The inline path makes its own verdict.
                    lock(&rt.classifying).remove(&jid);
                    note_class(jid, Class::Inline);
                }
                Ok(Err(e)) => {
                    tracing::debug!(
                        "witness: classifying {} failed ({e:#}); retrying",
                        short(jid)
                    );
                    lock(&rt.classifying).insert(jid, Some(Instant::now() + CLASSIFY_RETRY));
                }
                Err(_) => {
                    lock(&rt.classifying).insert(jid, Some(Instant::now() + CLASSIFY_RETRY));
                }
            }
        });
    }

    /// A one-off notice per job and kind.
    fn notice(&self, jid: B256, kind: &'static str) -> bool {
        let mut n = lock(&self.noticed);
        if n.len() >= PER_JOB_CAP {
            n.clear();
        }
        n.insert((jid, kind))
    }

    /// Starts a known witness job's task unless one runs, a verdict holds, or it is not served, and
    /// says how the brain treats the job meanwhile: a job this host does not serve now is set aside
    /// ([`Route::WitnessUnserved`]), as the inline path sets aside one it cannot claim.
    fn offer(
        self: &Arc<Self>,
        job: &TrackedJob,
        descriptor_hash: B256,
        claim_predicate_jobs: bool,
    ) -> Route {
        let jid = job.info.job_id;
        let unserved = |wait, why| Route::WitnessUnserved { wait, why };
        // Not served for good (not admitted, serving off, bound jobs off): room it reserved goes.
        // A hold of the operator's keeps it (below).
        if !self.keeps_room(job.info.caller, claim_predicate_jobs) {
            run::collateral::unreserve(jid);
        }
        if !caller_admitted(&self.witness.callers, job.info.caller) {
            if self.notice(jid, "not-admitted") {
                tracing::info!(
                    "witness job {}: caller {} is not on [witness] callers — not simulated",
                    short(jid),
                    job.info.caller
                );
            }
            return unserved(UNSERVED_SET_ASIDE, super::UNSERVED_CALLER);
        }
        // Not served while the operator holds new work back (its backend switched off): set aside
        // like a job with serving off, instead of starting a task that only finds this out.
        let backend = self.job_backend(jid);
        if !self.serving_enabled() {
            return unserved(SERVING_OFF_SET_ASIDE, super::UNSERVED_SERVING_OFF);
        }
        if self.claims_held_now(backend).is_some() {
            return unserved(SERVING_OFF_SET_ASIDE, super::UNSERVED_HELD);
        }
        // An SP1 job on a host whose SP1 execute worker did not pass its checks: not served now.
        if backend == zkminer_prover_protocol::BACKEND_SP1
            && lock(&self.sp1_execute_build).is_none()
        {
            if self.notice(jid, "no-sp1-execute") {
                tracing::info!(
                    "witness job {}: an sp1.groth16.v1 job, and this host has no SP1 execute worker — not simulated",
                    short(jid)
                );
            }
            return unserved(UNSERVED_SET_ASIDE, super::UNSERVED_NO_SP1_EXECUTE);
        }
        if shutting_down() {
            return Route::Witness;
        }
        if !claim_predicate_jobs {
            if self.notice(jid, "predicate") {
                tracing::info!(
                    "witness job {}: witness jobs are journal-bound, and claim_predicate_jobs is off — \
                     not simulated",
                    short(jid)
                );
            }
            return unserved(UNSERVED_SET_ASIDE, super::UNSERVED_PREDICATE);
        }
        // A job waiting for collateral room keeps it while a deferral holds it back (no card, the
        // signer): the brain renews it every tick while this host still means to claim the job
        // (`keeps_room`; `MAX_RESERVATION_HOLD` bounds it; a judgement of the job takes it back), and
        // a look at it here renews it too.
        run::collateral::renew(jid);
        let now = now_unix();
        if let Some(until) = lock(&self.verdict_until)
            .get(&jid)
            .copied()
            .filter(|t| *t > now)
        {
            // A deferral for want of a card, which has freed since, holds it back no longer.
            if !lock(&self.woken).contains(&jid) {
                // A verdict that lasts (final, until the host changes, until the job is
                // terminal) declines it; a shorter one is a retry still to come.
                let why = if until == VERDICT_UNTIL_TERMINAL
                    || lock(&self.verdict_lasting).contains(&jid)
                {
                    super::UNSERVED_DECLINED
                } else {
                    super::UNSERVED_RETRY
                };
                return unserved(verdict_set_aside(until, now), why);
            }
        }
        // A claim of ours may be pending or held (a journal entry, or a pin): recovery's, never
        // simulated again (§15.2 single flight: a pinned job is never re-simulated).
        if run::journal_has(&self.journal, jid) || self.is_witness_lock(jid) {
            return Route::Witness;
        }
        if let Some(n) = self.caller_post_lock_failures(job.info.caller) {
            if n >= POST_LOCK_CALLER_LIMIT {
                if self.notice(jid, "post-lock") {
                    tracing::warn!(
                        "witness job {}: caller {} has {n} post-lock witness failure(s) in the last {} days — \
                         not admitted",
                        short(jid),
                        job.info.caller,
                        POST_LOCK_TALLY_TTL_SECS / 86_400
                    );
                }
                return unserved(UNSERVED_SET_ASIDE, super::UNSERVED_POST_LOCK);
            }
        }
        // An expired rate is decided here, as serving off is: a task started for the job would only
        // find it out and page, on every pass (looked at again a minute later).
        if self.rate_expired() {
            return unserved(SERVING_OFF_SET_ASIDE, super::UNSERVED_RATE_EXPIRED);
        }
        // The broker judges a node at the chain's head against this host's clock, within its
        // `head_fresh_secs`; the claim gate allowed 300 s of skew, so with the clock behind by more
        // than the first a lagging node read fresh, its "lacks the block" was final and the caller
        // blamed. One rule: the claim gate's own reading of the skew, at the broker's tolerance.
        let fresh = lock(&self.serving).as_ref().map(|s| s.head_fresh);
        if let Some(why) = fresh.and_then(|f| {
            freshness_skew_refusal(zkminer_chain::client::chain_clock_skew_secs(), f.as_secs())
        }) {
            if rate_page_due(&self.skew_paged_at, now) {
                tracing::warn!(
                    "PAGE: CLOCK-SKEW — {why}; witness jobs are not simulated until they agree"
                );
            }
            return unserved(SERVING_OFF_SET_ASIDE, super::UNSERVED_CLOCK_SKEW);
        }
        // Not now, and not the job's doing: the brain has not said what its cards are doing yet, or
        // the host's prove-worker builds are not all known yet. A busy card does not hold the
        // simulation back: it runs on the CPU, and only the claim waits for a card ([`take_card`]).
        let sp1 = backend == zkminer_prover_protocol::BACKEND_SP1;
        if lock(&self.cards).is_none() {
            return Route::Witness;
        }
        if self.worker_builds(sp1).is_none() {
            // Not "not yet" but "not here" when no prove slot of its backend could still name a
            // build (none on this host, or every one declined at its handshake): set aside, and
            // said, as a job this host does not serve is. Kept every pass instead, it held a
            // price slot of the brain's cut for good, with nothing logged.
            if self.no_prove_slot(sp1) {
                if self.notice(jid, "no-prove-worker") {
                    tracing::info!(
                        "witness job {}: no {} prove worker here can prove it (none, or every one \
                         declined at its start) — not simulated; looked at again in {} s",
                        short(jid),
                        if sp1 { "SP1" } else { "risc0" },
                        UNSERVED_SET_ASIDE.as_secs()
                    );
                }
                return unserved(UNSERVED_SET_ASIDE, super::UNSERVED_NO_PROVE_WORKER);
            }
            return Route::Witness;
        }
        let token = AbortToken::new();
        {
            let mut t = lock(&self.tasks);
            if t.contains_key(&jid) {
                return Route::Witness;
            }
            t.insert(jid, Task::new(token.clone(), Phase::Simulating));
        }
        let (rt, job) = (self.clone(), job.clone());
        tokio::spawn(async move {
            let _entry = TaskEntry {
                rt: rt.clone(),
                job_id: jid,
            };
            let locked = rt.simulate_and_lock(&job, descriptor_hash, &token).await;
            match locked {
                Some(l) => rt.run_locked(l).await,
                // Not locked: whatever the gate reserved for the proof goes.
                None => run::segment_disk::release(jid),
            }
        });
        Route::Witness
    }

    /// Fires a running simulation's abort token (the governance watcher's events).
    fn abort_simulation(&self, jid: B256, reason: AbortReason) {
        if let Some(t) = lock(&self.tasks).get(&jid) {
            if t.phase.abortable() && t.token.abort(reason) {
                tracing::info!(
                    "witness job {}: simulation aborted ({reason:?})",
                    short(jid)
                );
            }
        }
    }

    async fn abort_loop(self: Arc<Self>) {
        use tokio::sync::broadcast::error::RecvError;
        let mut rx = self.gov.subscribe_aborts();
        loop {
            match rx.recv().await {
                Ok(a) => self.abort_simulation(a.job_id, host_abort(a.reason)),
                Err(RecvError::Lagged(_)) => {
                    let running: Vec<B256> = lock(&self.tasks).keys().copied().collect();
                    for jid in running {
                        if let Some(r) = self.gov.abort_reason(jid) {
                            self.abort_simulation(jid, host_abort(r));
                        }
                    }
                }
                Err(RecvError::Closed) => return,
            }
        }
    }

    // ── simulation ────────────────────────────────────────────────────────────

    /// The host's po2 set now: every enabled risc0 card's job size.
    async fn host_po2s(&self) -> Vec<u8> {
        run::risc0_job_sizes(&run::current_risc0_cards(&self.state, true).await)
    }

    /// How witness proofs on this host are planned (§5.2 step 7): every enabled risc0 card that may
    /// prove one, each with its rate (its benchmark row at its size, else the floor for its kind: a
    /// card with no row is never left out) and its fixed allowance (its measured Groth16 wrap, else
    /// the allowance for its kind; a CPU slot's wrap is minutes), with the operator's
    /// `deadline_safety_margin`. A job is sized on the cards it fits ([`WitnessPlan::for_job`]).
    /// `po2s` (the host's sizes) only seed the floor when no card is enabled. `held`: for a lock
    /// held already, on the cards it proves on (risc0 switched off included, the cards the operator
    /// switched off left out, as its proof runs), not on those a new claim may take. A new claim is
    /// planned on the cards not quarantined for witness proofs (§16): one sized on a quarantined
    /// card, the only one fast enough, was claimed and then released, its proof refused there.
    async fn prove_plan(&self, po2s: &[u8], held: bool) -> WitnessPlan {
        let cards = if held {
            let disabled = run::operator_disabled_slots(&self.state).await;
            let mut cards = run::current_risc0_cards(&self.state, false).await;
            cards.retain(|c| !disabled.contains(&c.slot));
            cards
        } else {
            let cards = run::current_risc0_cards(&self.state, true).await;
            let slots: Vec<String> = cards.iter().map(|c| c.slot.clone()).collect();
            let quarantined = self.quarantined(&slots).await;
            claim_cards(cards, |c| c.slot.as_str(), &quarantined)
        };
        let vram: std::collections::HashMap<String, Option<u64>> =
            zkminer_prover::engine::worker_pool()
                .map(|p| {
                    p.risc0_slots()
                        .into_iter()
                        .map(|(slot, _, vram)| (slot, vram))
                        .collect()
                })
                .unwrap_or_default();
        let st = self.state.read().await;
        let margin = st.runtime_settings.deadline_safety_margin;
        let margin = if margin.is_finite() && margin >= 1.0 {
            margin
        } else {
            1.0
        };
        let suite = st
            .benchmark_results
            .as_ref()
            .filter(|s| !run::is_synthetic_suite(s));
        let cards = cards
            .iter()
            .map(|c| {
                let row = suite.and_then(|s| {
                    s.device_benchmarks.iter().find(|d| {
                        d.device_id == c.device
                            && d.prover_backend == zkminer_prover_protocol::BACKEND_RISC0
                    })
                });
                let cpu = c.device == "cpu";
                // Priced down above the largest size the card's VRAM holds, as admission prices it.
                let fit = zkminer_prover::benchmark::risc0_largest_fitting_po2(
                    vram.get(&c.slot).copied().flatten(),
                    c.slot.split(':').nth(1).unwrap_or(""),
                );
                let measured = row
                    .map(|r| zkminer_prover::benchmark::risc0_job_throughput(r, c.po2, fit))
                    .filter(|t| t.is_finite() && *t > 0.0);
                let cps = measured.unwrap_or_else(|| {
                    if cpu {
                        RISC0_CPU_CONSERVATIVE_CPS
                    } else {
                        run::risc0_conservative_cps(&[c.po2])
                    }
                });
                let fixed_secs = fixed_allowance_secs(row.and_then(|r| r.wrap_secs()), cpu);
                CardPlan {
                    device: c.device.clone(),
                    cps,
                    fixed_secs,
                }
            })
            .collect();
        WitnessPlan {
            cards,
            margin,
            floor: ProvePlan {
                cps: run::risc0_conservative_cps(po2s),
                fixed_secs: fixed_allowance_secs(None, false),
                margin,
            },
        }
    }

    /// The build of every risc0 prove worker that may prove a witness bundle here (§15.1): each prove
    /// slot's, as its worker named it at its last handshake, published at spawn and read without
    /// waiting on a busy slot. A slot whose worker has never started has no build to record (it
    /// cannot prove; if it starts with another build, revalidation at the lock sees it). `None` when
    /// no slot's build is known yet: nothing is recorded or compared against a placeholder. `sp1`:
    /// the SP1 prove workers', for an SP1 job ([`sp1_build_id`]).
    fn prove_worker_builds(&self, sp1: bool) -> Option<Vec<String>> {
        let pool = zkminer_prover::engine::worker_pool()?;
        let (backend, name): (_, fn(&str, &str) -> String) = if sp1 {
            (zkminer_prover_protocol::BACKEND_SP1, sp1_build_id)
        } else {
            (zkminer_prover_protocol::BACKEND_RISC0, risc0_build_id)
        };
        let mut builds: Vec<String> = pool
            .worker_builds(backend)
            .into_iter()
            .filter_map(|(_slot, build)| build.map(|(sdk, worker)| name(&sdk, &worker)))
            .collect();
        builds.sort();
        builds.dedup();
        (!builds.is_empty()).then_some(builds)
    }

    /// Whether this host has no prove slot of the backend `sp1` that could still name a build: none
    /// at all, or every one declined at its handshake (a slot whose handshake is pending still may).
    /// Not without a worker pool (nothing is known yet).
    fn no_prove_slot(&self, sp1: bool) -> bool {
        let backend = if sp1 {
            zkminer_prover_protocol::BACKEND_SP1
        } else {
            zkminer_prover_protocol::BACKEND_RISC0
        };
        zkminer_prover::engine::worker_pool().is_some_and(|p| p.worker_builds(backend).is_empty())
    }

    /// [`Self::prove_worker_builds`] and the execute worker's build (its handshake's; its journals are
    /// the bundle's): what revalidation compares a bundle with (§15.2). `sp1`: the SP1 workers'.
    fn worker_builds(&self, sp1: bool) -> Option<Vec<String>> {
        let mut builds = self.prove_worker_builds(sp1)?;
        builds.extend(if sp1 {
            lock(&self.sp1_execute_build).clone()
        } else {
            lock(&self.execute_build).clone()
        });
        builds.sort();
        builds.dedup();
        Some(builds)
    }

    /// The host as it is now, for revalidation; `None` while a worker build is unknown. `sp1`: as
    /// an SP1 bundle is held to it (`po2s` is then `[SP1_PO2]`, the SP1 workers' builds).
    fn host_profile(&self, po2s: &[u8], sp1: bool) -> Option<HostProfile> {
        Some(HostProfile {
            po2s: po2s.iter().map(|p| u32::from(*p)).collect(),
            sys_rand_rule: sys_rand_rule(),
            keccak_po2: u32::from(self.keccak_po2),
            worker_builds: self.worker_builds(sp1)?,
        })
    }

    /// The po2s a job of the backend `sp1` says is executed at: the risc0 cards' sizes, or SP1's one
    /// pseudo-po2 ([`SP1_PO2`]).
    async fn job_po2s(&self, sp1: bool) -> Vec<u8> {
        if sp1 {
            vec![SP1_PO2]
        } else {
            self.host_po2s().await
        }
    }

    /// [`Self::prove_plan`] for the job's backend: the risc0 cards at `po2s`, or the SP1 cards
    /// ([`Self::sp1_prove_plan`]), as a new claim may take them.
    async fn plan_for(&self, sp1: bool, po2s: &[u8]) -> WitnessPlan {
        if sp1 {
            self.sp1_prove_plan(false).await
        } else {
            self.prove_plan(po2s, false).await
        }
    }

    /// [`Self::plan_for`] for a lock held already: on the cards its proof runs on (its backend
    /// switched off included), so it keeps the estimates and the card priority its claim was
    /// admitted on.
    async fn plan_for_held(&self, sp1: bool, po2s: &[u8]) -> WitnessPlan {
        if sp1 {
            self.sp1_prove_plan(true).await
        } else {
            self.prove_plan(po2s, true).await
        }
    }

    /// The SP1 prove slots that may prove a witness job now: every SP1 prove slot that has not
    /// declined, less the ones the operator switched off; none at all while SP1 is switched off and
    /// `for_claims` (a held lock keeps proving, as the dispatcher always lets it).
    async fn sp1_slots(&self, for_claims: bool) -> Vec<String> {
        let Some(pool) = zkminer_prover::engine::worker_pool() else {
            return Vec::new();
        };
        let st = self.state.read().await;
        let rs = &st.runtime_settings;
        if for_claims
            && rs
                .disabled_backends
                .contains(zkminer_prover_protocol::BACKEND_SP1)
        {
            return Vec::new();
        }
        let disabled = pool.slots_disabled_by(&rs.disabled_devices, &rs.disabled_device_backends);
        pool.worker_builds(zkminer_prover_protocol::BACKEND_SP1)
            .into_iter()
            .map(|(slot, _)| slot)
            .filter(|slot| !for_claims || !disabled.contains(slot))
            .collect()
    }

    /// The cards (slots) a new witness claim of the backend `sp1` may be proven on: the enabled
    /// risc0 cards, or the enabled SP1 slots, each with a prove worker that is up or may start
    /// again (the inline claim gate's rule, `is_backend_healthy`, here by slot: not one that
    /// declined or whose worker failed until it was retired). Counted, a claim was taken onto a
    /// card no worker would prove it on.
    async fn claim_slots(&self, sp1: bool) -> Vec<String> {
        let slots: Vec<String> = if sp1 {
            self.sp1_slots(true).await
        } else {
            run::current_risc0_cards(&self.state, true)
                .await
                .into_iter()
                .map(|c| c.slot)
                .collect()
        };
        match zkminer_prover::engine::worker_pool() {
            Some(pool) => slots
                .into_iter()
                .filter(|s| pool.is_backend_healthy(s))
                .collect(),
            None => slots,
        }
    }

    /// Those of `fits` (benchmark device ids, each with the proof's estimate there) whose card has
    /// room for the proof now, on a reading taken now (`card_short_now`, shared for a few seconds:
    /// memory another program holds; ours moves), a risc0 card at the one size the lock proves at
    /// there (`witness_card_sizes` of the bundle's halted po2s, `executed`): a witness proof, unlike
    /// an inline one, is never stepped down a size. A risc0 card with no such size has no room.
    /// Read fresh rather than from a mark, which outlives the other program by minutes. A card that
    /// cannot be read keeps its place.
    async fn fits_with_room(
        &self,
        sp1: bool,
        slots: &[String],
        fits: Vec<(String, u64)>,
        executed: &[u32],
    ) -> Vec<(String, u64)> {
        let Some(pool) = zkminer_prover::engine::worker_pool() else {
            return fits;
        };
        // Each slot with its card, the size to read it at (risc0) and whether the lock can be
        // proven there at all.
        let cards: Vec<(String, String, Option<u8>, bool)> = if sp1 {
            slots
                .iter()
                .map(|s| {
                    (
                        s.clone(),
                        zkminer_prover::dispatcher::WorkerPool::benchmark_device_id(s),
                        None,
                        true,
                    )
                })
                .collect()
        } else {
            let all: Vec<(String, String, u8)> = run::current_risc0_cards(&self.state, true)
                .await
                .into_iter()
                .filter(|c| slots.contains(&c.slot))
                .map(|c| (c.slot, c.device, c.po2))
                .collect();
            witness_card_sizes(&all, executed)
                .into_iter()
                .map(|(slot, device, size)| (slot, device, size, size.is_some()))
                .collect()
        };
        let all = fits.clone();
        blocking(move || {
            fits.into_iter()
                .filter(|(device, _)| {
                    let on_card: Vec<_> = cards.iter().filter(|(_, d, _, _)| d == device).collect();
                    on_card.is_empty()
                        || on_card.iter().any(|(slot, _, size, provable)| {
                            *provable && !pool.card_short_now(slot, *size)
                        })
                })
                .collect()
        })
        .await
        .unwrap_or(all)
    }

    /// The cards (benchmark device ids) of `slots`, the claim slots of the backend `sp1`.
    async fn claim_devices(&self, sp1: bool, slots: &[String]) -> Vec<String> {
        if sp1 {
            slots
                .iter()
                .map(|s| zkminer_prover::dispatcher::WorkerPool::benchmark_device_id(s))
                .collect()
        } else {
            run::current_risc0_cards(&self.state, true)
                .await
                .into_iter()
                .filter(|c| slots.contains(&c.slot))
                .map(|c| c.device)
                .collect()
        }
    }

    /// How SP1 witness proofs are planned, as the inline path sizes an SP1 job: each SP1 card's
    /// benchmarked rate (in the proving-cost units its jobs are measured in) scaled by the shard-size
    /// cap it runs under since (`sp1_rate_factor`), else the conservative floor; its fixed allowance
    /// (its measured Groth16 wrap with headroom, else the 120 s an SP1 proof is allowed, a CPU
    /// slot's minutes); the operator's `deadline_safety_margin`. The Groth16 wrap's host memory
    /// (some 28 GB beside the resident `sp1-gpu-server`) is the dispatcher's charge at the claim
    /// gate (`sp1_proof_charge`) and at the proof. `held`: as [`Self::prove_plan`]'s (a new claim
    /// is planned on the slots not quarantined).
    async fn sp1_prove_plan(&self, held: bool) -> WitnessPlan {
        let slots = if held {
            let disabled = run::operator_disabled_slots(&self.state).await;
            let mut slots = self.sp1_slots(false).await;
            slots.retain(|s| !disabled.contains(s));
            slots
        } else {
            let slots = self.sp1_slots(true).await;
            let quarantined = self.quarantined(&slots).await;
            claim_cards(slots, |s| s.as_str(), &quarantined)
        };
        let pool = zkminer_prover::engine::worker_pool();
        let st = self.state.read().await;
        let margin = st.runtime_settings.deadline_safety_margin;
        let margin = if margin.is_finite() && margin >= 1.0 {
            margin
        } else {
            1.0
        };
        let suite = st
            .benchmark_results
            .as_ref()
            .filter(|s| !run::is_synthetic_suite(s));
        let benchmarked = suite.and_then(|s| run::benchmark_unix_secs(&s.timestamp));
        let mut cards: Vec<CardPlan> = Vec::new();
        for slot in slots {
            let device = zkminer_prover::dispatcher::WorkerPool::benchmark_device_id(&slot);
            if cards.iter().any(|c| c.device == device) {
                continue;
            }
            let row = suite.and_then(|s| {
                s.device_benchmarks.iter().find(|d| {
                    d.device_id == device
                        && d.prover_backend == zkminer_prover_protocol::BACKEND_SP1
                })
            });
            let cpu = device == "cpu";
            let measured = row
                .map(|r| {
                    r.throughput
                        * pool.map_or(1.0, |p| p.sp1_rate_factor(&r.pci_bus_id, benchmarked))
                })
                .filter(|t| t.is_finite() && *t > 0.0);
            let cps = measured.unwrap_or(if cpu {
                RISC0_CPU_CONSERVATIVE_CPS
            } else {
                run::CONSERVATIVE_SIZING_CPS
            });
            cards.push(CardPlan {
                device,
                cps,
                fixed_secs: fixed_allowance_secs(row.and_then(|r| r.wrap_secs()), cpu),
            });
        }
        WitnessPlan {
            cards,
            margin,
            floor: ProvePlan {
                cps: run::CONSERVATIVE_SIZING_CPS,
                fixed_secs: run::fixed_proving_allowance_secs(zkminer_prover_protocol::BACKEND_SP1),
                margin,
            },
        }
    }

    /// An ELF's program id under a proof system: for the risc0 ids (Groth16, Keccak STARK, hybrid:
    /// one image id), risc0's, derived on a risc0 measure worker (cached by the ELF's keccak),
    /// waiting up to [`IMAGE_ID_TIMEOUT`] for one to be free; for `sp1.groth16.v1` its vkey hash
    /// only as [`Self::derive_sp1_vkey`] derived it (cached by the ELF's keccak): this never starts
    /// an SP1 `setup` (minutes of a measure worker) outside that derivation's budget, whoever's
    /// bytes it is handed (the store's twin check, a re-read); `None` for any other system. `None`
    /// also without a measure pool (deriving on a prove worker could cost it a proof), when none
    /// came free in time, or for an SP1 ELF not derived: that is counted in
    /// `image_id_unavailable`, so a caller can tell "could not derive now" from "not this program
    /// id". A held lock's reads need no derivation (its bundle records the ELF's digest).
    fn program_id_fn(&self) -> ProgramIdFn {
        let cache = self.program_ids.clone();
        let unavailable = self.image_id_unavailable.clone();
        Arc::new(move |proof_system_id: B256, elf: &[u8]| {
            let backend = if is_sp1_proof_system(proof_system_id) {
                zkminer_prover_protocol::BACKEND_SP1
            } else {
                zkminer_chain::auction::ProofSystem::from_id(proof_system_id)
                    .map(|p| p.backend())
                    .filter(|b| *b == zkminer_prover_protocol::BACKEND_RISC0)?
            };
            let hash = keccak256(elf);
            if let Some(id) = lock(&cache).get(backend, &hash) {
                return Some(id);
            }
            let give_up = || {
                unavailable.fetch_add(1, Ordering::SeqCst);
                None
            };
            if backend == zkminer_prover_protocol::BACKEND_SP1 {
                return give_up();
            }
            let Some(pool) = zkminer_prover::engine::worker_pool() else {
                return give_up();
            };
            if pool
                .measure_worker_count(backend)
                .filter(|n| *n > 0)
                .is_none()
            {
                return give_up();
            }
            let deadline = Instant::now() + IMAGE_ID_TIMEOUT;
            let id = loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match pool.derive_program_id(backend, elf, Some(left.max(Duration::from_secs(5)))) {
                    Ok(d) => break B256::from(d.program_id),
                    Err(e) => {
                        let busy = e
                            .downcast_ref::<zkminer_prover_protocol::types::MeasureSlotsBusy>()
                            .is_some()
                            || e.downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>(
                            )
                            .is_some_and(|h| !h.attempted)
                            || e.downcast_ref::<zkminer_prover_protocol::types::MeasureWorkerGone>(
                            )
                            .is_some();
                        if busy && Instant::now() + IMAGE_ID_RETRY < deadline {
                            std::thread::sleep(IMAGE_ID_RETRY);
                            continue;
                        }
                        tracing::warn!(
                            "witness: deriving an ELF's {backend} program id failed: {e:#}"
                        );
                        // The worker refused the bytes: not an ELF it knows (a verdict on them).
                        if e.downcast_ref::<zkminer_prover_protocol::types::ProgramIdRefused>()
                            .is_some()
                        {
                            return None;
                        }
                        return give_up();
                    }
                }
            };
            lock(&cache).insert(backend, hash, id);
            Some(id)
        })
    }

    /// The vkey of a job's SP1 ELF before its builder runs (owner decision 5), as `program_id_fn`
    /// derives it, but bounded for a requester's ELF: cached by the ELF's keccak; else derived only
    /// as `Sp1VkeyBudget` admits it (one at a time, a budget per caller, an ELF that failed twice is
    /// the ELF's verdict), on an SP1 measure worker where it is preemptible by a claimed proof, and
    /// given up between tries once `token` fires or the miner stops. Each try gets the whole
    /// [`SP1_VKEY_TIMEOUT`] (a later try is not left the remains of a first one preempted, or of a
    /// wait for a worker), so a wall-clock timeout is one the ELF ran into; the bound limits only
    /// how long tries are started.
    async fn derive_sp1_vkey(
        &self,
        caller: Address,
        elf: Vec<u8>,
        token: &AbortToken,
    ) -> Result<B256, (SkipReason, String)> {
        use zkminer_prover_protocol::types as t;
        let backend = zkminer_prover_protocol::BACKEND_SP1;
        let hash = keccak256(&elf);
        if let Some(id) = lock(&self.program_ids).get(backend, &hash) {
            return Ok(id);
        }
        fn busy(why: &str) -> (SkipReason, String) {
            (SkipReason::HostBusy, why.to_string())
        }
        let pool = zkminer_prover::engine::worker_pool()
            .filter(|p| p.measure_worker_count(backend).is_some_and(|n| n > 0))
            .ok_or_else(|| busy("no SP1 measure worker derives the ELF's vkey"))?;
        lock(&self.sp1_vkeys).admit(caller, hash, Instant::now())?;
        // One SP1 set-up at a time, the inline path's included: two at once held both SP1 measure
        // workers, for up to their bound each.
        let Some(slot) = super::super::sp1_bind::take_set_up_slot(hash) else {
            lock(&self.sp1_vkeys).finish(caller, hash, Sp1VkeyEnd::NotRun, Instant::now());
            return Err(busy("another SP1 program is being set up"));
        };
        // Everything after the admission runs on the blocking thread, its end recorded there: a
        // pipeline that drops this future (an abort) leaves a derivation running, which must keep
        // its place until it is over.
        let (budget, cache, token) = (
            self.sp1_vkeys.clone(),
            self.program_ids.clone(),
            token.clone(),
        );
        blocking(move || {
            let _slot = slot;
            let _ = zkminer_prover::dispatcher::take_measure_cost();
            let end = |e: Sp1VkeyEnd| lock(&budget).finish(caller, hash, e, Instant::now());
            let deadline = Instant::now() + SP1_VKEY_TIMEOUT;
            // Whether the machine slept while it derived: a worker's watchdog counts a sleep on
            // Windows, and fired at the wake.
            let stretch = zkminer_prover::slept::Stretch::now();
            let e = loop {
                if token.is_aborted() || shutting_down() {
                    end(Sp1VkeyEnd::NotRun);
                    return Err(busy(
                        "the SP1 vkey derivation was given up (the job was aborted, or the miner is stopping)",
                    ));
                }
                match pool.derive_program_id(backend, &elf, Some(SP1_VKEY_TIMEOUT)) {
                    Ok(d) => {
                        end(Sp1VkeyEnd::Answered);
                        let id = B256::from(d.program_id);
                        lock(&cache).insert(backend, hash, id);
                        return Ok(id);
                    }
                    Err(e) => {
                        let wait = e.downcast_ref::<t::MeasureSlotsBusy>().is_some()
                            || e.downcast_ref::<t::MeasurePreempted>().is_some()
                            || e.downcast_ref::<t::HostMemoryShortage>().is_some_and(|h| !h.attempted)
                            || e.downcast_ref::<t::MeasureWorkerGone>().is_some();
                        if wait && Instant::now() + IMAGE_ID_RETRY < deadline {
                            std::thread::sleep(IMAGE_ID_RETRY);
                            continue;
                        }
                        break e;
                    }
                }
            };
            tracing::warn!("witness: deriving an SP1 ELF's vkey failed: {e:#}");
            // As the inline path counts it (`sp1_bind::failed_derivation`): a wall clock, a death,
            // or any other answer from a worker the ELF was sent to counts against the ELF (twice
            // and it is the ELF's verdict) and its caller; what never reached a worker does not.
            // Nor does an end this host caused: the machine slept through the watchdog, the host's
            // memory ran short, or the host stopped the worker. Counted, two of them made every job
            // of the ELF a final, caller-blamed refusal for 8 days.
            let reached = zkminer_prover::dispatcher::take_measure_cost().workers_used > 0;
            use super::super::sp1_bind::{failed_derivation, Derived};
            let ended_by_host = stretch.slept()
                || e.downcast_ref::<t::HostMemoryShortage>().is_some()
                || e.downcast_ref::<t::ShortageOutsideTheJob>().is_some()
                || e.downcast_ref::<zkminer_prover::dispatcher::WorkerRecycled>()
                    .is_some();
            match failed_derivation(&e, reached, shutting_down()) {
                Derived::Refused => {
                    end(Sp1VkeyEnd::Answered);
                    return Err((
                        SkipReason::ElfImageIdMismatch,
                        "the ELF is not one SP1 derives a vkey for".to_string(),
                    ));
                }
                Derived::Failed if sp1_vkey_failed(true, ended_by_host) => end(Sp1VkeyEnd::Failed),
                Derived::Failed => {
                    tracing::warn!(
                        "witness: an SP1 ELF's vkey derivation was ended by this host (a sleep of the \
                         machine, its memory, or a worker it stopped): not counted against the ELF"
                    );
                    end(Sp1VkeyEnd::NotRun)
                }
                _ => end(Sp1VkeyEnd::NotRun),
            }
            Err(busy("the ELF's SP1 vkey could not be derived now"))
        })
        .await
        .map_err(|e| (SkipReason::HostInternal, format!("{e:#}")))?
    }

    #[allow(clippy::too_many_arguments)]
    fn host_context(
        &self,
        serving: &Serving,
        store: &Arc<Store>,
        po2s: Vec<u8>,
        plan: &WitnessPlan,
        worker_builds: Vec<String>,
        execute_build: String,
        sp1_execute: Option<Sp1Execute>,
    ) -> HostContext {
        let w = &self.witness;
        HostContext {
            spawner: serving.spawner.clone(),
            broker: serving.broker_client.clone(),
            store: store.clone(),
            cgroup_root: serving.cgroup_root.clone(),
            builder_binary: serving.builder_binary.clone(),
            execute_binary: serving.execute_binary.clone(),
            host_maxima: zkminer_witness_host::pipeline::host_maxima(
                w,
                w.max_guest_cycles
                    .unwrap_or_else(|| plan.max_guest_cycles(self.proving_timeout().as_secs())),
            ),
            po2s,
            // Any of its cards may prove the job: over the cap at one is a skip.
            cycle_judging: CycleJudging::EveryPo2,
            keccak_po2: self.keccak_po2,
            worker_builds,
            execute_build,
            execute_memory_bytes: w.execute_memory_bytes,
            execute_timeout: EXECUTE_TIMEOUT,
            max_artifact_bytes: MAX_ARTIFACT_BYTES,
            program_id_fn: self.program_id_fn(),
            eviction_value: eviction_by_age(),
            sp1_execute,
        }
    }

    /// A verdict for `jid` that holds now, read from the store when the in-memory cache has none.
    async fn verdict_holds(&self, store: &Arc<Store>, jid: B256) -> bool {
        // Woken by a freed card: its deferral is passed over, this once.
        if lock(&self.woken).remove(&jid) {
            return false;
        }
        let now = now_unix();
        if lock(&self.verdict_until)
            .get(&jid)
            .is_some_and(|t| *t > now)
        {
            return true;
        }
        let s = store.clone();
        match blocking(move || s.verdict(jid)).await {
            Ok(Ok(Some(v))) if v.expires_at > now => {
                lock(&self.verdict_until).insert(jid, v.expires_at);
                note_lasting(
                    &self.verdict_lasting,
                    jid,
                    verdict_lasts(v.reason, v.expires_at, false),
                );
                tracing::debug!(
                    "witness job {}: verdict {:?} holds until {}",
                    short(jid),
                    v.reason,
                    v.expires_at
                );
                true
            }
            _ => false,
        }
    }

    /// Persists a skip verdict under its retry class (§15.2, §16) and counts a final one against the
    /// caller when the reason blames the caller.
    async fn record_verdict(&self, jid: B256, caller: Address, reason: SkipReason, detail: &str) {
        // A job judged otherwise no longer waits for room: its reservation goes. One held back by
        // this host for the moment (no card free, the signer busy) keeps it: dropping it there gave
        // the room away just as the locks in it had settled. It is looked at again in
        // CAP_WAIT_RETRY_SECS, as a job waiting for room is; meanwhile the brain renews it every
        // tick while the job is open and served (`keeps_room`).
        if !keeps_reservation(reason) {
            run::collateral::unreserve(jid);
        }
        let retry = (keeps_reservation(reason) && run::collateral::is_reserved(jid))
            .then_some(CAP_WAIT_RETRY_SECS);
        self.record_verdict_with(jid, caller, reason, detail, retry)
            .await;
    }

    /// `jid` passed every gate but the collateral room its claim needs, which locks held here take:
    /// it reserves that room (`run::collateral::reserve`), so the inline claims deciding meanwhile
    /// leave it free as those locks settle, and is looked at again in [`CAP_WAIT_RETRY_SECS`].
    async fn wait_for_room(&self, jid: B256, caller: Address, wait: CapWait, step: &str) {
        if run::collateral::reserve(jid, wait.exposure, wait.caps) {
            let detail = format!(
                "{step}: {}; its room is reserved until they settle",
                wait.why
            );
            self.record_verdict_with(
                jid,
                caller,
                SkipReason::NotAdmitted,
                &detail,
                Some(CAP_WAIT_RETRY_SECS),
            )
            .await;
        } else {
            // Its submitter held room for as long as it may, or another job holds the room it would
            // keep: it waits as any job does.
            let detail = format!("{step}: {}; no room reserved for it (one waiting job per submitter, one for a program's or the stake's room, at most 30 minutes at a stretch)", wait.why);
            self.record_verdict_with(jid, caller, SkipReason::NotAdmitted, &detail, None)
                .await;
        }
    }

    /// A refusal before the claim for a condition that passes on its own
    /// ([`super::policy::passes_on_its_own`]): the job is set aside for
    /// [`super::policy::PASSING_SET_ASIDE_SECS`], with no attempt counted and never final; others
    /// are verdicts ([`Self::record_verdict`]).
    async fn record_gate_refusal(
        &self,
        jid: B256,
        caller: Address,
        reason: SkipReason,
        detail: &str,
    ) {
        if !super::policy::passes_on_its_own(reason) {
            return self.record_verdict(jid, caller, reason, detail).await;
        }
        if !keeps_reservation(reason) {
            run::collateral::unreserve(jid);
        }
        self.record_verdict_planned(jid, caller, reason, detail, None, true)
            .await;
    }

    /// [`Self::record_verdict`], with the retry after `ttl_secs` instead of its plan's when given.
    async fn record_verdict_with(
        &self,
        jid: B256,
        caller: Address,
        reason: SkipReason,
        detail: &str,
        ttl_secs: Option<u64>,
    ) {
        self.record_verdict_planned(jid, caller, reason, detail, ttl_secs, false)
            .await;
    }

    /// [`Self::record_verdict_with`]; `passing`: as [`Self::record_gate_refusal`] records it.
    async fn record_verdict_planned(
        &self,
        jid: B256,
        caller: Address,
        reason: SkipReason,
        detail: &str,
        ttl_secs: Option<u64>,
        passing: bool,
    ) {
        // Only a deferral waits for a card; a judgement of the job is not woken by one.
        if reason != SkipReason::NotAdmitted {
            lock(&self.card_waits).remove(&jid);
            lock(&self.woken).remove(&jid);
        }
        let store = self.store();
        let last = match &store {
            Some(s) => {
                let s = s.clone();
                blocking(move || s.verdict(jid))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .flatten()
            }
            None => None,
        };
        let (carry, mut plan) = if passing {
            super::policy::passing_plan(last.as_ref())
        } else {
            let carry = super::policy::carry(last.as_ref(), reason);
            (
                carry,
                super::policy::plan_with(reason, carry, rand::random::<f64>()),
            )
        };
        if let Some(t) = ttl_secs.filter(|_| !plan.final_verdict) {
            plan.ttl_secs = t;
        }
        // A final verdict ends the wait for room, whatever its reason.
        if plan.final_verdict {
            run::collateral::unreserve(jid);
        }
        let now = now_unix();
        let expires_at = verdict_expires_at(reason, plan.ttl_secs, now);
        {
            let mut v = lock(&self.verdict_until);
            if v.len() >= PER_JOB_CAP {
                v.retain(|_, t| *t > now);
            }
            v.insert(jid, expires_at);
        }
        note_lasting(
            &self.verdict_lasting,
            jid,
            verdict_lasts(reason, expires_at, plan.final_verdict),
        );
        if let Some(s) = store {
            let rec = VerdictRecord {
                job_id: jid,
                reason,
                attempts: plan.attempts,
                recorded_at: now,
                expires_at,
                wasmtime_version: None,
                count_of: carry.count_of,
                simulation_failures: carry.simulation_failures,
                backoff_verdicts: carry.backoff_verdicts,
            };
            match blocking(move || s.put_verdict(&rec)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!("witness job {}: verdict not persisted: {e}", short(jid))
                }
                Err(e) => {
                    tracing::warn!("witness job {}: verdict not persisted: {e:#}", short(jid))
                }
            }
        }
        // A final verdict the job's failed simulations of several reasons forced (not this reason's
        // own budget) blames no caller: a stale node can be behind every one of them. Finality does
        // not depend on the jitter.
        let forced = plan.final_verdict && !verdict_plan(reason, carry.prior, 0.0).final_verdict;
        let blamed = if forced {
            None
        } else {
            lock(&self.blame).note_verdict(caller, reason, &plan)
        };
        tracing::info!(
            "witness job {}: skipped — {reason:?} (attempt {}, {}){}: {}",
            short(jid),
            plan.attempts,
            match (plan.final_verdict, expires_at == VERDICT_UNTIL_TERMINAL) {
                (_, true) => "final until the job is terminal".to_string(),
                (true, false) => format!("final for {} s", plan.ttl_secs),
                (false, false) => format!("retried in {} s", plan.ttl_secs),
            },
            blamed.map_or(String::new(), |n| format!(
                "; caller {caller} now has {n} failed job(s)"
            )),
            zkminer_chain::programs::sanitize_log(detail)
        );
    }

    /// The chain-side static gates (§5.3), in the pre-claim lane: allowlist, submission form,
    /// deployment, serving, rate, the claimability `eth_call`, governance, the reservation.
    async fn chain_gates(&self, g: &ChainGateInput) -> Result<ClaimQuote, SkipReason> {
        with_lane(Lane::PreClaim, async {
            if !caller_admitted(&self.witness.callers, g.caller) {
                return Err(SkipReason::NotAdmitted);
            }
            if !matches!(g.form, SubmissionForm::Direct { .. }) {
                return Err(SkipReason::UnsupportedSubmission);
            }
            if !run::DEPLOYMENT_VERIFIED.load(Ordering::SeqCst)
                || zkminer_chain::deployment::code_pins_skipped()
                || !proof_system_claimable(g.proof_system_id)
            {
                return Err(SkipReason::DeploymentNotVerified);
            }
            if !self.serving_enabled() {
                return Err(SkipReason::WitnessDisabled);
            }
            if self.rate_expired() {
                return Err(SkipReason::WitnessDisabled);
            }
            let quote = self
                .client
                .claimability(g.job_id, self.client.address)
                .await
                .map_err(|nc| {
                    tracing::info!("witness job {}: not claimable ({nc})", short(g.job_id));
                    not_claimable_reason(&nc)
                })?;
            let deadline = zkminer_chain::client::chain_now()
                .saturating_add(g.window)
                .saturating_add(PROVER_GRACE_SECS);
            self.gov
                .witness_lock_gate(g.job_id, g.proof_system_id, deadline)
                .map_err(|r| {
                    tracing::info!("witness job {}: governance holds it ({r})", short(g.job_id));
                    gate_refusal_reason(&r)
                })?;
            // A Keccak STARK job is held as the inline path holds hash claims (the rate, the fees,
            // the DA backlog, the uploader keys) before anything runs for it, and its modelled
            // on-chain cost (the claim, the session and the fulfil) replaces the gas term.
            let keccak = match keccak_stark_id(g.proof_system_id) {
                Some(ps) => Some(
                    self.keccak_terms(ps, &g.descriptor, None, g.callback_gas_limit)
                        .await
                        .map_err(|(r, why)| {
                            tracing::info!("witness job {}: {why}", short(g.job_id));
                            r
                        })?,
                ),
                None => None,
            };
            let (_, max_fee) = self.client.base_fees().await;
            let reservation = reservation_wei(&self.reservation_inputs(
                self.client.fulfill_gas_limit,
                if keccak.is_some() { 0 } else { max_fee },
                0.0,
                g.expected_simulation_secs,
                0.0,
            ))
            .saturating_add(keccak.map_or(0, |t| t.cost.hemi_wei));
            if quote.price_floor < reservation {
                tracing::info!(
                    "witness job {}: price {} below the reservation {} (HEMI wei)",
                    short(g.job_id),
                    quote.price_floor,
                    reservation
                );
                return Err(SkipReason::BelowReservation);
            }
            Ok(quote)
        })
        .await
    }

    /// A Keccak STARK job's claim terms, read as the inline gate reads them (`run::pq_gate`): its
    /// holds (`[witness] hemi_per_eth`, the fees, the DA backlog, the safe head, an uploader key
    /// that can pay a session), its fulfil's DA against `[prover] pq_fulfil_da_cap_bytes`, its
    /// on-chain cost and the time it needs after the proof (the CPU unit's stage and the upload) and
    /// for the sessions ahead of it. `journal`: the simulated one (`None` before the simulation:
    /// priced as the smallest fulfil, as an unmeasured inline job is). A hold is a deferral of this
    /// host's (`NotAdmitted`), a fulfil over the cap the job's (`FulfilDaTooLarge`). The cost
    /// includes the gas its callback may burn (`callback_gas_limit`, the job's `callbackGasLimit`).
    async fn keccak_terms(
        &self,
        ps: ProofSystem,
        d: &JobDescriptor,
        journal: Option<&[u8]>,
        callback_gas_limit: u32,
    ) -> Result<run::pq_gate::ClaimTerms, (SkipReason, String)> {
        self.keccak_terms_priced(
            ps,
            d,
            journal,
            None,
            run::pq_gate::callback_gas(callback_gas_limit),
        )
        .await
        .map(|(terms, _)| terms)
    }

    /// [`Self::keccak_terms`], with the hash job they were priced for (the sessions ahead of it
    /// and whether its claim rides a staged one): what the lock re-checks as it notes its claim.
    /// `own_job`: a held lock pricing a new claim of its own, whose entry in the lock table (still
    /// under its old claim) is neither a session ahead of it nor a stage it rides. `callback_gas`:
    /// what the cost counts for the job's callback (0 where only the windows are read).
    async fn keccak_terms_priced(
        &self,
        ps: ProofSystem,
        d: &JobDescriptor,
        journal: Option<&[u8]>,
        own_job: Option<B256>,
        callback_gas: u64,
    ) -> Result<(run::pq_gate::ClaimTerms, run::pq_gate::HashJob), (SkipReason, String)> {
        use run::pq_gate;
        let readings = pq_gate::readings(&self.client).await;
        let claim = journal.and_then(|j| keccak_claim_key(ps, d.programId, j));
        let fact_exists = match claim {
            Some((facts, claim)) => pq_gate::fact_exists(&self.client, facts, claim).await,
            None => false,
        };
        // What the hashed fulfil carries besides its seal: the journal and the raw extras
        // (`inputData` travels as its hash only).
        let payload =
            journal.map(|j| j.len() + d.callbackExtraData.len() + d.extraVerifierData.len());
        let job = pq_gate::HashJob {
            hybrid: ps.carries_risc0_groth16(),
            payload_bytes: payload,
            fact_exists,
            ahead: match own_job {
                Some(j) => pq_gate::unverified_claims_besides_job(claim, j),
                None => pq_gate::unverified_claims_besides(claim),
            },
            own_claim_in_flight: claim.is_some_and(|c| match own_job {
                Some(j) => pq_gate::claim_in_flight_besides_job(c, j),
                None => pq_gate::claim_in_flight(c),
            }),
            callback_gas,
        };
        let now = chrono::Utc::now().timestamp();
        pq_gate::warn_rate_expiring(now);
        let cfg = pq_gate::config().ok_or_else(|| {
            (
                SkipReason::NotAdmitted,
                "Keccak STARK: the claim gate is not configured".to_string(),
            )
        })?;
        pq_gate::claim_terms(
            job,
            &readings,
            cfg,
            &pq_gate::seen(),
            now,
            pq_gate::cores(),
            run::pq::uploader_key_count(),
        )
        .map(|terms| (terms, job))
        .map_err(|h| {
            let reason = if h.kind == pq_gate::FULFIL_DA_TOO_LARGE {
                SkipReason::FulfilDaTooLarge
            } else {
                SkipReason::NotAdmitted
            };
            (reason, h.detail)
        })
    }

    fn reservation_inputs(
        &self,
        fulfil_gas: u64,
        max_fee_per_gas: u128,
        prove_secs: f64,
        simulation_secs: f64,
        retained_gib_hours: f64,
    ) -> ReservationInputs {
        let prices = self.witness.unit_prices.as_ref();
        ReservationInputs {
            fulfil_gas,
            max_fee_per_gas,
            hemi_per_eth: self.witness.hemi_per_eth.unwrap_or(0.0),
            prove_secs,
            simulation_secs,
            retained_gib_hours,
            cpu_second_hemi: prices.map_or(0.0, |p| p.cpu_second_hemi),
            gib_hour_retained_hemi: prices.map_or(0.0, |p| p.gib_hour_retained_hemi),
            k: self.witness.k,
        }
    }

    /// `[witness] hemi_per_eth_expires` has passed (`PAGE: RATE-EXPIRED`; held locks continue).
    /// Paged when it is first found so, then at most every [`RATE_PAGE_EVERY_SECS`]: it is asked
    /// of every open witness job on every pass, and one page each turned `pages.log` over within
    /// minutes, the pages that mattered with it.
    fn rate_expired(&self) -> bool {
        let now = chrono::Utc::now().timestamp();
        match self.rate_expires {
            Some(t) if rate_secs_left(t, now) > 0 => false,
            _ => {
                let now = u64::try_from(now).unwrap_or(0);
                if rate_page_due(&self.rate_paged_at, now) {
                    tracing::error!(
                        "PAGE: RATE-EXPIRED [witness] hemi_per_eth_expires has passed (or is unset): no \
                         witness job is admitted until it is renewed; held witness locks continue. Set \
                         hemi_per_eth and a new hemi_per_eth_expires, then restart the miner: both are \
                         read when it starts (with witness locks held, drain first)"
                    );
                }
                true
            }
        }
    }

    /// A bundle already published for this job and prover that is current on this host: reused
    /// instead of simulating again (§15.2 single flight; re-locks and restarts reuse their bundle; no
    /// builder or data source runs again). Not before the execute worker's build is known (its
    /// handshake when serving starts), and never one that does not record its execute time (the
    /// prove's execute allowance), nor one recorded for another proof system than the job's
    /// `proof_system_id` (the descriptor hash binds it; the record must say the same).
    async fn retained_candidate(
        &self,
        store: &Arc<Store>,
        jid: B256,
        dh: B256,
        proof_system_id: B256,
        po2s: &[u8],
    ) -> Option<Candidate> {
        let sp1 = is_sp1_proof_system(proof_system_id);
        if sp1 {
            lock(&self.sp1_execute_build).as_ref()?;
        } else {
            lock(&self.execute_build).as_ref()?;
        }
        let profile = self.host_profile(po2s, sp1)?;
        let (s, prover, pidf) = (store.clone(), self.client.address, self.program_id_fn());
        let sp1_cap = self.witness.sp1_execute_memory_bytes;
        let guest_memory_limit = zkminer_prover::memory::sp1_prove_worker_memory_limit();
        blocking(move || {
            let r = s.latest(jid, dh, prover).ok()?;
            let (record, elf) = verify_bundle(&s, &r, &pidf).ok()?;
            if record.proof_system_id != proof_system_id {
                return None;
            }
            let execute_ms = record.execute_ms_per_po2?;
            // An SP1 lock's execution before its proof runs under the cap its simulation did: a
            // record without it is not reused (it is simulated again).
            if sp1 && record.max_guest_cycles.is_none() {
                return None;
            }
            // And under the guest-memory limit its simulation did, or a larger one: a bundle
            // simulated under a larger limit than the prove workers have now (the environment or
            // the host's RAM changed) could be stopped for its memory after the claim.
            if sp1 && !sp1_memory_limit_holds(record.guest_memory_limit, guest_memory_limit) {
                return None;
            }
            if !revalidate(&record, &profile).is_current() {
                return None;
            }
            let journal = hex::decode(&record.po2_results.first()?.journal_hex).ok()?;
            // The execute peak the claim gate and the dispatch charge: an SP1 bundle's recorded one
            // (never 0, which skips the check beside the warm sp1-gpu-server); a risc0 one's floor
            // is the gate's own.
            let peak = if sp1 {
                sp1_bundle_peak(record.execute_peak_bytes, sp1_cap)
            } else {
                0
            };
            Some(Candidate {
                bundle: r,
                journal,
                per_po2: record
                    .po2_results
                    .iter()
                    .map(|p| (p.po2, p.cycles, p.segment_bytes, peak))
                    .collect(),
                simulation_secs: 0.0,
                execute_secs_per_po2: execute_ms.div_ceil(1000),
                record,
                elf,
            })
        })
        .await
        .ok()
        .flatten()
    }

    /// Why new witness work of `backend` (the job's: `risc0` or `sp1`) must not start now, though
    /// nothing is wrong with any job: a lock of this prover was slashed or a stake fall is being
    /// checked (the slash latch), the operator paused claiming (or the miner drives held locks
    /// only), a benchmark holds the cards, or the operator switched the job's backend off.
    async fn claims_held(&self, backend: &'static str) -> Option<&'static str> {
        if let Some(why) = run::slash_latch::hold_short() {
            return Some(why);
        }
        if let Some(why) = run::power_source::claim_hold() {
            return Some(why);
        }
        let st = self.state.read().await;
        claims_held_reason(
            run::held_locks_only(),
            st.paused,
            st.benchmark_hold(),
            st.runtime_settings.disabled_backends.contains(backend),
            backend,
        )
    }

    /// [`Self::claims_held`] for the brain's routing, without waiting on the state: `None` while it
    /// is being written just now (the task's own check then decides).
    fn claims_held_now(&self, backend: &'static str) -> Option<&'static str> {
        if let Some(why) = run::slash_latch::hold_short() {
            return Some(why);
        }
        let st = self.state.try_read().ok()?;
        claims_held_reason(
            run::held_locks_only(),
            st.paused,
            st.benchmark_hold(),
            st.runtime_settings.disabled_backends.contains(backend),
            backend,
        )
    }

    /// Remembers a witness job's proof system (see `job_systems`): a classified job's, and every
    /// lock's this runtime drives, recovered ones included. At the cap, the entries of jobs with no
    /// task are dropped: a live lock's backend is never forgotten.
    fn note_job_system(&self, jid: B256, proof_system_id: B256) {
        let full = lock(&self.job_systems).len() >= PER_JOB_CAP;
        let live: HashSet<B256> = if full {
            lock(&self.tasks).keys().copied().collect()
        } else {
            HashSet::new()
        };
        let mut m = lock(&self.job_systems);
        if m.len() >= PER_JOB_CAP {
            m.retain(|j, _| live.contains(j));
        }
        m.insert(jid, proof_system_id);
    }

    /// The host-memory charge of an SP1 simulation: its execute's cap (`[witness]
    /// sp1_execute_memory_bytes`) on the dispatcher's ledger, in RAM and on Windows in commit (the
    /// cap its sandbox's job enforces), preemptible by a claimed proof (which aborts the simulation
    /// through `token`). `Err` when it does not fit now, or a claimed proof is waiting for the
    /// memory; `Ok(None)` without a worker pool (nothing else is charged there either).
    fn charge_sp1_simulation(
        &self,
        jid: B256,
        token: &AbortToken,
    ) -> Result<Option<zkminer_prover::dispatcher::PreemptibleHostCharge<'static>>, String> {
        let Some(pool) = zkminer_prover::engine::worker_pool() else {
            return Ok(None);
        };
        let bytes = self.witness.sp1_execute_memory_bytes;
        let token = token.clone();
        pool.reserve_preemptible_host_memory(
            &format!("witness-execute:sp1:{jid}"),
            bytes,
            Arc::new(move || {
                token.abort(AbortReason::Preempted);
            }),
        )
        .map(Some)
        .ok_or_else(|| {
            format!(
                "the {bytes}-byte cap of its SP1 execute does not fit in host memory beside what \
                 is reserved now, or a claimed proof is waiting for it ([witness] \
                 sp1_execute_memory_bytes)"
            )
        })
    }

    /// Whether the SP1 execute's cap (`[witness] sp1_execute_memory_bytes`) fits in host RAM now,
    /// checked without holding it: `None` when it does (or the RAM cannot be read; the charge at the
    /// execute decides then), else the job's skip: `LimitsAboveHostMaxima` (until the host changes)
    /// for a cap above what one proof may ever budget here, `HostBusy` for one that does not fit now.
    fn sp1_execute_room(&self, jid: B256) -> Option<(SkipReason, String)> {
        let pool = zkminer_prover::engine::worker_pool()?;
        let bytes = self.witness.sp1_execute_memory_bytes;
        let total = zkminer_prover::memory::mem_total_bytes()?;
        sp1_execute_room_verdict(
            bytes,
            zkminer_prover::memory::max_admissible_budget(total),
            pool.reserve_host_memory(bytes, &format!("witness-execute:sp1:room:{jid}"))
                .is_some(),
        )
    }

    /// One more SP1 simulation of `jid` that ran its builder and could not run its execute:
    /// `reason` (a deferral) while under [`SP1_EXECUTE_DEFERRALS_MAX`], `ProveResources` (a backoff
    /// with a bounded count, never the caller's) from then on.
    fn sp1_execute_deferred(&self, jid: B256, reason: SkipReason) -> SkipReason {
        let mut d = lock(&self.sp1_execute_deferrals);
        if d.len() >= PER_JOB_CAP {
            d.clear();
        }
        let n = d.entry(jid).or_default();
        *n += 1;
        sp1_execute_deferral_reason(*n, reason)
    }

    /// The backend a witness job is proven on: `sp1` for an `sp1.groth16.v1` job, `risc0` for every
    /// other (and for a job not classified here yet).
    fn job_backend(&self, jid: B256) -> &'static str {
        match lock(&self.job_systems).get(&jid) {
            Some(ps) => backend_of(*ps),
            None => zkminer_prover_protocol::BACKEND_RISC0,
        }
    }

    /// Everything before a witness lock (§5.2 steps 0–9). `None` when the job is not locked now.
    async fn simulate_and_lock(
        self: &Arc<Self>,
        job: &TrackedJob,
        dh: B256,
        token: &AbortToken,
    ) -> Option<LockCtx> {
        let jid = job.info.job_id;
        let caller = job.info.caller;
        let store = self.store()?;
        let serving = self.serving()?;
        // A pending or held claim of ours is recovery's: a pinned job is never simulated again, and
        // the builder never runs after a lock (§5.1, §15.2).
        if run::journal_has(&self.journal, jid) || self.is_witness_lock(jid) {
            return None;
        }
        if let Some(why) = self.claims_held(self.job_backend(jid)).await {
            tracing::debug!("witness job {}: not simulated now ({why})", short(jid));
            return None;
        }
        if self.verdict_holds(&store, jid).await {
            return None;
        }
        // §16: a caller with too many post-lock failures is not admitted (read from the store, so a
        // restart forgets nothing; routing then sets its jobs aside).
        if self.caller_post_lock_failures_now(caller).await >= POST_LOCK_CALLER_LIMIT {
            return None;
        }
        // The governance watcher must be synced before any of its gates means anything; a host-side
        // wait, never a verdict on the job.
        if let Some(r) = self.gov.sync_refusal() {
            tracing::debug!(
                "witness job {}: waiting for the governance watcher ({r})",
                short(jid)
            );
            return None;
        }
        if self.rate_expired() {
            return None;
        }
        let _permit = self.sim_slots.clone().acquire_owned().await.ok()?;
        if token.is_aborted() || shutting_down() {
            return None;
        }
        // The job's record: still Open, the window a lock gets, the callback's gas.
        let (rec, _) = match with_lane(Lane::PreClaim, self.client.read_job_record(jid, None)).await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!("witness job {}: job record unreadable ({e:#})", short(jid));
                return None;
            }
        };
        if rec.status != JOB_STATUS_OPEN || rec.prover != Address::ZERO || rec.descriptor_hash != dh
        {
            return None;
        }
        // The descriptor and its submission form, from the submit transaction.
        let cached = lock(&self.descriptors).remove(&jid);
        let fetched = match cached {
            Some(f) => f,
            None => match with_lane(
                Lane::PreClaim,
                tokio::time::timeout(
                    FETCH_BUDGET,
                    fetch_job_descriptor_checked_with_form(&self.client, jid, dh),
                ),
            )
            .await
            {
                Ok(Ok(f)) => f,
                Ok(Err(e))
                    if e.downcast_ref::<zkminer_chain::descriptor::UndecodableDescriptor>()
                        .is_some() =>
                {
                    self.record_verdict(
                        jid,
                        caller,
                        SkipReason::UnsupportedSubmission,
                        &format!("{e:#}"),
                    )
                    .await;
                    return None;
                }
                Ok(Err(e)) => {
                    self.record_gate_refusal(
                        jid,
                        caller,
                        SkipReason::OperatorEndpoint,
                        &format!("descriptor: {e:#}"),
                    )
                    .await;
                    return None;
                }
                Err(_) => {
                    self.record_gate_refusal(
                        jid,
                        caller,
                        SkipReason::OperatorEndpoint,
                        "descriptor fetch timed out",
                    )
                    .await;
                    return None;
                }
            },
        };
        let d = fetched.descriptor.clone();
        if !is_witness_input(&d.inputData) {
            note_class(jid, Class::Inline);
            return None;
        }
        if fetched.tx_from.is_some_and(|f| f != caller) {
            self.record_verdict(
                jid,
                caller,
                SkipReason::UnsupportedSubmission,
                "the submit transaction's sender is not the job's caller",
            )
            .await;
            return None;
        }
        // An SP1 job is executed and proven by the SP1 workers: its own hold (SP1 switched off), its
        // execute worker, its cards and its builds.
        let sp1 = is_sp1_proof_system(d.proofSystemId);
        self.note_job_system(jid, d.proofSystemId);
        if sp1 {
            if let Some(why) = self.claims_held(zkminer_prover_protocol::BACKEND_SP1).await {
                tracing::debug!("witness job {}: not simulated now ({why})", short(jid));
                return None;
            }
            if lock(&self.sp1_execute_build).is_none() {
                tracing::debug!(
                    "witness job {}: an sp1.groth16.v1 job, and no SP1 execute worker passed its checks",
                    short(jid)
                );
                return None;
            }
        }
        let po2s = self.job_po2s(sp1).await;
        if po2s.is_empty() {
            self.record_verdict(
                jid,
                caller,
                SkipReason::ProveResources,
                "no enabled risc0 card has a job size",
            )
            .await;
            return None;
        }
        // Every card a new claim of its backend may take quarantined for witness proofs (the plan
        // leaves them out, and the lock refuses the claim): not simulated for nothing.
        let claim_slots = self.claim_slots(sp1).await;
        if !claim_slots.is_empty()
            && self.quarantined(&claim_slots).await.len() == claim_slots.len()
        {
            self.record_verdict(
                jid,
                caller,
                SkipReason::NotAdmitted,
                &format!(
                    "every {} card is quarantined for witness proofs (post-lock failures)",
                    backend_of(d.proofSystemId)
                ),
            )
            .await;
            return None;
        }
        let plan = self.plan_for(sp1, &po2s).await;
        if sp1 && plan.cards.is_empty() {
            self.record_verdict(
                jid,
                caller,
                SkipReason::ProveResources,
                "no enabled SP1 card proves witness jobs here",
            )
            .await;
            return None;
        }
        let Some(prove_builds) = self.prove_worker_builds(sp1) else {
            tracing::debug!(
                "witness job {}: no {} prove worker has named its build yet",
                short(jid),
                backend_of(d.proofSystemId)
            );
            return None;
        };
        let execute_build = lock(&self.execute_build).clone()?;
        let sp1_execute = if sp1 {
            let (Some(binary), Some(build)) = (
                serving.sp1_execute_binary.clone(),
                lock(&self.sp1_execute_build).clone(),
            ) else {
                return None;
            };
            // The simulation's executor must be the prove workers': a bundle's cycles, journal
            // and cap result hold only for the SP1 executor commit that produced them.
            if let Some(why) = sp1_execute_build_mismatch(&build, &prove_builds) {
                if zkminer_prover::dispatcher::refusal_warn_due("witness-sp1-execute-build") {
                    tracing::warn!("witness: sp1.groth16.v1 witness jobs are not simulated: {why}");
                } else {
                    tracing::debug!("witness job {}: not simulated: {why}", short(jid));
                }
                return None;
            }
            Some(Sp1Execute {
                binary,
                build,
                memory_bytes: self.witness.sp1_execute_memory_bytes,
                guest_memory_limit: zkminer_prover::memory::sp1_prove_worker_memory_limit(),
            })
        } else {
            None
        };
        let gate_input = ChainGateInput {
            job_id: jid,
            proof_system_id: d.proofSystemId,
            descriptor: d.clone(),
            caller,
            form: fetched.form.clone(),
            window: rec.fulfillment_timeout,
            callback_gas_limit: rec.callback_gas_limit,
            expected_simulation_secs: f64::from(self.witness.builder_clamps.seconds.min(60)),
        };

        let (candidate, quote) = match self
            .retained_candidate(&store, jid, dh, d.proofSystemId, &po2s)
            .await
        {
            Some(c) => {
                tracing::info!(
                    "witness job {}: reusing its retained bundle v{}",
                    short(jid),
                    c.bundle.version
                );
                match self.chain_gates(&gate_input).await {
                    Ok(q) => (c, q),
                    Err(r) => {
                        self.record_gate_refusal(jid, caller, r, "the chain gates")
                            .await;
                        return None;
                    }
                }
            }
            None => {
                // An SP1 execute's host RAM is charged by the hooks around the execute alone
                // (`Hooks::sp1_execute_charge`). Its cap is checked first, without holding it: one
                // that can never fit is refused until the host changes, and one that does not fit
                // now is deferred before the builder runs rather than after it.
                if sp1 {
                    if let Some((reason, why)) = self.sp1_execute_room(jid) {
                        self.record_verdict(jid, caller, reason, &why).await;
                        return None;
                    }
                }
                let ctx = self.host_context(
                    &serving,
                    &store,
                    po2s.clone(),
                    &plan,
                    prove_builds,
                    execute_build,
                    sp1_execute,
                );
                let hooks = Hooks {
                    rt: self.clone(),
                    gate: gate_input.clone(),
                    token: token.clone(),
                    budget: ArtifactBudget::for_max_bytes(MAX_ARTIFACT_BYTES),
                    quote: Mutex::new(None),
                    program_id: d.programId,
                    elf: Mutex::new(None),
                };
                let current_block = self.client.head_block_cached().await.unwrap_or(0);
                let input = JobInput {
                    job_id: jid,
                    descriptor: &d,
                    descriptor_hash: dh,
                    submit_tx_hash: fetched.submit_tx,
                    caller,
                    prover: self.client.address,
                    chain_id: self.client.chain_id,
                    router: self.client.hemi_prove,
                    // Fetched by the hook once the static gates have passed (§5.2 step 3).
                    elf: None,
                    artifact: None,
                    current_block,
                };
                tracing::info!("witness job {}: simulating (po2 {po2s:?})", short(jid));
                match simulate_witness_job(&ctx, &input, &hooks).await {
                    Ok(sim) => {
                        lock(&self.sp1_execute_deferrals).remove(&jid);
                        let quote = lock(&hooks.quote).take();
                        let elf = lock(&hooks.elf).take();
                        let (Some(quote), Some(elf)) = (quote, elf) else {
                            tracing::error!(
                                "witness job {}: simulated without a claimability quote or its ELF",
                                short(jid)
                            );
                            return None;
                        };
                        tracing::info!(
                            "witness job {}: simulated — bundle v{}, |W| {} bytes, journal {} bytes",
                            short(jid),
                            sim.bundle.version,
                            sim.w_len,
                            sim.journal.len()
                        );
                        (Candidate::from_sim(sim, elf), quote)
                    }
                    Err(Skip::Verdict {
                        reason,
                        step,
                        detail,
                    }) => {
                        let reason = if sp1
                            && reason == SkipReason::HostBusy
                            && step == zkminer_witness_host::pipeline::Step::Execute
                        {
                            self.sp1_execute_deferred(jid, reason)
                        } else {
                            reason
                        };
                        let detail = format!("{step:?}: {detail}");
                        use zkminer_witness_host::pipeline::Step;
                        // The static gates judge no run of the job's code; nor does a builder whose
                        // memory gave out while the host's commit was at its low-water mark
                        // (`ProveResources` there): both are set aside, never final.
                        if step == Step::StaticGates
                            || (step == Step::Builder && reason == SkipReason::ProveResources)
                        {
                            self.record_gate_refusal(jid, caller, reason, &detail).await;
                        } else {
                            self.record_verdict(jid, caller, reason, &detail).await;
                        }
                        return None;
                    }
                    Err(Skip::Aborted { reason, step }) => {
                        // The execute's charge taken back by a claimed proof: counted as a
                        // deferral at the execute (the builder ran), and judged as one past the
                        // bound.
                        if sp1 && reason == AbortReason::Preempted {
                            let r = self.sp1_execute_deferred(jid, SkipReason::HostBusy);
                            if r != SkipReason::HostBusy {
                                self.record_verdict(
                                    jid,
                                    caller,
                                    r,
                                    &format!("{step:?}: its execute's host RAM was taken back by claimed proofs {SP1_EXECUTE_DEFERRALS_MAX} times"),
                                )
                                .await;
                            }
                        }
                        run::collateral::unreserve(jid);
                        tracing::info!(
                            "witness job {}: simulation aborted at {step:?} ({reason:?})",
                            short(jid)
                        );
                        return None;
                    }
                }
            }
        };
        if token.is_aborted() || shutting_down() {
            return None;
        }
        // The gate takes several reads (the DA estimate, fees, the balance): an abort (shutdown,
        // serving switched off, a governance event) that comes meanwhile ends it there, rather than
        // after a gate whose claim the lock step would refuse anyway. A segment-disk reservation it
        // made before it was cut off goes with it.
        let gate = tokio::select! {
            biased;
            reason = token.aborted() => {
                run::segment_disk::release(jid);
                run::collateral::unreserve(jid);
                tracing::info!("witness job {}: claim gate abandoned ({reason:?})", short(jid));
                return None;
            }
            g = self.claim_gate(&job.info, &d, &rec, &candidate, &plan, quote.price_floor) => g,
        };
        let gate = match gate {
            Ok(Ok(g)) => g,
            Ok(Err(wait)) => {
                self.wait_for_room(jid, caller, wait, "claim gate").await;
                return None;
            }
            Err((reason, detail)) => {
                self.record_gate_refusal(jid, caller, reason, &format!("claim gate: {detail}"))
                    .await;
                return None;
            }
        };
        self.lock(job, d, &fetched, candidate, gate, rec.reopen_count, token)
            .await
    }

    // ── the claim gate (§5.2 step 7) ──────────────────────────────────────────

    async fn claim_gate(
        &self,
        info: &JobInfo,
        d: &JobDescriptor,
        rec: &JobRecord,
        c: &Candidate,
        plan: &WitnessPlan,
        price: u128,
    ) -> Result<Result<GateOk, CapWait>, (SkipReason, String)> {
        let jid = info.job_id;
        with_lane(Lane::PreClaim, async {
            if c.journal.len() > MAX_JOURNAL_BYTES {
                return Err((SkipReason::JournalTooLarge, format!("{} bytes", c.journal.len())));
            }
            // The collateral cap, as the inline gate applies it (`run::collateral`): what this job
            // alone may lock at its maximum price (its terms are fixed while it is Open: this host's
            // limit, looked at again when the host changes), and with its program's and caller's
            // unproven jobs here (not now).
            // A refusal that holds for as long as the job is Open ends the gate here. One that holds
            // only while other locks here take the room is decided after every other gate this job
            // must pass anyway, so that only a job that would claim once the room is free reserves
            // it (`CapWait`).
            let exposure = self.collateral_exposure(info, price).await?;
            let caps = self.collateral_cap().await;
            let cap = run::collateral::check(jid, &exposure, caps);
            let cap_wait = match cap_refusal(cap) {
                Some(refusal) if cap.is_final() => return Err(refusal),
                Some((_, why)) => Some(why),
                None => None,
            };
            let keccak_ps = keccak_stark_id(d.proofSystemId);
            let sp1 = is_sp1_proof_system(d.proofSystemId);
            if sp1 {
                if !run::sp1_claimable() {
                    return Err((SkipReason::VerifierSelectorMismatch, "the SP1 adapter is not verified claimable".into()));
                }
            } else if keccak_ps.is_none() && !run::risc0_claimable() {
                return Err((SkipReason::VerifierSelectorMismatch, "the risc0 adapter is not verified claimable".into()));
            }
            if let Some(ps) = keccak_ps.filter(|p| !run::keccak_stark_claimable(*p)) {
                return Err((
                    SkipReason::DeploymentNotVerified,
                    format!("{} is not verified claimable (its route or the CPU unit)", ps.label()),
                ));
            }
            // The exact fulfil's DA size, against the operator cap and the backlog: today's Groth16
            // seal, an SP1 Groth16 seal, or a single-leg Keccak STARK fulfil's 4-byte selector.
            let seal_spec = fulfil_seal_spec(d.proofSystemId).map_err(|e| (SkipReason::VerifierSelectorMismatch, e))?;
            let fulfil = HashedFulfil::from_descriptor(d);
            let est = estimate_fulfil_da_bytes(&self.client, jid, &fulfil, &c.journal, &seal_spec)
                .await
                .map_err(|e| (SkipReason::OperatorEndpoint, format!("DA estimate: {e:#}")))?;
            let reading = self.backlog.read(&self.client).await;
            if let Decision::Skip(s) = self.da_policy.fulfil_fits(est.estimated_bytes, reading.backlog) {
                return Err((SkipReason::FulfilDaTooLarge, format!("{s:?}")));
            }
            // A Keccak STARK job's terms, on its simulated journal (`keccak_terms`): its holds, its
            // cost, the time after its proof (the CPU unit's stage and the upload), which the window
            // must hold beside the proof, and the sessions ahead of it, which it must hold too.
            let keccak = match keccak_ps {
                Some(ps) => Some(
                    self.keccak_terms(ps, d, Some(&c.journal), rec.callback_gas_limit)
                        .await?,
                ),
                None => None,
            };
            if let Some(t) = &keccak {
                let window = rec.fulfillment_timeout.saturating_sub(run::DEADLINE_FULFILL_MARGIN_SECS);
                // The sessions ahead are this host's own queued Keccak locks, which drain: a
                // deferral, not a judgement of the job (`DeadlineMargin` is final for 8 days).
                if window < t.capacity_secs {
                    return Err((
                        SkipReason::NotAdmitted,
                        format!(
                            "its {window} s window cannot hold the Keccak STARK sessions ahead of it ({} s)",
                            t.capacity_secs
                        ),
                    ));
                }
            }
            let after_proof = keccak.as_ref().map_or(0, |t| t.window_secs);
            // Gas, by the guide's formula (at least the configured floor), and the ETH to pay it.
            let fulfil_gas = fulfill_gas_formula(rec.callback_gas_limit, est.calldata_len, c.journal.len())
                .max(self.client.fulfill_gas_limit);
            let (_, max_fee) = self.client.base_fees().await;
            if let Ok(bal) = self.client.get_eth_balance().await {
                if !funds_cover(bal, fulfil_gas, max_fee, self.held_locks_besides(jid)) {
                    return Err((
                        SkipReason::NotAdmitted,
                        format!("ETH balance {bal} wei does not fund this claim and every held fulfil"),
                    ));
                }
            }
            // The operator's risc0 session cap (the risc0 prove worker applies it), on the sized cycles.
            let cycles = c.cycles();
            let cap = if sp1 { None } else { parse_session_cap(std::env::var("ZKMINER_RISC0_MAX_SESSION_CYCLES").ok().as_deref()) };
            if !session_cap_admits(cycles, cap) {
                return Err((
                    SkipReason::LimitsAboveHostMaxima,
                    format!("{cycles} sized cycles, over ZKMINER_RISC0_MAX_SESSION_CYCLES {}", cap.unwrap_or(0)),
                ));
            }
            // The proving time: every attempt inside the watchdog, and the margin before D, on the
            // cards this job fits (the dispatcher sends it to no other when it is proven).
            let timeout = self.proving_timeout().as_secs();
            let (plan, fits) = plan.for_job(cycles, c.execute_secs_per_po2, timeout, |need| {
                let (fulfil, attempt) = (run::DEADLINE_FULFILL_MARGIN_SECS, run::MIN_ATTEMPT_BUDGET_SECS);
                deadline_fits(rec.fulfillment_timeout, need.saturating_add(after_proof), fulfil, attempt)
            });
            let plan = &plan;
            let prove_secs = estimate_prove_secs(cycles, plan, c.execute_secs_per_po2);
            if !watchdog_admits(prove_secs, timeout) {
                // This host's limit (a raised `proving_timeout_secs` or a faster card changes it).
                return Err((
                    SkipReason::LimitsAboveHostMaxima,
                    format!("about {prove_secs} s to prove, at or over the {timeout} s per-attempt proving timeout"),
                ));
            }
            // On the cards enabled now, at their rates and the margin set now: this host's limit as
            // the watchdog's is (a card switched back on, a benchmark row or a margin changes it), not
            // a deadline that gets closer (an Open job's window starts at its lock).
            if !deadline_fits(rec.fulfillment_timeout, prove_secs.saturating_add(after_proof), run::DEADLINE_FULFILL_MARGIN_SECS, run::MIN_ATTEMPT_BUDGET_SECS) {
                return Err((
                    SkipReason::LimitsAboveHostMaxima,
                    if after_proof == 0 {
                        format!("about {prove_secs} s to prove in a {} s window", rec.fulfillment_timeout)
                    } else {
                        format!(
                            "about {prove_secs} s to prove and {after_proof} s for the Keccak STARK stage and upload in a {} s window",
                            rec.fulfillment_timeout
                        )
                    },
                ));
            }
            // The reservation, with the measured terms (§17.2).
            let gib = c.record.w_len as f64 / f64::from(1u32 << 30);
            let hours = (rec.fulfillment_timeout as f64 + PROVER_GRACE_SECS as f64) / 3600.0;
            // A Keccak STARK job's modelled on-chain cost (claim, session, fulfil) replaces the gas term.
            let reservation = reservation_wei(&self.reservation_inputs(
                fulfil_gas,
                if keccak.is_some() { 0 } else { max_fee },
                prove_secs as f64,
                c.simulation_secs,
                gib * hours,
            ))
            .saturating_add(keccak.as_ref().map_or(0, |t| t.cost.hemi_wei));
            if price < reservation {
                return Err((SkipReason::BelowReservation, format!("price {price} below the reservation {reservation}")));
            }
            // Every gate that judges the job passed: only the room its collateral needs is missing.
            // It keeps that room (the caller reserves it) rather than taking card, disk or RAM now.
            if let Some(why) = cap_wait {
                // A job no card could take (every card of its backend quarantined for witness proofs)
                // keeps no room: the lock would refuse it anyway.
                let slots = self.claim_slots(sp1).await;
                if !slots.is_empty() && self.quarantined(&slots).await.len() == slots.len() {
                    return Err((
                        SkipReason::NotAdmitted,
                        format!("every {} card is quarantined for witness proofs (post-lock failures)", backend_of(d.proofSystemId)),
                    ));
                }
                return Ok(Err(CapWait { exposure, caps, why }));
            }
            // Prove resources: segment disk (reserved now, for this job, against every other proof
            // planned or running, inline ones included: `run::segment_disk`), then host RAM through
            // the dispatcher's ledger.
            // SP1 writes no segments: its proof executes again in memory.
            let need = segment_need(c.per_po2.iter().map(|p| p.2));
            if let Some(dir) = self.retention.as_ref().map(|r| r.segment_dir.clone()).filter(|_| !sp1) {
                run::segment_disk::try_reserve(jid, need, &dir).map_err(|e| (SkipReason::ProveResources, e))?;
            }
            let mut host_room = None;
            if let (Some(pool), Some(_), Some(_)) = (
                zkminer_prover::engine::worker_pool(),
                zkminer_prover::memory::mem_available_bytes(),
                zkminer_prover::memory::mem_total_bytes(),
            ) {
                let measured = c.per_po2.iter().map(|p| p.3).max().unwrap_or(0);
                // An SP1 execute that measured nothing is charged its sandbox's cap: 0 would skip
                // the check beside the warm server. A figure is not clamped to today's cap again: it
                // was clamped to its own simulation's when measured (`sp1_bundle_peak`).
                let measured = if sp1 {
                    sp1_bundle_peak(Some(measured), self.witness.sp1_execute_memory_bytes)
                } else {
                    measured
                };
                // An SP1 proof: as the inline gate admits one, its measured execute beside a warm
                // sp1-gpu-server, then what the dispatcher charges its proof (the Groth16 wrap's
                // figure, with its guest on a Mac).
                if sp1 && !pool.sp1_execute_provable_beside_server(measured) {
                    return Err((
                        SkipReason::ProveResources,
                        format!("host RAM: its {measured}-byte execute does not fit beside a warm sp1-gpu-server"),
                    ));
                }
                // The RAM below is what running proofs reserved: the SP1 claims waiting for a proof
                // are held to the room as the inline gate holds them (a deferral, never the job's).
                if sp1 {
                    if let Some(why) = self.sp1_claim_held_back(jid).await {
                        return Err((SkipReason::HostBusy, why));
                    }
                }
                let floor = if sp1 {
                    pool.sp1_proof_charge(measured).want
                } else {
                    zkminer_prover::memory::unmeasured_peak_for(zkminer_prover_protocol::BACKEND_RISC0)
                };
                let peak = measured.max(floor).saturating_add(c.record.w_len);
                // The warm worker the proof would land on holds memory free RAM is already net of
                // (an idle SP1 server keeps tens of GB): credited, once, when nothing else of its
                // backend is outstanding, as the inline gate credits it. Charging the whole peak on
                // top of it refused every SP1 witness job beside an idle warm server until it was
                // recycled.
                let backend = if sp1 {
                    zkminer_prover_protocol::BACKEND_SP1
                } else {
                    zkminer_prover_protocol::BACKEND_RISC0
                };
                let (outstanding, same_backend) = self.outstanding_besides(backend, jid).await;
                // RAM net of what admitted proofs have still to take, and on Windows commit, as the
                // inline gate and the proof's dispatch test them (`host_room_refusal`).
                let terms = HostRoomTerms {
                    backend,
                    peak,
                    po2: if sp1 {
                        None
                    } else {
                        halted_po2s(&c.record).into_iter().max().and_then(|p| u8::try_from(p).ok())
                    },
                    outstanding,
                    same_backend,
                };
                if let Some(why) = host_room_refusal(pool, &terms, self.max_concurrent()) {
                    return Err((SkipReason::ProveResources, why));
                }
                host_room = Some(terms);
            }
            tracing::info!(
                "witness job {}: claim gate passed — fulfil {} estimated DA bytes, {fulfil_gas} gas, ~{prove_secs} s to prove \
                 ({} c/s, {} s fixed, margin {:.2}; watchdog {timeout} s; on {}){}",
                short(jid),
                est.estimated_bytes,
                plan.cps.round(),
                plan.fixed_secs,
                plan.margin,
                fits.iter().map(|c| c.device.as_str()).collect::<Vec<_>>().join(", "),
                keccak.as_ref().map_or(String::new(), |t| format!(
                    "; Keccak STARK: {after_proof} s after the proof, {} s for the sessions ahead, cost {} HEMI wei",
                    t.capacity_secs, t.cost.hemi_wei
                ))
            );
            let fits = fits
                .into_iter()
                .map(|card| {
                    let secs = estimate_prove_secs(cycles, &card.plan(plan.margin), c.execute_secs_per_po2);
                    (card.device, secs)
                })
                .collect();
            Ok(Ok(GateOk {
                proof_system_id: d.proofSystemId,
                reservation,
                window: rec.fulfillment_timeout,
                fulfil_gas,
                exposure,
                fits,
                prove_secs,
                post_proof_secs: after_proof,
                executed_po2s: halted_po2s(&c.record),
                host_room,
            }))
        })
        .await
    }

    /// Locks held here, inline and witness, other than `jid`'s: the journal's entries (each a claim
    /// of ours, pending or held) except its own, which this claim's intent (or an earlier claim of it
    /// still unresolved) has put there. Its fulfil is counted once, as this claim's.
    fn held_locks_besides(&self, jid: B256) -> usize {
        fulfils_besides(lock(&self.journal).entries.keys().copied(), jid)
    }

    /// What a claim of `info`'s job may lock: its collateral at its maximum price (or the quoted
    /// `price`, if higher) under its own snapshotted terms, as the inline gate sizes it.
    async fn collateral_exposure(
        &self,
        info: &JobInfo,
        price: u128,
    ) -> Result<run::collateral::Exposure, (SkipReason, String)> {
        run::prefetch_job_collateral_terms(&self.client, &[info.job_id]).await;
        let Some(terms) = run::job_collateral_terms(info.job_id) else {
            return Err((
                SkipReason::OperatorEndpoint,
                "its collateral terms (getJobSnapshots) are unreadable".into(),
            ));
        };
        Ok(run::claim_exposure(info, price, terms))
    }

    /// The collateral caps at the stake last read (each `None`: off, or the stake not known yet), with
    /// that read's locked figure while it is fresh, as the brain's claims are held to.
    async fn collateral_cap(&self) -> run::collateral::Caps {
        let s = self.state.read().await;
        run::collateral::caps_at(
            s.stake_info.as_ref(),
            run::collateral::fresh_reading(s.last_refresh),
        )
    }

    // ── the lock (§5.2 step 9) ────────────────────────────────────────────────

    /// Drops what a claim that provably did not land left: the claim intent and the pin. When an
    /// earlier claim of ours is unresolved (`prior`), both stay: that claim may have landed, and its
    /// lock would then be proven from this pin (recovery decides from the chain).
    async fn abandon_intent(&self, jid: B256, bundle: BundleRef, prior: bool) {
        run::segment_disk::release(jid);
        run::collateral::forget(jid);
        if prior {
            return;
        }
        run::journal_update(&self.journal, |j| j.remove(jid));
        if let Some(s) = self.store() {
            let _ = blocking(move || s.unpin(bundle.job_id, bundle.descriptor_hash, bundle.prover))
                .await;
        }
    }

    /// Why a witness lock must not be taken right now, though the job passed every gate: re-checked
    /// right before the claim intent and again before the claim, as the inline path re-checks before
    /// it bonds collateral (a pause, a jammed signer, funds, a card, serving switched off). The card
    /// is taken for `jid` here, in one step with its check ([`take_card`]); the caller gives it back
    /// when it does not claim.
    /// A Keccak STARK job's terms at its lock (see the call): its holds and the PQ DA cap, the
    /// sessions ahead against its window, its proof and stage against the deadline, and its lock
    /// noted while the sessions ahead are still those its terms were priced for (one retry when a
    /// lock noted meanwhile changed them). `Err`: the job's skip.
    async fn keccak_lock_terms(
        &self,
        ps: ProofSystem,
        jid: B256,
        d: &JobDescriptor,
        journal: &[u8],
        gate: &GateOk,
    ) -> Result<(), (SkipReason, String)> {
        let claim = keccak_claim_key(ps, d.programId, journal);
        for _ in 0..2 {
            // Its windows and the sessions ahead (the cost was judged at the claim gate).
            let (terms, job) = self
                .keccak_terms_priced(ps, d, Some(journal), None, 0)
                .await?;
            // What comes before the stage: a claim that queued for its card waits for it, behind
            // the witness proofs booked there, and then proves on it, as `take_card` judged it with
            // the gate's post-proof time; the re-priced time is checked on top of that, not of
            // its proof alone.
            let before_stage = queued_before_stage_secs(
                &lock(&self.tasks),
                jid,
                queue_wait_secs(self.proving_timeout().as_secs()),
            )
            .unwrap_or(gate.prove_secs);
            let window = gate
                .window
                .saturating_sub(run::DEADLINE_FULFILL_MARGIN_SECS);
            // As at the claim gate: the sessions ahead drain, and a wait for the card ends.
            if window < terms.capacity_secs {
                return Err((
                    SkipReason::NotAdmitted,
                    format!(
                        "its {window} s window cannot hold the Keccak STARK sessions ahead of it ({} s)",
                        terms.capacity_secs
                    ),
                ));
            }
            if !deadline_fits(
                gate.window,
                before_stage.saturating_add(terms.window_secs),
                run::DEADLINE_FULFILL_MARGIN_SECS,
                run::MIN_ATTEMPT_BUDGET_SECS,
            ) {
                return Err((
                    SkipReason::NotAdmitted,
                    format!(
                        "about {before_stage} s to its proof's end (with any wait for its card) and {} s for the Keccak STARK stage and upload in a {} s window",
                        terms.window_secs, gate.window
                    ),
                ));
            }
            if run::pq_gate::note_lock_if_terms_hold(jid, claim, job.ahead, job.own_claim_in_flight)
            {
                return Ok(());
            }
        }
        Err((
            SkipReason::NotAdmitted,
            "Keccak STARK: other locks were noted while its terms were priced; priced again later"
                .into(),
        ))
    }

    async fn lock_held_back(&self, jid: B256, gate: &GateOk) -> Option<String> {
        let fulfil_gas = gate.fulfil_gas;
        let sp1 = is_sp1_proof_system(gate.proof_system_id);
        if let Some(why) = self.claims_held(backend_of(gate.proof_system_id)).await {
            return Some(why.to_string());
        }
        if !self.serving_enabled() {
            return Some("witness serving is off".into());
        }
        // An SP1 job whose adapter stopped being verified since the gate (the inline path claims
        // none then either).
        if sp1 && !run::sp1_claimable() {
            return Some("sp1.groth16.v1 is not verified claimable now".into());
        }
        // A Keccak STARK id whose route or CPU unit stopped being verified since the gate (the
        // inline path claims none then either).
        if let Some(ps) =
            keccak_stark_id(gate.proof_system_id).filter(|p| !run::keccak_stark_claimable(*p))
        {
            return Some(format!(
                "{} is not verified claimable now (its route or the CPU unit)",
                ps.label()
            ));
        }
        if self.client.signer_is_jammed() {
            return Some(format!(
                "the signer is jammed at nonce {:?}",
                self.client.jammed_nonce()
            ));
        }
        if self.client.funds_short() {
            return Some("a recent send was refused for insufficient funds".into());
        }
        let (_, max_fee) = self.client.base_fees().await;
        match self.client.get_eth_balance().await {
            Ok(bal) if !funds_cover(bal, fulfil_gas, max_fee, self.held_locks_besides(jid)) => {
                return Some(format!(
                    "ETH balance {bal} wei does not fund this claim and every held fulfil"
                ));
            }
            Ok(_) => {}
            Err(e) => return Some(format!("the ETH balance is unreadable ({e:#})")),
        }
        let slots = self.claim_slots(sp1).await;
        // The cards as they are now, not as the gate saw them before the simulation (minutes, for
        // an SP1 job's vkey and execute): a card switched off since is not claimed onto.
        if slots.is_empty() {
            return Some(format!(
                "no {} card is enabled for new claims now with a prove worker that is up or may \
                 start again",
                backend_of(gate.proof_system_id)
            ));
        }
        let quarantined = self.quarantined(&slots).await;
        if quarantined.len() == slots.len() {
            return Some(format!(
                "every {} card is quarantined for witness proofs (post-lock failures)",
                backend_of(gate.proof_system_id)
            ));
        }
        // Booked only on a card not quarantined: a quarantined card would refuse its proof (§16).
        let slots = claim_cards(slots, |s| s.as_str(), &quarantined);
        let enabled = self.claim_devices(sp1, &slots).await;
        let fits = enabled_fits(&gate.fits, &enabled);
        if fits.is_empty() && !gate.fits.is_empty() {
            return Some(format!(
                "none of the cards it was judged to fit ({}) is enabled for new claims, and not \
                 quarantined for witness proofs, now",
                gate.fits
                    .iter()
                    .map(|(d, _)| d.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        // Not onto a card where another program holds the VRAM its proof needs: the lock would wait
        // for that memory and, with no other card, be released. Read now; nothing is marked, so the
        // next check reads the cards again.
        let fits =
            if fits.is_empty() {
                fits
            } else {
                let roomy = self
                    .fits_with_room(sp1, &slots, fits.clone(), &gate.executed_po2s)
                    .await;
                if roomy.is_empty() {
                    return Some(format!(
                    "another program holds the VRAM its proof needs on every card it fits ({}); \
                     looked at again when a check finds the room",
                    fits.iter().map(|(d, _)| d.as_str()).collect::<Vec<_>>().join(", ")
                ));
                }
                roomy
            };
        if sp1 {
            if let Some(why) = self.sp1_claim_held_back(jid).await {
                return Some(why);
            }
        }
        // The gate's warm-worker credit, should another claim of its backend take it meanwhile: the
        // host-memory check again without it, read now (the card is taken below with nothing
        // awaited in between).
        let uncredited = gate.host_room.filter(|t| t.same_backend == 0).map(|t| {
            let without = HostRoomTerms {
                outstanding: t.outstanding + 1,
                same_backend: 1,
                ..t
            };
            let why = zkminer_prover::engine::worker_pool()
                .and_then(|pool| host_room_refusal(pool, &without, self.max_concurrent()));
            (t.backend, why)
        });
        // Last, with nothing awaited after it: the card, checked and taken at once.
        match self.take_card(jid, gate, &fits, uncredited) {
            Ok(true) => None,
            Ok(false) => Some(
                "no card it fits is free for its proof, nor would its deadline cover waiting for one \
                 (looked at again as a card frees)"
                    .into(),
            ),
            Err(why) => Some(format!(
                "{why}: another witness claim of its backend has taken the warm worker its claim \
                 gate counted on (looked at again as a card frees)"
            )),
        }
    }

    /// How many proofs run here at once, from the brain's latest view of the cards (1 before it).
    fn max_concurrent(&self) -> usize {
        lock(&self.cards).map_or(1, |(_, max)| max)
    }

    #[allow(clippy::too_many_arguments)]
    async fn lock(
        self: &Arc<Self>,
        job: &TrackedJob,
        d: JobDescriptor,
        fetched: &FetchedDescriptor,
        c: Candidate,
        gate: GateOk,
        reopen_count: u8,
        token: &AbortToken,
    ) -> Option<LockCtx> {
        let jid = job.info.job_id;
        let caller = job.info.caller;
        let store = self.store()?;
        // 1. Revalidate the bundle against the host as it is now: the cards' po2 set read again here,
        //    not the one the simulation began with.
        let (s, b, pidf) = (store.clone(), c.bundle, self.program_id_fn());
        match blocking(move || verify_bundle(&s, &b, &pidf)).await {
            Ok(Ok((r, _))) if r == c.record => {}
            Ok(Ok(_)) => {
                self.record_verdict(
                    jid,
                    caller,
                    SkipReason::HostInternal,
                    "the bundle changed under its version",
                )
                .await;
                return None;
            }
            Ok(Err(e)) => {
                self.record_verdict(
                    jid,
                    caller,
                    SkipReason::HostInternal,
                    &format!("revalidation: {e}"),
                )
                .await;
                return None;
            }
            Err(e) => {
                self.record_verdict(
                    jid,
                    caller,
                    SkipReason::HostInternal,
                    &format!("revalidation: {e:#}"),
                )
                .await;
                return None;
            }
        }
        let sp1 = is_sp1_proof_system(d.proofSystemId);
        let po2s = self.job_po2s(sp1).await;
        let Some(profile) = self.host_profile(&po2s, sp1) else {
            tracing::debug!(
                "witness job {}: a worker build is not known; not locked now",
                short(jid)
            );
            return None;
        };
        let reval = revalidate(&c.record, &profile);
        if !reval.is_current() {
            self.record_verdict(
                jid,
                caller,
                SkipReason::HostInternal,
                &format!("the bundle is not current on this host: {reval:?}"),
            )
            .await;
            return None;
        }
        if token.is_aborted() || shutting_down() {
            run::collateral::unreserve(jid);
            return None;
        }
        // The card this claim takes (below) goes back however the claim is not sent; a lock held
        // keeps it (`Phase::Locked`).
        let _card = CardTaken { rt: &**self, jid };
        if let Some(why) = self.lock_held_back(jid, &gate).await {
            // Not the job's doing: a short, deferred verdict, and the bundle stays for the next try.
            tracing::info!(
                "witness job {}: not locked now — {}",
                short(jid),
                zkminer_chain::programs::sanitize_log(&why)
            );
            self.record_verdict(jid, caller, SkipReason::NotAdmitted, &why)
                .await;
            return None;
        }
        // 2. Pin it, before the claim intent is journaled and before the lock is signed, with the
        //    lock instance it is for and the chain time (§15.2: a pin goes only on evidence). The
        //    instance is read at or after the head, so a lagging replica cannot record an earlier
        //    one (a later read's higher count would then look like proof the claim's lock ended).
        let head = self
            .client
            .head_block_cached()
            .await
            .unwrap_or(c.record.created_at_block);
        let reopen_count =
            match with_lane(Lane::Lock, self.client.read_job_record(jid, Some(head))).await {
                Ok((now, _)) if now.status == JOB_STATUS_OPEN && now.prover == Address::ZERO => {
                    now.reopen_count.max(reopen_count)
                }
                Ok(_) => {
                    tracing::info!("witness job {}: no longer Open at the lock", short(jid));
                    return None;
                }
                Err(e) => {
                    tracing::debug!(
                    "witness job {}: its record is unreadable at the lock ({e:#}); not locked now",
                    short(jid)
                );
                    return None;
                }
            };
        // From above: the never-confirmed rule counts the claim-intent age from here, so it must
        // never start early.
        let pinned_at_unix = zkminer_chain::client::chain_now();
        let (s, b) = (store.clone(), c.bundle);
        let pinned = blocking(move || {
            let mut rec = s.pin_record(&b, head)?;
            rec.reopen_count = Some(reopen_count);
            rec.pinned_at_unix = pinned_at_unix;
            s.pin(&rec).map(|()| rec)
        })
        .await;
        let pin = match pinned {
            Ok(Ok(rec)) => rec,
            Ok(Err(e)) => {
                self.record_verdict(
                    jid,
                    caller,
                    SkipReason::HostInternal,
                    &format!("pinning: {e}"),
                )
                .await;
                return None;
            }
            Err(e) => {
                self.record_verdict(
                    jid,
                    caller,
                    SkipReason::HostInternal,
                    &format!("pinning: {e:#}"),
                )
                .await;
                return None;
            }
        };
        tracing::info!(
            "WITNESS-LOCK {}: bundle v{} pinned",
            short(jid),
            c.bundle.version
        );
        // 3. The claim intent, with the bundle it will be proven from.
        let prior = run::journal_has(&self.journal, jid);
        let wref = bundle_ref(&c.bundle);
        let executed: Vec<u8> = c
            .per_po2
            .iter()
            .filter_map(|p| u8::try_from(p.0).ok())
            .collect();
        run::journal_update(&self.journal, |j| {
            j.record_claim_intent(jid, 0, Some(fetched.submit_tx));
            j.record_witness_bundle(jid, wref);
            j.note_measured_po2s(jid, &executed);
        });
        if token.is_aborted() || shutting_down() {
            // Aborted (shutdown, the job taken or cancelled): it no longer waits for room either.
            run::collateral::unreserve(jid);
            self.abandon_intent(jid, c.bundle, prior).await;
            return None;
        }
        // 4. The claimability call again, right before the lock, and the governance gate.
        let quote = match with_lane(
            Lane::Lock,
            self.client.claimability(jid, self.client.address),
        )
        .await
        {
            Ok(q) => q,
            Err(nc) => {
                self.abandon_intent(jid, c.bundle, prior).await;
                tracing::info!(
                    "witness job {}: not claimable at the lock ({nc})",
                    short(jid)
                );
                self.record_verdict(
                    jid,
                    caller,
                    not_claimable_reason(&nc),
                    &format!("at the lock: {nc}"),
                )
                .await;
                return None;
            }
        };
        if quote.price_floor < gate.reservation {
            self.abandon_intent(jid, c.bundle, prior).await;
            self.record_verdict(
                jid,
                caller,
                SkipReason::BelowReservation,
                "the price fell below the reservation",
            )
            .await;
            return None;
        }
        let deadline = zkminer_chain::client::chain_now()
            .saturating_add(gate.window)
            .saturating_add(PROVER_GRACE_SECS);
        if let Err(r) = self.gov.witness_lock_gate(jid, d.proofSystemId, deadline) {
            self.abandon_intent(jid, c.bundle, prior).await;
            self.record_verdict(
                jid,
                caller,
                gate_refusal_reason(&r),
                &format!("at the lock: {r}"),
            )
            .await;
            return None;
        }
        if token.is_aborted() || shutting_down() {
            // Aborted (shutdown, the job taken or cancelled): it no longer waits for room either.
            run::collateral::unreserve(jid);
            self.abandon_intent(jid, c.bundle, prior).await;
            return None;
        }
        if let Some(why) = self.lock_held_back(jid, &gate).await {
            self.abandon_intent(jid, c.bundle, prior).await;
            tracing::info!(
                "witness job {}: not locked now — {}",
                short(jid),
                zkminer_chain::programs::sanitize_log(&why)
            );
            self.record_verdict(jid, caller, SkipReason::NotAdmitted, &why)
                .await;
            return None;
        }
        // The collateral cap once more, deciding and counting the claim in one step: an inline claim
        // may have taken its program's or caller's share since the gate.
        let caps = self.collateral_cap().await;
        let cap = run::collateral::admit(jid, gate.exposure, caps);
        if let Some((reason, why)) = cap_refusal(cap) {
            self.abandon_intent(jid, c.bundle, prior).await;
            tracing::info!("witness job {}: not locked now — {why}", short(jid));
            if cap.is_final() {
                self.record_verdict(jid, caller, reason, &why).await;
            } else {
                self.wait_for_room(
                    jid,
                    caller,
                    CapWait {
                        exposure: gate.exposure,
                        caps,
                        why,
                    },
                    "at the lock",
                )
                .await;
            }
            return None;
        }
        // An SP1 job locks only while the SP1 execute worker that simulated it is the one passing
        // its checks now: one that failed them since (or was replaced) is no witness for the
        // journal the bundle records.
        if is_sp1_proof_system(d.proofSystemId)
            && !lock(&self.sp1_execute_build)
                .as_ref()
                .is_some_and(|b| c.record.worker_builds.contains(b))
        {
            run::collateral::forget(jid);
            self.abandon_intent(jid, c.bundle, prior).await;
            let why = "the SP1 execute worker that simulated it does not pass its checks now";
            tracing::info!("witness job {}: not locked now — {why}", short(jid));
            self.record_verdict(jid, caller, SkipReason::NotAdmitted, why)
                .await;
            return None;
        }
        // A Keccak STARK job's terms once more, on its journal, right before its claim: the claim
        // gates run concurrently (and the inline brain beside them), so the sessions ahead it was
        // priced for may have grown since. Its lock is noted in one step with the check that they
        // have not (`note_lock_if_terms_hold`), so two gates priced on the same table never both
        // claim; the note goes if the claim is not sent.
        if let Some(ps) = keccak_stark_id(d.proofSystemId) {
            if let Err(why) = self.keccak_lock_terms(ps, jid, &d, &c.journal, &gate).await {
                run::collateral::forget(jid);
                self.abandon_intent(jid, c.bundle, prior).await;
                tracing::info!(
                    "witness job {}: not locked now — {}",
                    short(jid),
                    zkminer_chain::programs::sanitize_log(&why.1)
                );
                self.record_verdict(jid, caller, why.0, &why.1).await;
                return None;
            }
        }
        // From here the task holds (or may hold) a lock: no abort reaches it, and it counts against
        // the cards. The abort is checked in the same step (under the task table's lock, as
        // `abort_simulations` fires it): a shutdown that came during the checks above must not see a
        // claim sent after it.
        let aborted = {
            let mut t = lock(&self.tasks);
            match t.get_mut(&jid) {
                Some(t) if !t.token.is_aborted() && !shutting_down() => {
                    t.phase = Phase::Locked;
                    false
                }
                _ => true,
            }
        };
        if aborted {
            run::collateral::forget(jid);
            run::collateral::unreserve(jid);
            run::pq_gate::forget_lock(jid);
            self.abandon_intent(jid, c.bundle, prior).await;
            return None;
        }
        {
            let mut s = self.state.write().await;
            s.add_log(
                LogLevel::Info,
                format!("Claiming witness job {}...", short(jid)),
            );
            // A claim being sent is a lock to come: a stake meanwhile must leave the gas its
            // fulfil needs (`locks_held` counts claim notes), as for an inline claim.
            s.set_job_note(
                jid,
                zkminer_tui::state::JobNoteKind::Claim,
                "claiming: sending the claim transaction",
            );
        }
        // Cleared on every way out of the claim below; the lock is listed by then if it was won.
        let claim_note = ClaimNote {
            state: self.state.clone(),
            jid,
        };
        // A Keccak STARK lock counts with the hash locks the claim gates plan sessions for (inline
        // and witness alike), from its claim until its fact is read back or the lock ends: noted
        // above, with its terms.
        // 5. The claim, alone, exactly as the inline path claims (floors at a mined block, the
        //    high-water mark, the receipt, the re-read of jobs().prover), the machine kept awake
        //    from before it is sent, as there.
        let awake = run::AwakeForClaim::ask();
        let outcome = with_lane(
            Lane::Lock,
            self.client.claim_job_idempotent(jid, gate.reservation),
        )
        .await;
        // A lock won stays awake from here, not from the brain's next count of it.
        if matches!(outcome, Ok(ClaimOutcome::Claimed(_))) {
            awake.landed();
        } else {
            drop(awake);
        }
        let lock_block = match outcome {
            Ok(ClaimOutcome::Claimed(r)) => {
                // The claim landed: its submitter's stretch of reservations ends without a cool-off.
                run::collateral::claimed(jid, gate.exposure.submitter);
                r.block
            }
            Ok(ClaimOutcome::LostRace) => {
                if prior {
                    tracing::warn!("witness job {}: another prover reads as holding it while an earlier claim of ours is unresolved; recovery decides", short(jid));
                    run::request_recovery();
                } else {
                    self.abandon_intent(jid, c.bundle, prior).await;
                    tracing::info!(
                        "witness job {}: claimed by another prover first",
                        short(jid)
                    );
                }
                return None;
            }
            Err(e)
                if e.downcast_ref::<zkminer_chain::revert::ClaimNotSent>()
                    .is_some() =>
            {
                tracing::warn!(
                    "witness job {}: claim not sent ({e:#}); retried later",
                    short(jid)
                );
                self.abandon_intent(jid, c.bundle, prior).await;
                return None;
            }
            Err(e) => {
                if let Some(f) = e.downcast_ref::<zkminer_chain::revert::ClaimFailure>() {
                    if f.definitely_not_locked {
                        let reason = f.reason.clone();
                        self.abandon_intent(jid, c.bundle, prior).await;
                        self.record_verdict(
                            jid,
                            caller,
                            SkipReason::NotClaimable,
                            &format!("claim refused: {reason}"),
                        )
                        .await;
                        return None;
                    }
                }
                // The claim may have mined: keep the intent and the pin; recovery decides from the
                // chain and drives the lock from its pin if it is ours.
                run::journal_update(&self.journal, |j| j.note_claim_unconfirmed(jid));
                tracing::warn!(
                    "witness job {}: claim outcome unconfirmed ({e:#}); kept pinned for recovery",
                    short(jid)
                );
                run::request_recovery();
                return None;
            }
        };
        run::note_lock_block(jid, lock_block);
        // 6. The post-claim view, pinned at or after the lock block: the effective deadline.
        let mut view = with_lane(
            Lane::HeldLock,
            self.client.get_job_status_view_at(jid, lock_block),
        )
        .await;
        for _ in 0..run::DEADLINE_READ_RETRIES {
            if matches!(&view, Ok(v) if run::effective_cutoff(v) != 0) {
                break;
            }
            tokio::time::sleep(run::DEADLINE_READ_RETRY_DELAY).await;
            view = with_lane(
                Lane::HeldLock,
                self.client.get_job_status_view_at(jid, lock_block),
            )
            .await;
        }
        let view = match view {
            Ok(v) if run::effective_cutoff(&v) != 0 => v,
            _ => {
                tracing::warn!("witness job {}: locked at block {lock_block}, deadline unreadable; recovery drives it", short(jid));
                // The receipt proved the lock: its pin and journal entry learn where, so neither ever
                // takes this lock for a claim that did not land.
                self.note_pin_lock(&store, pin, lock_block, reopen_count)
                    .await;
                run::journal_update(&self.journal, |j| {
                    j.note_lock_seen(jid, Some(lock_block), reopen_count)
                });
                run::request_recovery();
                return None;
            }
        };
        let lock_deadline = run::effective_cutoff(&view);
        // The pin learns where the lock was seen, and its instance: a read at or after the block
        // showing another prover, or a higher count, is proof the lock is gone (best effort; without
        // it the pin stays until other evidence).
        self.note_pin_lock(&store, pin, lock_block, view.reopenCount)
            .await;
        let locked_collateral = with_lane(
            Lane::HeldLock,
            self.client.read_job_record(jid, Some(lock_block)),
        )
        .await
        .map(|(r, _)| r.locked_collateral)
        .unwrap_or(0);
        // Only onto the entry the claim's intent wrote: one gone meanwhile was settled by a release
        // (the shutdown's abandon) or recovery, and must not come back as a lock still held.
        let mut settled = false;
        run::journal_update(&self.journal, |j| {
            if !j.entries.contains_key(&jid) {
                settled = true;
                return;
            }
            j.mark_claimed(jid, None, lock_deadline);
            j.note_lock_seen(jid, Some(lock_block), view.reopenCount);
        });
        if settled {
            tracing::info!(
                "witness job {}: its lock was released meanwhile; not tracked",
                short(jid)
            );
            return None;
        }
        {
            let mut s = self.state.write().await;
            s.open_jobs.retain(|j| j.info.job_id != jid);
            let mut info = job.info.clone();
            info.lock_deadline = lock_deadline;
            s.active_jobs.push(TrackedJob {
                info,
                status: MinerJobStatus::Queued,
                current_price: view.currentAuctionPrice.to::<u128>(),
                gpu_bus_id: None,
                prover_backend: String::new(),
                estimated_cycles: c.cycles(),
            });
            s.add_log_logged(
                LogLevel::Success,
                format!("Witness job {} claimed", short(jid)),
            );
            s.clear_job_note(jid, zkminer_tui::state::JobNoteKind::Claim);
        }
        drop(claim_note);
        tracing::info!(
            "WITNESS-LOCK {}: claimed at block {lock_block} (deadline {lock_deadline})",
            short(jid)
        );
        Some(LockCtx {
            job_id: jid,
            caller,
            descriptor: d,
            bundle: c.bundle,
            cycles: c.cycles(),
            execute_peak_bytes: c.per_po2.iter().map(|p| p.3).max().unwrap_or(0),
            record: c.record,
            elf: c.elf,
            lock_block,
            lock_deadline,
            locked_collateral,
            failure: None,
        })
    }

    /// Re-pins `pin` with the block the lock was seen at and its reopen count (best effort).
    async fn note_pin_lock(
        &self,
        store: &Arc<Store>,
        mut pin: PinRecord,
        lock_block: u64,
        reopen_count: u8,
    ) {
        if lock_block == 0
            || (pin.lock_block == lock_block && pin.reopen_count == Some(reopen_count))
        {
            return;
        }
        pin.lock_block = lock_block;
        pin.reopen_count = Some(reopen_count);
        let (s, jid) = (store.clone(), pin.job_id);
        match blocking(move || s.pin(&pin)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(
                "witness lock {}: recording the lock block in its pin failed ({e})",
                short(jid)
            ),
            Err(e) => tracing::warn!(
                "witness lock {}: recording the lock block in its pin failed ({e:#})",
                short(jid)
            ),
        }
    }

    // ── a held lock ───────────────────────────────────────────────────────────

    /// Proves and fulfils a held witness lock; on a failure that is not a hand-back, releases it and
    /// records the post-lock failure (§16).
    async fn run_locked(self: &Arc<Self>, mut l: LockCtx) {
        let jid = l.job_id;
        let caller = l.caller;
        // The lock is ours (a claim that landed, a recovered lock too): the stretch of reservations
        // it was admitted from ends without a cool-off.
        run::collateral::claimed_pending(jid);
        // The miner is abandoning (a second stop, or the drain's budget ran out), or its keep-locks
        // pass is releasing this lock: it releases it once its claim landed. Proving it meanwhile
        // would race that release, and a failure then would be counted against the caller for our
        // own release.
        if run::abandoning() || (run::keep_in_progress() && run::keep_exempt(jid)) {
            tracing::info!(
                "WITNESS-LOCK {}: claimed while the miner abandons — left to its release",
                short(jid)
            );
            return;
        }
        // A lock held and not settled yet counts against its program's and caller's share of the
        // stake, and the stake's (a recovered one too), at what it locked.
        run::collateral::record(
            jid,
            run::collateral::Exposure {
                program: l.descriptor.programId,
                submitter: caller,
                collateral: l
                    .locked_collateral
                    .max(run::collateral::floor().unwrap_or(0)),
            },
        );
        // Where its lock is known (a recovered one's too), so a stake read at or after it is not
        // counted as missing it.
        if l.lock_block != 0 {
            run::collateral::note_lock_block(jid, l.lock_block);
        }
        let link = lock(&self.brain).clone();
        let _slot = link.map(|b| {
            let _ = b.held.send((
                jid,
                l.locked_collateral,
                l.cycles,
                backend_of(l.record.proof_system_id),
            ));
            run::SlotGuard(jid, b.done)
        });
        let result = with_lane(Lane::HeldLock, self.prove_and_fulfil(&mut l)).await;
        run::segment_disk::release(jid);
        let bundle = l.bundle;
        match result {
            Ok(()) => {}
            Err(e) if e.downcast_ref::<run::HandBack>().is_some() => {
                let h = e
                    .downcast_ref::<run::HandBack>()
                    .map(|h| h.0.clone())
                    .unwrap_or_default();
                tracing::warn!(
                    "KEEP: witness lock {} {}",
                    short(jid),
                    zkminer_chain::programs::sanitize_log(&h)
                );
                let mut s = self.state.write().await;
                s.active_jobs.retain(|j| j.info.job_id != jid);
                s.add_log_logged(
                    LogLevel::Warn,
                    format!(
                        "Witness job {} kept: {}",
                        short(jid),
                        zkminer_chain::programs::sanitize_log(&h)
                    ),
                );
                drop(s);
                run::request_recovery();
            }
            Err(e) => {
                let msg = zkminer_chain::programs::sanitize_log(&format!("{e:#}"));
                let failure = l.failure.clone().unwrap_or(LockFailure {
                    slot: None,
                    class: failure_class(&e),
                    caller: true,
                    outside: false,
                });
                tracing::error!(
                    "witness lock {} failed after the lock ({msg}); releasing",
                    short(jid)
                );
                self.state.write().await.add_log_logged(
                    LogLevel::Error,
                    format!("Witness job {} failed: {msg}", short(jid)),
                );
                // Before the release: a restart between the two must not lock the job again.
                self.record_post_lock_failure(jid, caller, &failure).await;
                if run::journal_has(&self.journal, jid) {
                    with_lane(
                        Lane::HeldLock,
                        run::release_and_clean(&self.client, &self.state, &self.journal, jid),
                    )
                    .await;
                } else {
                    self.state
                        .write()
                        .await
                        .active_jobs
                        .retain(|j| j.info.job_id != jid);
                }
                // Released (or gone): the reopen count rose, so the pin goes; the bundle stays a cache
                // (the job's final verdict keeps it from being locked again).
                if !run::journal_has(&self.journal, jid) {
                    if let Some(s) = self.store() {
                        let _ = blocking(move || {
                            s.unpin(bundle.job_id, bundle.descriptor_hash, bundle.prover)
                        })
                        .await;
                    }
                }
            }
        }
    }

    /// A witness lock of `jid` failed after the lock (§16): a final verdict for the job (its bundle
    /// is never locked again, across restarts, until the job is terminal on chain), the caller's tally
    /// when the failure counts against it, and the device's: the distinct callers with a failure of
    /// its class there (a device reaching [`POST_LOCK_DEVICE_LIMIT`] takes no new witness lock). All
    /// kept in the store. Never fed to the host-wide program marks. A lock is counted once: one kept
    /// through a pause or an unreadable lock state after its failure is driven again by later
    /// passes, and each failure counted again took its caller to the limit by itself.
    async fn record_post_lock_failure(&self, jid: B256, caller: Address, f: &LockFailure) {
        let class = f.class;
        let device = f.slot.as_deref().map(device_of_slot);
        self.record_verdict(
            jid,
            caller,
            SkipReason::PostLockFailure,
            &format!("{class:?}"),
        )
        .await;
        let _updating = self.tally_updates.lock().await;
        let counted_once = post_lock_counted_key(jid);
        if self.tally(counted_once).await.0 > 0 {
            tracing::error!(
                "witness lock {}: post-lock failure ({class:?}) again — this lock was counted already",
                short(jid)
            );
            return;
        }
        self.bump_tally(counted_once, true).await;
        let counted = if f.caller {
            let (n, until) = self.bump_tally(caller_tally_key(caller), true).await;
            lock(&self.post_lock_callers).insert(caller, (n, until));
            format!(
                "caller {caller} has {n} in the last {} days{}",
                POST_LOCK_TALLY_TTL_SECS / 86_400,
                if n >= POST_LOCK_CALLER_LIMIT {
                    "; its witness jobs are no longer admitted"
                } else {
                    ""
                }
            )
        } else if f.outside {
            // Counted apart (a worker a guest took over can make a failure read as the host's):
            // every HOST_FAILURES_PER_STRIKE of them one of the caller's.
            let (h, _) = self
                .bump_tally(caller_outside_tally_key(caller), true)
                .await;
            if h % HOST_FAILURES_PER_STRIKE == 0 {
                let (n, until) = self.bump_tally(caller_tally_key(caller), true).await;
                lock(&self.post_lock_callers).insert(caller, (n, until));
                format!(
                    "this host's by the dispatcher's account; the {h}th such of caller {caller}'s \
                     locks in the last {} days, so counted as one of its failures (now {n}){}",
                    POST_LOCK_TALLY_TTL_SECS / 86_400,
                    if n >= POST_LOCK_CALLER_LIMIT {
                        "; its witness jobs are no longer admitted"
                    } else {
                        ""
                    }
                )
            } else {
                format!(
                    "this host's by the dispatcher's account: not counted against caller {caller} \
                     ({h} such in the last {} days; every {HOST_FAILURES_PER_STRIKE} count as one), \
                     nor against the device",
                    POST_LOCK_TALLY_TTL_SECS / 86_400
                )
            }
        } else {
            format!("not counted against caller {caller} (this host's, a quarantined device's or governance's)")
        };
        tracing::error!(
            "witness lock {}: post-lock failure ({class:?}{}) — {counted}",
            short(jid),
            device
                .as_deref()
                .map_or(String::new(), |d| format!(" on {d}")),
        );
        // A device is not at fault for what the host or another program did to its proof.
        if let Some(d) = device.filter(|_| !f.outside) {
            // Each caller counts once per device and class: one caller's guest alone never
            // quarantines a device for everyone.
            let marker = device_caller_tally_key(&d, class, caller);
            let counted_before = self.tally(marker).await.0 > 0;
            self.bump_tally(marker, true).await;
            let (k, _) = self
                .bump_tally(device_tally_key(&d, class), !counted_before)
                .await;
            if k >= POST_LOCK_DEVICE_LIMIT {
                tracing::error!(
                    "PAGE: WITNESS-DEVICE-QUARANTINED {d}: post-lock witness failures of class {class:?} from {k} \
                     callers in the last {} days — it takes no new witness lock until they age out (locks held \
                     keep proving; inline jobs are unaffected)",
                    POST_LOCK_TALLY_TTL_SECS / 86_400
                );
            }
        }
    }

    /// Counts one more post-lock failure in a tally (a store verdict record under a key that is never
    /// a job id; `increment` false only renews it) and returns the count and when it expires: 7 days
    /// from the latest. An expired tally starts again. Without a store, counted in memory.
    async fn bump_tally(&self, key: B256, increment: bool) -> (u8, u64) {
        let now = now_unix();
        let until = now.saturating_add(POST_LOCK_TALLY_TTL_SECS);
        let step = move |prior: u8| {
            if increment {
                prior.saturating_add(1)
            } else {
                prior
            }
        };
        let Some(store) = self.store() else {
            let mut m = lock(&self.tallies);
            let e = m.entry(key).or_insert((0, 0));
            let n = step(tally_count(e.0, e.1, now));
            *e = (n, until);
            return (n, until);
        };
        let result = blocking(move || {
            let prior = store
                .verdict(key)
                .ok()
                .flatten()
                .map_or(0, |v| tally_count(v.attempts, v.expires_at, now));
            let n = step(prior);
            let rec = VerdictRecord {
                job_id: key,
                reason: SkipReason::PostLockFailure,
                attempts: n,
                recorded_at: now,
                expires_at: until,
                wasmtime_version: None,
                count_of: None,
                simulation_failures: 0,
                backoff_verdicts: 0,
            };
            store.put_verdict(&rec).map(|()| n).map_err(|e| (n, e))
        })
        .await;
        match result {
            Ok(Ok(n)) => (n, until),
            Ok(Err((n, e))) => {
                tracing::warn!("witness: a post-lock failure tally was not persisted: {e}");
                (n, until)
            }
            Err(e) => {
                tracing::warn!("witness: a post-lock failure tally was not persisted: {e:#}");
                (u8::from(increment), until)
            }
        }
    }

    /// A post-lock tally's count now and when it expires (0 when there is none, or it expired).
    async fn tally(&self, key: B256) -> (u8, u64) {
        let now = now_unix();
        let Some(store) = self.store() else {
            return lock(&self.tallies)
                .get(&key)
                .map_or((0, 0), |(n, t)| (tally_count(*n, *t, now), *t));
        };
        blocking(move || {
            store.verdict(key).ok().flatten().map_or((0, 0), |v| {
                (tally_count(v.attempts, v.expires_at, now), v.expires_at)
            })
        })
        .await
        .unwrap_or((0, 0))
    }

    /// Whether this host still means to claim a witness job of `caller` (so its reserved room is
    /// kept): the caller is admitted, under the post-lock failure limit, and serving is on. A hold of
    /// the operator's (claims held, paused) keeps it: that is for the moment.
    pub(crate) fn keeps_room(&self, caller: Address, claim_predicate_jobs: bool) -> bool {
        claim_predicate_jobs
            && caller_admitted(&self.witness.callers, caller)
            && self.serving_enabled()
            && self
                .caller_post_lock_failures(caller)
                .is_none_or(|n| n < POST_LOCK_CALLER_LIMIT)
    }

    /// The caller's post-lock failures as last read here (`None` when not read yet).
    fn caller_post_lock_failures(&self, caller: Address) -> Option<u8> {
        let now = now_unix();
        lock(&self.post_lock_callers)
            .get(&caller)
            .map(|(n, t)| tally_count(*n, *t, now))
    }

    /// The caller's post-lock failures read from the store, remembered for routing until the
    /// tally's own expiry.
    async fn caller_post_lock_failures_now(&self, caller: Address) -> u8 {
        let (n, until) = self.tally(caller_tally_key(caller)).await;
        let mut m = lock(&self.post_lock_callers);
        if m.len() >= PER_JOB_CAP {
            m.clear();
        }
        m.insert(caller, (n, until));
        n
    }

    /// The slots among `slots` whose device is quarantined: post-lock witness failures of some class
    /// from [`POST_LOCK_DEVICE_LIMIT`] distinct callers (§16).
    async fn quarantined(&self, slots: &[String]) -> HashSet<String> {
        let mut out = HashSet::new();
        for slot in slots {
            let device = device_of_slot(slot);
            for class in POST_LOCK_CLASSES {
                if self.tally(device_tally_key(&device, class)).await.0 >= POST_LOCK_DEVICE_LIMIT {
                    out.insert(slot.clone());
                    break;
                }
            }
        }
        out
    }

    /// The time a held lock must be proven by: its deadline, or a pending verifier swap's `readyAt`
    /// for its proof system when that comes first (§5.5).
    fn proving_cutoff(&self, l: &LockCtx) -> u64 {
        let ready = self
            .gov
            .state()
            .pending_switch(l.descriptor.proofSystemId)
            .map(|p| p.ready_at);
        proving_cutoff(l.lock_deadline, ready)
    }

    async fn prove_and_fulfil(self: &Arc<Self>, l: &mut LockCtx) -> Result<()> {
        let jid = l.job_id;
        let mut card = run::CardRelease(Some(jid));
        let Some(store) = self.store() else {
            tracing::error!("PAGE: RETENTION-UNAVAILABLE witness lock {} is kept: the retention store is unavailable", short(jid));
            return Err(run::HandBack("the retention store is unavailable".into()).into());
        };
        if let Err(e) =
            run::ensure_deadline_room(l.lock_deadline, run::DEADLINE_FULFILL_MARGIN_SECS)
        {
            if self
                .client
                .job_clock_stopped(l.descriptor.proofSystemId)
                .await
            {
                return Err(
                    run::HandBack(format!("{e:#} while the job's clock is stopped")).into(),
                );
            }
            // No room left before any attempt ran (a lock recovered late): not the caller's.
            l.failure = Some(LockFailure::host(PostLockFailureClass::ProveTimeEstimate));
            return Err(e);
        }
        // Counted with the hash locks the claim gates plan sessions for (a recovered one too).
        if keccak_stark_id(l.descriptor.proofSystemId).is_some() {
            run::pq_gate::note_lock_if_absent(jid);
        }
        run::journal_update(&self.journal, |j| j.mark_proving(jid));
        self.state.write().await.add_log(
            LogLevel::Info,
            format!("Proving witness job {}...", short(jid)),
        );
        // An SP1 bundle simulated under a guest-memory limit above the prove workers' limit now
        // (lowered since the claim: `ZKMINER_SP1_MEASURE_PEAK_BYTES`, less RAM): their execute
        // before the proof may stop the guest the simulation accepted. That is this host's change,
        // so a failure to prove it is the host's, never the caller's or the card's.
        let lowered = held_sp1_limit_lowered(
            is_sp1_proof_system(l.record.proof_system_id),
            l.record.guest_memory_limit,
            zkminer_prover::memory::sp1_prove_worker_memory_limit,
        );
        if let Some((recorded, now)) = lowered {
            tracing::warn!(
                "witness lock {}: its SP1 bundle was simulated under a {recorded}-byte guest-memory \
                 limit, above the prove workers' {now} bytes now; a guest needing more fails its \
                 proof on this host's account (restore the limit, e.g. ZKMINER_SP1_MEASURE_PEAK_BYTES \
                 or the host's RAM, to prove it)",
                short(jid)
            );
        }
        let proved = match self.prove(&store, l).await {
            Ok(p) => p,
            Err(e) => {
                if lowered.is_some() && e.downcast_ref::<run::HandBack>().is_none() {
                    l.failure = Some(LockFailure::host(PostLockFailureClass::ResourceLimit));
                }
                return Err(e);
            }
        };
        card.release();
        self.proof_over(jid);
        let proof = &proved.proof;
        tracing::info!(
            "WITNESS-LOCK {}: proved ({} cycles, {:.1} s)",
            short(jid),
            proof.cycles,
            proof.duration.as_secs_f64()
        );
        self.fulfil(l, proved).await
    }

    /// `jid`'s proof is over: its task holds no card from here ([`Phase::Proved`]), so a claim
    /// waiting for one is looked at again.
    fn proof_over(&self, jid: B256) {
        if let Some(t) = lock(&self.tasks).get_mut(&jid) {
            if t.phase == Phase::Locked {
                t.phase = Phase::Proved;
                t.card = None;
                t.prove_secs = 0;
                t.queued = false;
            }
        }
        self.wake_card_waits();
    }

    /// A bundle problem on a held lock (§15.2): unavailable keeps the lock; missing or corrupt pages
    /// `BUNDLE-MISSING` and keeps it too — recovery's room rule releases it before `D + G` minus the
    /// release margin. Salvage (rebuilding `W`) is not implemented: the lock is released then. A
    /// read that failed only because no image id could be derived just now is unavailability, not a
    /// verdict on the bundle (`derivation_unavailable`).
    fn bundle_trouble(
        &self,
        jid: B256,
        lock_deadline: u64,
        e: &StoreError,
        derivation_unavailable: bool,
    ) -> anyhow::Error {
        if e.is_unavailable() || e.is_full() {
            tracing::error!(
                "PAGE: RETENTION-UNAVAILABLE witness lock {} is kept: {e}",
                short(jid)
            );
        } else if derivation_unavailable {
            tracing::warn!(
                "witness lock {} is kept: its ELF's image id could not be derived just now (no measure worker \
                 came free); retried",
                short(jid)
            );
        } else {
            tracing::error!(
                "PAGE: BUNDLE-MISSING witness lock {} (D+G {lock_deadline}): {e}; kept until its window \
                 closes, then released (no salvage in this release)",
                short(jid)
            );
        }
        run::HandBack(format!("its bundle: {e}")).into()
    }

    /// [`proof_nonce_of`] for a held lock of this prover on this router.
    fn job_proof_nonce(&self, l: &LockCtx) -> Option<[u32; 4]> {
        proof_nonce_of(
            &l.descriptor,
            self.client.chain_id,
            self.client.hemi_prove,
            l.job_id,
            self.client.address,
        )
    }

    /// The segment directory of the witness proof of `jid`: `<root>\<first 16 hex digits>`. The
    /// worker takes its last component and makes it inside its own directory (`<root>\inline\<pid>-
    /// <start>`), which on Windows every Low worker can write (`windows_sandbox::label_env_dirs`):
    /// not one worker's alone, an accepted limit, see there.
    fn segment_dir(&self, jid: B256) -> PathBuf {
        let root = self
            .retention
            .as_ref()
            .map(|r| r.segment_dir.clone())
            .unwrap_or_else(std::env::temp_dir);
        root.join(
            format!("{:x}", jid)
                .trim_start_matches("0x")
                .chars()
                .take(16)
                .collect::<String>(),
        )
    }

    /// Execute, compare, prove (§15.3), only on a card at an executed po2: one whose device is not
    /// quarantined when any such card proves it, else a quarantined one (the quarantine applies to
    /// new locks, §16; a held lock keeps proving). Returns the proof and where it ran. Before every
    /// `Err` that is not a hand-back, `l.failure` says on which slot and how it failed, and whether
    /// the caller's tally counts it (the post-lock tallies).
    async fn prove(self: &Arc<Self>, store: &Arc<Store>, l: &mut LockCtx) -> Result<Proved> {
        use zkminer_prover_protocol::types::{
            GpuMemoryShortage, HostMemoryShortage, ProofDeadlineReached, WorkerProofError,
        };
        let jid = l.job_id;
        let pool = zkminer_prover::engine::worker_pool()
            .ok_or_else(|| anyhow!("no worker pool available"))?;
        let psid = l.descriptor.proofSystemId;
        // The backend its bundle was simulated for (the descriptor's, which recovery checked the
        // record names): an SP1 bundle is proven by the SP1 workers.
        let sp1 = is_sp1_proof_system(l.record.proof_system_id);
        let backend = backend_of(l.record.proof_system_id);
        let proof_nonce = self.job_proof_nonce(l);
        if sp1 && l.record.proof_nonce != proof_nonce {
            // Never proven with a nonce other than the router's: the seal would revert.
            tracing::warn!(
                "witness lock {}: its bundle records the proof nonce {:?}, the job's is {:?}; proving with the job's",
                short(jid),
                l.record.proof_nonce,
                proof_nonce
            );
        }
        let segment_dir = self.segment_dir(jid);
        let (mut attempt, mut host_waits, mut gpu_waits) = (0u32, 0u32, 0u32);
        // The GPU-memory waits the old cap counts (`run::gpu_memory_wait_is_capped`): not those
        // bounded by the deadline or taken while the job clock is held.
        let mut capped_gpu_waits = 0u32;
        let mut excluded: Vec<String> = Vec::new();
        let mut diverged = false;
        let mut warned_no_card = false;
        let mut warned_quarantined = false;
        // Whether a proof attempt of the guest ran on a card (else a release is the host's): not one
        // refused before it started (memory, or no time to start).
        let mut ran = false;
        // The failure of the last attempt that ran the guest, if one did: a later refusal before
        // the start (another program's memory) does not make it the host's.
        let mut guest_failure: Option<LockFailure> = None;
        // Whether a proof attempt was refused for GPU memory: a proof started after such a wait
        // started late, on the host's account.
        let mut waited_for_gpu_memory = false;
        // Whether the job's row shows the GPU-memory wait (cleared at the next dispatch).
        let mut wait_note_up = false;
        // Whether the last attempt found no worker of its backend that can run here (see the
        // decline arm below): a budget that runs out meanwhile is the host's.
        let mut waiting_for_backend = false;
        // After a divergence, the re-versioned bundle is proven on the slot that diverged: it is the
        // one whose execution the new version records.
        let mut only_slot: Option<String> = None;
        loop {
            attempt += 1;
            run::refresh_lock_deadline(
                &self.client,
                &self.state,
                &self.journal,
                jid,
                &mut l.lock_deadline,
            )
            .await;
            let cutoff = self.proving_cutoff(l);
            // A Keccak STARK proof leaves the post-proof reserve (the CPU unit's stage, a simulation
            // pass, the upload and two blocks) off each attempt's budget, as the inline path does;
            // never off the watchdog or the fulfil's budget.
            let reserve = keccak_stark_id(psid).map_or(Duration::ZERO, |_| {
                Duration::from_secs(run::pq_gate::prove_reserve_secs(
                    keccak_stark_bound(&l.descriptor),
                    run::pq_share::running(),
                    run::pq_gate::cores(),
                ))
            });
            let abort_at = match run::deadline_proof_budget(cutoff)
                .map(|b| b.saturating_sub(reserve))
            {
                None => None,
                Some(b) if b < Duration::from_secs(run::MIN_ATTEMPT_BUDGET_SECS) => {
                    if !shutting_down()
                        && cutoff == l.lock_deadline
                        && self.client.job_clock_stopped(psid).await
                    {
                        tokio::time::sleep(run::FULFIL_RETRY_WAIT).await;
                        attempt = attempt.saturating_sub(1);
                        continue;
                    }
                    // Out of time: the caller's guest only if an attempt of it ran, and never when a
                    // verifier swap's readyAt (governance) is what ends the budget, or when the lock
                    // waited for GPU memory (its proof started late on the host's account). An
                    // earlier attempt that ran the guest and failed stands as it was: no wait
                    // forgives it.
                    if waiting_for_backend {
                        run::page_host_release(run::HostCause::Declined, jid);
                    }
                    l.failure = Some(guest_failure.take().unwrap_or(LockFailure {
                        slot: None,
                        class: PostLockFailureClass::ProveTimeEstimate,
                        caller: ran
                            && cutoff == l.lock_deadline
                            && !waited_for_gpu_memory
                            && !waiting_for_backend,
                        outside: false,
                    }));
                    bail!(
                        "abandoning witness lock {} before its {}: only {} s of proving budget left",
                        short(jid),
                        if cutoff < l.lock_deadline { "verifier swap's readyAt" } else { "deadline" },
                        b.as_secs()
                    );
                }
                Some(b) => Some(Instant::now() + b),
            };
            let disabled = run::operator_disabled_slots(&self.state).await;
            // Each card that may prove it, with the size it proves at: a risc0 card's job po2, or
            // SP1's one pseudo-po2 on every SP1 slot.
            let cards: Vec<(String, u8)> = if sp1 {
                self.sp1_slots(false)
                    .await
                    .into_iter()
                    .map(|slot| (slot, SP1_PO2))
                    .collect()
            } else {
                run::current_risc0_cards(&self.state, false)
                    .await
                    .into_iter()
                    .map(|c| (c.slot, c.po2))
                    .collect()
            };
            let all: Vec<(String, u8)> = cards
                .into_iter()
                .filter(|(slot, _)| !disabled.contains(slot))
                .filter(|(slot, _)| only_slot.as_ref().is_none_or(|s| s == slot))
                .collect();
            let slots: Vec<String> = all.iter().map(|(s, _)| s.clone()).collect();
            let quarantined = self.quarantined(&slots).await;
            let executed = halted_po2s(&l.record);
            // The configured cap (`prover.proving_timeout_secs`), not the inline path's tightened
            // estimate: a watchdog kill costs a witness lock its proof. The claim gate admitted the
            // lock only if its realistic estimate (the CPU wrap included) fits this cap; the deadline
            // budget (`abort_at`) still bounds every attempt.
            let timeout = self.proving_timeout();
            // The cards it fits in the time left, fastest first: the dispatcher sends it to no other
            // (none fits: any card, as before).
            // Its estimate on each of its slots goes with it to the card line, where it goes first
            // (`with_card_priority`) except ahead of an inline job that would miss its latest start
            // behind it: that is judged by this estimate.
            // And each slot's estimate without the plan's margin, which bounds the GPU-memory waits
            // (`run::gpu_memory_wait`).
            let (fits, estimates, wait_estimates): (
                Vec<String>,
                HashMap<String, Duration>,
                HashMap<String, Duration>,
            ) = {
                let halted = l
                    .record
                    .po2_results
                    .iter()
                    .filter(|r| r.exit == GuestExit::Halted(0));
                let cycles = halted.map(|r| r.cycles).max().unwrap_or(0);
                let execute_secs = l.record.execute_ms_per_po2.unwrap_or(0).div_ceil(1000);
                let budget =
                    run::deadline_proof_budget(cutoff).map(|b| b.saturating_sub(reserve).as_secs());
                let po2s: Vec<u8> = executed
                    .iter()
                    .filter_map(|p| u8::try_from(*p).ok())
                    .collect();
                let plan = self.plan_for_held(sp1, &po2s).await;
                let (_, fits) = plan.for_job(cycles, execute_secs, timeout.as_secs(), |need| {
                    budget.is_none_or(|b| need <= b)
                });
                let at = |margin: Option<f64>| -> HashMap<String, Duration> {
                    all.iter()
                        .filter_map(|(slot, _)| {
                            let device =
                                zkminer_prover::dispatcher::WorkerPool::slot_benchmark_device(slot);
                            let card = plan.cards.iter().find(|c| c.device == device)?;
                            let secs = estimate_prove_secs(
                                cycles,
                                &card.plan(margin.unwrap_or(plan.margin)),
                                execute_secs,
                            );
                            Some((slot.clone(), Duration::from_secs(secs)))
                        })
                        .collect()
                };
                (
                    fits.into_iter().map(|c| c.device).collect(),
                    at(None),
                    at(Some(1.0)),
                )
            };
            // A card not quarantined first, among those that finish it in the time left (the
            // dispatcher is given only those): else a quarantined one.
            let in_time = |slot: &str| {
                fits.is_empty()
                    || fits.contains(
                        &zkminer_prover::dispatcher::WorkerPool::slot_benchmark_device(slot),
                    )
            };
            let sizes = held_lock_prove_sizes(&all, &quarantined, &executed, in_time);
            if sizes.keys().any(|s| quarantined.contains(s)) && !warned_quarantined {
                warned_quarantined = true;
                tracing::warn!(
                    "witness lock {} is proven on a quarantined device ({:?}): no other card proves it at an \
                     executed po2 in the time left, and the quarantine stops new locks only",
                    short(jid),
                    sizes.keys().collect::<Vec<_>>()
                );
            }
            if sizes.is_empty() {
                if shutting_down() {
                    return Err(run::HandBack(format!(
                        "no enabled card proves at an executed po2 {executed:?}"
                    ))
                    .into());
                }
                if !warned_no_card {
                    warned_no_card = true;
                    tracing::warn!(
                        "witness lock {} waits for a card at an executed po2 {executed:?}{} (it is never proven \
                         at another size); released before its deadline otherwise",
                        short(jid),
                        only_slot.as_ref().map_or(String::new(), |s| format!(" on {s}, where it diverged")),
                    );
                }
                attempt = attempt.saturating_sub(1);
                tokio::time::sleep(run::no_card_wait(run::deadline_proof_budget(cutoff))).await;
                continue;
            }
            let (s, b) = (store.clone(), l.bundle);
            let input_path = match blocking(move || s.w_path(&b)).await? {
                // Absolute: a worker's current directory is not the miner's (on Windows, its own).
                Ok(p) => std::path::absolute(&p).unwrap_or(p),
                Err(e) => return Err(self.bundle_trouble(jid, l.lock_deadline, &e, false)),
            };
            let first = l
                .record
                .po2_results
                .iter()
                .find(|r| r.exit == GuestExit::Halted(0))
                .ok_or_else(|| anyhow!("the bundle has no provable po2"))?;
            let expect_journal = first.journal_sha256.0;
            let wp = WitnessProve {
                input_path: input_path.to_string_lossy().into_owned(),
                prefix: l
                    .record
                    .input_prefix()
                    .map(|p| p.to_vec())
                    .unwrap_or_default(),
                input_sha256: l.record.input_sha256.0,
                w_len: l.record.w_len,
                expect_journal_sha256: first.journal_sha256.0,
                segment_dir: segment_dir.to_string_lossy().into_owned(),
                proof_nonce: proof_nonce.filter(|_| sp1),
                // The cap the simulation ran under: the SP1 worker's execution before the proof
                // stops exactly where it did (a risc0 worker ignores it).
                max_cycles: l.record.max_guest_cycles.filter(|_| sp1),
            };
            run::segment_disk::reserve(
                jid,
                segment_need(l.record.po2_results.iter().map(|r| r.segment_bytes)),
            );
            // The fastest usable card's estimate (a slot it may be proven on now), without the
            // plan's margin, for the GPU-memory waits below.
            let shortest_estimate = wait_estimates
                .iter()
                .filter(|(slot, _)| sizes.contains_key(*slot))
                .map(|(_, d)| *d)
                .min();
            // An SP1 proof has no size to restrict its cards by: the cards the quarantine (or the
            // divergence) leaves out are excluded instead.
            let mut excl = excluded.clone();
            if sp1 {
                for (slot, _) in &all {
                    if !sizes.contains_key(slot) && !excl.contains(slot) {
                        excl.push(slot.clone());
                    }
                }
            }
            let execute_peak = if sp1 { l.execute_peak_bytes } else { 0 };
            let (elf, sizes2, dis, program_id) = (
                l.elf.clone(),
                sizes.clone(),
                disabled.clone(),
                l.record.image_id.0,
            );
            let progress = self.progress_callback(jid);
            // The proof ends as the job's proof system wants it: Groth16, or (a Keccak STARK id) the
            // succinct receipt the Keccak stage re-proves, with its Groth16 wrap for the hybrid.
            let output = run::pq::output_kind(psid);
            if std::mem::take(&mut wait_note_up) {
                self.state
                    .write()
                    .await
                    .clear_job_note(jid, zkminer_tui::state::JobNoteKind::Wait);
            }
            let (res, used) = tokio::task::spawn_blocking(move || {
                // Handed to the worker with the job, on this thread (the one the dispatch runs on).
                let _output = zkminer_prover::dispatcher::OutputKindScope::enter(output);
                let mut used = None;
                let size_on = |slot: &str| sizes2.get(slot).map(|p| vec![*p]).unwrap_or_default();
                let prove = || {
                    pool.prove_witness_min_vram(
                        backend,
                        &elf,
                        &wp,
                        None,
                        Some(timeout),
                        Some(progress),
                        None,
                        &excl,
                        &dis,
                        &mut used,
                        abort_at,
                        // A risc0 card proves only at an executed po2; SP1 sizes nothing.
                        (!sp1).then_some(&size_on as zkminer_prover::dispatcher::SlotPo2<'_>),
                        Some(program_id),
                        zkminer_prover::dispatcher::JobCards {
                            eligible: &fits,
                            order: &fits,
                        },
                        execute_peak,
                    )
                };
                let r = zkminer_prover::dispatcher::with_slot_estimates(estimates, || {
                    zkminer_prover::dispatcher::with_card_priority(prove)
                });
                (r, used)
            })
            .await
            .map_err(|e| anyhow!("prove task panicked: {e}"))?;
            // An attempt the dispatcher typed as this host's, or one that a full segment volume
            // ended (read now, as the inline lifecycle reads it): neither the caller's guest's
            // doing nor its card's.
            let outside = res.as_ref().err().is_some_and(|e| {
                hosts_doing(e)
                    || (!sp1
                        && used.is_some()
                        && run::segment_disk::short_under(
                            &segment_dir,
                            jid,
                            segment_need(l.record.po2_results.iter().map(|r| r.segment_bytes)),
                        ))
            });
            let ran_before = ran;
            ran |= res.as_ref().map_or_else(
                |e| !refused_before_start(e) && !dispatched_nowhere(e, used.as_ref()) && !outside,
                |_| true,
            );
            let on = |class| Some(LockFailure::on(used.clone(), class, &quarantined));
            match res {
                // No card was chosen (its filters left none it may take now): nothing ran, so no
                // attempt is spent; it waits for a card as when none proves at its sizes. Three
                // such refusals in seconds released the lock, a penalty no card or caller earned.
                Err(e) if dispatched_nowhere(&e, used.as_ref()) => {
                    let msg = zkminer_chain::programs::sanitize_log(&format!("{e:#}"));
                    if shutting_down() {
                        return Err(run::HandBack(format!("no card takes it now ({msg})")).into());
                    }
                    if !warned_no_card {
                        warned_no_card = true;
                        tracing::warn!(
                            "witness lock {} waits for a card it may be proven on ({msg}); released \
                             before its deadline otherwise",
                            short(jid)
                        );
                    }
                    attempt = attempt.saturating_sub(1);
                    tokio::time::sleep(run::no_card_wait(run::deadline_proof_budget(cutoff))).await;
                    continue;
                }
                Ok(WitnessProveOutcome::Proved(p)) => {
                    // The worker's word for its proof is checked before anything is built on it:
                    // the journal it proved must be the bundle's (the one it was told to prove),
                    // and a Keccak STARK output's succinct receipt one of this job's claim that
                    // verifies. A worker a guest took over (another requester's, perhaps: it
                    // serves up to 20 proofs) answers otherwise: it is ended, and the lock is
                    // proven again elsewhere, never on the caller's account.
                    let p = match worker_proof_defect(
                        &p,
                        expect_journal,
                        l.descriptor.programId,
                        output,
                    )
                    .await
                    {
                        None => p,
                        Some(why) => {
                            tracing::warn!(
                                "witness lock {}: the proof from {} is refused ({why}); ending that worker",
                                short(jid),
                                used.as_deref().unwrap_or("its worker")
                            );
                            if let Some(k) = used.clone() {
                                let pool = pool.clone();
                                let slot = k.clone();
                                tokio::task::spawn_blocking(move || pool.recycle_slot(&slot));
                                if !excluded.contains(&k) {
                                    excluded.push(k);
                                }
                            }
                            // Not a run of the guest that failed.
                            ran = ran_before;
                            let refused = LockFailure::outside(
                                used.clone(),
                                PostLockFailureClass::ProverCrash,
                            );
                            if attempt < run::MAX_PROVE_ATTEMPTS {
                                continue;
                            }
                            l.failure = Some(guest_failure.take().unwrap_or(refused));
                            bail!(
                                "proving witness lock {} failed after {attempt} attempt(s): the miner refused \
                                 what its worker returned ({why})",
                                short(jid)
                            );
                        }
                    };
                    let on_quarantined = used.as_ref().is_some_and(|s| quarantined.contains(s));
                    return Ok(Proved {
                        proof: p,
                        slot: used,
                        on_quarantined,
                    });
                }
                Ok(WitnessProveOutcome::JournalDiverged(dv)) => {
                    let po2 = used.as_ref().and_then(|s| sizes.get(s)).copied();
                    tracing::error!(
                        "PAGE: JOURNAL-DIVERGED witness lock {}: the proving execute at po2 {po2:?} committed a \
                         {}-byte journal the bundle does not record",
                        short(jid),
                        dv.journal_len
                    );
                    if diverged {
                        l.failure = on(PostLockFailureClass::JournalDiverged);
                        bail!(
                            "a second journal divergence on witness lock {}: releasing",
                            short(jid)
                        );
                    }
                    diverged = true;
                    if let Err(e) = self.reversion(store, l, &dv, po2).await {
                        if e.downcast_ref::<run::HandBack>().is_none() {
                            l.failure = on(PostLockFailureClass::JournalDiverged);
                        }
                        return Err(e);
                    }
                    only_slot = used;
                    attempt = attempt.saturating_sub(1);
                    continue;
                }
                Err(e) => {
                    // Set again below only by a wait for the backend.
                    waiting_for_backend = false;
                    let msg = zkminer_chain::programs::sanitize_log(&format!("{e:#}"));
                    // An attempt refunded below (a kill at a stale cutoff, a wait for GPU memory)
                    // is not the job's failure: it leaves the earlier one as it was.
                    let earlier_failure = guest_failure.clone();
                    if !refused_before_start(&e) && !outside {
                        guest_failure = Some(LockFailure::on(
                            used.clone(),
                            failure_class(&e),
                            &quarantined,
                        ));
                    }
                    if e.downcast_ref::<ProofDeadlineReached>().is_some() {
                        if run::refresh_lock_deadline(
                            &self.client,
                            &self.state,
                            &self.journal,
                            jid,
                            &mut l.lock_deadline,
                        )
                        .await
                            && run::deadline_proof_budget(self.proving_cutoff(l)).is_some_and(|b| {
                                b >= Duration::from_secs(run::MIN_ATTEMPT_BUDGET_SECS)
                            })
                        {
                            guest_failure = earlier_failure;
                            attempt = attempt.saturating_sub(1);
                            continue;
                        }
                        // Refused before it started (no time left to start, after waits that were
                        // not the job's): the host's, unless an earlier attempt ran the guest and
                        // failed.
                        let mut f = if refused_before_start(&e) {
                            guest_failure.take().unwrap_or(LockFailure::host(
                                PostLockFailureClass::ProveTimeEstimate,
                            ))
                        } else {
                            let mut f = LockFailure::on(
                                used.clone(),
                                PostLockFailureClass::ProveTimeEstimate,
                                &quarantined,
                            );
                            // A lock that waited for GPU memory started its proof late, in the
                            // slack the wait spent: an overrun then is not the caller's. (Not an
                            // earlier attempt's guest failure, carried above: that stands.)
                            f.caller &= !waited_for_gpu_memory;
                            f
                        };
                        // A verifier swap's readyAt that ended the budget is governance's.
                        f.caller &= self.proving_cutoff(l) == l.lock_deadline;
                        l.failure = Some(f);
                        bail!(
                            "proving stopped for witness lock {} (deadline): {msg}",
                            short(jid)
                        );
                    }
                    // A worker that declined its backend here ran nothing of the job (typed, built
                    // only for a worker that was sent no guest): never the caller's failure. With
                    // no card of the backend left that can run it (every one declined, by the
                    // dispatcher's own record, or none registered) the attempt does not count
                    // either: the lock is held for one to come back, or released at its release
                    // point by the budget check above as the host's, as in the inline loop.
                    // A card set aside (its workers failed, died or hung in three proofs in a row)
                    // ran nothing of the job either: the same arm, as in the inline loop.
                    let declined_by = e
                        .downcast_ref::<zkminer_prover_protocol::types::WorkerDeclined>()
                        .map(|d| (d.to_string(), d.every_candidate))
                        .or_else(|| {
                            e.downcast_ref::<zkminer_prover_protocol::types::SlotSetAside>()
                                .map(|a| (a.to_string(), a.every_candidate))
                        });
                    // Every card this job may be proved on declined or is set aside, though
                    // another card of the backend may be healthy.
                    let every_candidate = declined_by.as_ref().is_some_and(|d| d.1);
                    let declined = declined_by.map(|d| d.0);
                    if declined.is_some() {
                        guest_failure = earlier_failure.clone();
                    }
                    if (declined.is_some()
                        && (every_candidate || !pool.is_backend_healthy(backend)))
                        || !pool.has_slots(backend)
                    {
                        if shutting_down() {
                            return Err(run::HandBack(format!(
                                "no {backend} worker can run here now"
                            ))
                            .into());
                        }
                        guest_failure = earlier_failure;
                        attempt = attempt.saturating_sub(1);
                        waiting_for_backend = true;
                        let why = declined.unwrap_or_else(|| {
                            "no worker of it is registered on this host".to_string()
                        });
                        run::page_backend_unavailable(backend, jid, &why, l.lock_deadline);
                        self.state.write().await.set_job_note(
                            jid,
                            zkminer_tui::state::JobNoteKind::Wait,
                            format!(
                                "waiting: no {backend} worker can run here now; held until one \
                                 starts again, released before its deadline otherwise"
                            ),
                        );
                        wait_note_up = true;
                        tokio::time::sleep(run::BACKEND_BACK_WAIT).await;
                        continue;
                    }
                    if let Some(shortage) = e.downcast_ref::<GpuMemoryShortage>() {
                        if let Some(k) = used.clone() {
                            if !shortage.ours_in_the_way && !excluded.contains(&k) {
                                excluded.push(k);
                            }
                        }
                        // Not through a stop: the lock is kept for the next start (or released by an
                        // abandon), as one waiting for a card is.
                        if shutting_down() {
                            return Err(run::HandBack(format!(
                                "waiting for GPU memory another program holds ({shortage})"
                            ))
                            .into());
                        }
                        waited_for_gpu_memory = true;
                        // A proof stopped part-way (Windows' eviction) ran the guest: its waits
                        // stay the old cap's, then cost attempts.
                        let estimate = shortest_estimate.filter(|_| shortage.evicted_bytes == 0);
                        // While the job's clock is stopped, its window is not running out: wait
                        // while it is held, and count the credit still coming otherwise, as the
                        // inline loop does (never against a verifier swap's readyAt).
                        let clock = if cutoff == l.lock_deadline {
                            self.client.job_clock_state(psid).await.ok()
                        } else {
                            None
                        };
                        let (held, coming) = clock_credit(clock.as_ref());
                        let left = run::deadline_proof_budget(cutoff)
                            .map(|b| b.saturating_sub(reserve) + coming);
                        let held_wait = held && estimate.is_some();
                        let next = if held_wait {
                            run::GpuMemoryWait::Wait
                        } else {
                            run::gpu_memory_wait(
                                estimate,
                                left,
                                capped_gpu_waits,
                                shortage.ours_in_the_way,
                            )
                        };
                        match next {
                            run::GpuMemoryWait::Wait => {
                                guest_failure = earlier_failure;
                                gpu_waits += 1;
                                if !held_wait
                                    && run::gpu_memory_wait_is_capped(
                                        estimate,
                                        left,
                                        shortage.ours_in_the_way,
                                    )
                                {
                                    capped_gpu_waits += 1;
                                }
                                attempt = attempt.saturating_sub(1);
                                // Once, then about once a minute: the wait can last most of the
                                // window.
                                if gpu_waits % 12 == 1 {
                                    tracing::warn!(
                                        "witness lock {} is waiting for GPU memory, not failing: {shortage} \
                                         Retrying every {}s while the time left covers its estimated proof",
                                        short(jid),
                                        run::GPU_MEMORY_BACKOFF_SECS
                                    );
                                }
                                self.state.write().await.set_job_note(
                                    jid,
                                    zkminer_tui::state::JobNoteKind::Wait,
                                    format!(
                                        "waiting for GPU memory another program holds, checking \
                                         again every {}s",
                                        run::GPU_MEMORY_BACKOFF_SECS
                                    ),
                                );
                                wait_note_up = true;
                                tokio::time::sleep(Duration::from_secs(
                                    run::GPU_MEMORY_BACKOFF_SECS,
                                ))
                                .await;
                                continue;
                            }
                            run::GpuMemoryWait::ReleaseForTime => {
                                // The window no longer covers its proof: released now, while the
                                // release can land. The host's, unless an earlier attempt ran the
                                // guest and failed.
                                l.failure = Some(prove_failure(
                                    &e,
                                    used.clone(),
                                    &quarantined,
                                    guest_failure.take(),
                                    outside,
                                ));
                                bail!(
                                    "releasing witness lock {}: another program held the GPU memory its \
                                     proof needs for as long as its window allowed ({shortage})",
                                    short(jid)
                                );
                            }
                            run::GpuMemoryWait::CapReached => {
                                // Costs an attempt from here, still backed off: a refusal that
                                // clears in seconds must not take the attempts left back to back.
                                if attempt < run::MAX_PROVE_ATTEMPTS {
                                    tokio::time::sleep(Duration::from_secs(
                                        run::GPU_MEMORY_BACKOFF_SECS,
                                    ))
                                    .await;
                                }
                            }
                        }
                    } else if let Some(shortage) = e.downcast_ref::<HostMemoryShortage>() {
                        if !shortage.attempted && host_waits < run::MAX_HOST_MEMORY_WAITS {
                            host_waits += 1;
                            attempt = attempt.saturating_sub(1);
                            tokio::time::sleep(Duration::from_secs(run::HOST_MEMORY_BACKOFF_SECS))
                                .await;
                            continue;
                        }
                    } else if e
                        .downcast_ref::<WorkerProofError>()
                        .is_some_and(|w| w.is_input_mismatch())
                    {
                        // The retained W failed its hash at the worker: check the bundle as §15.2 says.
                        let (s, b, pidf) = (store.clone(), l.bundle, self.program_id_fn());
                        if let Err(se) = blocking(move || verify_bundle(&s, &b, &pidf)).await? {
                            return Err(self.bundle_trouble(jid, l.lock_deadline, &se, false));
                        }
                        l.failure = on(PostLockFailureClass::ProverCrash);
                        bail!("the worker refused the bundle's input although it verifies: {msg}");
                    } else if let Some(k) = used.clone() {
                        if !excluded.contains(&k) {
                            excluded.push(k);
                        }
                    }
                    if attempt < run::MAX_PROVE_ATTEMPTS {
                        tracing::warn!(
                            "witness lock {}: proof attempt {attempt} failed ({msg}); retrying",
                            short(jid)
                        );
                        continue;
                    }
                    l.failure = Some(prove_failure(
                        &e,
                        used.clone(),
                        &quarantined,
                        guest_failure.take(),
                        outside,
                    ));
                    bail!(
                        "proving witness lock {} failed after {attempt} attempt(s): {msg}",
                        short(jid)
                    );
                }
            }
        }
    }

    /// The job's row on the dashboard follows its proof (Queued → Proving, and the card).
    fn progress_callback(&self, jid: B256) -> zkminer_prover::dispatcher::SlotProgress {
        let state = self.state.clone();
        let runtime = tokio::runtime::Handle::current();
        Box::new(
            move |_event: zkminer_prover_protocol::ProveEvent, slot_key: &str| {
                let bus =
                    zkminer_prover::engine::worker_pool().and_then(|p| p.bus_id_for_slot(slot_key));
                let (state, slot_key) = (state.clone(), slot_key.to_string());
                runtime.spawn(async move {
                    let mut st = state.write().await;
                    if let Some(j) = st.active_jobs.iter_mut().find(|j| j.info.job_id == jid) {
                        if matches!(j.status, MinerJobStatus::Queued) {
                            j.status = MinerJobStatus::Proving {
                                progress: 0.0,
                                elapsed_secs: 0,
                            };
                        }
                        j.gpu_bus_id = bus;
                        j.prover_backend = slot_key;
                    }
                });
            },
        )
    }

    /// A journal divergence (§15.3): the new journal is checked against the binding and the
    /// claim-gate limits; if it passes, a new bundle version is written and pinned (the old `W`, by
    /// hard link) and the proof is dispatched again, once, on the slot that diverged. Otherwise `Err`:
    /// the lock is released. A store that cannot write the new version now is §15.2's: the lock is
    /// kept (a hand-back), never released over it.
    ///
    /// After the lock, the DA check is the operator cap alone: the fulfil's nonce rule waits out a
    /// high backlog (§5.5), so a transient DA reading never releases a held lock.
    async fn reversion(
        &self,
        store: &Arc<Store>,
        l: &mut LockCtx,
        dv: &JournalDivergence,
        po2: Option<u8>,
    ) -> Result<()> {
        let jid = l.job_id;
        let po2 = po2.ok_or_else(|| anyhow!("the diverged proof's po2 is unknown"))?;
        let halted = dv.exit_kind == GUEST_EXIT_HALTED && dv.exit_code == 0;
        if !divergence_reusable(halted, dv.journal.len(), dv.journal_len) {
            bail!(
                "the diverged execution is not provable (exit {} code {}, {} bytes)",
                dv.exit_kind,
                dv.exit_code,
                dv.journal_len
            );
        }
        if <[u8; 32]>::from(Sha256::digest(&dv.journal)) != dv.journal_sha256 {
            bail!("the diverged journal does not hash to what the worker reported");
        }
        let sp1 = is_sp1_proof_system(l.record.proof_system_id);
        journal_binding(&l.descriptor, &dv.journal, jid, self.client.address)
            .map_err(|m| anyhow!("the diverged journal does not satisfy the binding ({m})"))?;
        let fulfil = HashedFulfil::from_descriptor(&l.descriptor);
        let seal_spec = fulfil_seal_spec(l.descriptor.proofSystemId).map_err(|e| anyhow!(e))?;
        let est =
            match estimate_fulfil_da_bytes(&self.client, jid, &fulfil, &dv.journal, &seal_spec)
                .await
            {
                Ok(est) => est,
                // An unreadable estimate is the endpoint's, not the journal's: keep the lock.
                Err(e) => {
                    return Err(run::HandBack(format!(
                        "the diverged journal's DA size is unreadable ({e:#})"
                    ))
                    .into())
                }
            };
        if est.estimated_bytes > self.da_policy.cap_bytes() {
            bail!(
                "the diverged journal's fulfil is {} estimated DA bytes, over the {}-byte cap",
                est.estimated_bytes,
                self.da_policy.cap_bytes()
            );
        }
        // A Keccak STARK lock's terms on the new journal, which is the claim its stage uploads: the
        // operator's PQ DA cap, and the stage and upload after the proof in the time left. Another
        // hold (a rate, a fee, the uploader) is transient and does not release a held lock: its
        // stage's own budget decides then.
        let keccak = match keccak_stark_id(l.descriptor.proofSystemId) {
            Some(ps) => {
                // Without this lock's own entry, which the table still holds under the old claim.
                match self
                    .keccak_terms_priced(ps, &l.descriptor, Some(&dv.journal), Some(jid), 0)
                    .await
                {
                    Ok((t, _)) => Some((ps, t.window_secs)),
                    Err((SkipReason::FulfilDaTooLarge, why)) => {
                        bail!("the diverged journal's Keccak STARK fulfil is over the PQ DA cap ({why})")
                    }
                    Err(_) => Some((ps, 0)),
                }
            }
            None => None,
        };
        let after_proof = keccak.map_or(0, |(_, secs)| secs);
        if !sp1
            && !session_cap_admits(
                dv.cycles,
                parse_session_cap(
                    std::env::var("ZKMINER_RISC0_MAX_SESSION_CYCLES")
                        .ok()
                        .as_deref(),
                ),
            )
        {
            bail!(
                "the diverged execution ({} cycles) is over ZKMINER_RISC0_MAX_SESSION_CYCLES",
                dv.cycles
            );
        }
        let execute_secs = l.record.execute_ms_per_po2.unwrap_or(0).div_ceil(1000);
        // On the cards it still fits, as it will be proven (see the prove call's `JobCards`).
        let budget = run::deadline_proof_budget(self.proving_cutoff(l)).map(|b| b.as_secs());
        let (plan, _) = self.plan_for_held(sp1, &[po2]).await.for_job(
            dv.cycles,
            execute_secs,
            self.proving_timeout().as_secs(),
            |need| budget.is_none_or(|b| need <= b),
        );
        let need = estimate_prove_secs(dv.cycles, &plan, execute_secs);
        let need_after = need.saturating_add(after_proof);
        if !watchdog_admits(need, self.proving_timeout().as_secs()) {
            bail!(
                "the diverged execution ({} cycles, ~{need} s) does not fit the {} s proving timeout",
                dv.cycles,
                self.proving_timeout().as_secs()
            );
        }
        if run::deadline_proof_budget(self.proving_cutoff(l))
            .is_some_and(|b| b.as_secs() < need_after)
        {
            bail!(
                "the diverged execution ({} cycles, ~{need} s{}) no longer fits the lock's window",
                dv.cycles,
                if after_proof == 0 {
                    String::new()
                } else {
                    format!(" and {after_proof} s for the Keccak STARK stage and upload")
                }
            );
        }
        let old = l
            .record
            .at(u32::from(po2))
            .cloned()
            .ok_or_else(|| anyhow!("po2 {po2} is not in the bundle"))?;
        let deadline = l.lock_deadline;
        let trouble = |e: &StoreError| self.bundle_trouble(jid, deadline, e, false);
        let (s, b) = (store.clone(), l.bundle);
        let writer = match blocking(move || s.begin_version_from(&b)).await? {
            Ok(w) => w,
            Err(e) => return Err(trouble(&e)),
        };
        let mut record = l.record.clone();
        record.version = writer.version();
        // Written in this build's format: a format-2 record's proof system and nonce already read as
        // what format 2 meant (risc0 Groth16, none).
        record.format_version = zkminer_witness::bundle::BUNDLE_FORMAT_VERSION;
        record.po2_results = vec![Po2Result {
            po2: u32::from(po2),
            journal_hex: hex::encode(&dv.journal),
            journal_sha256: B256::from(dv.journal_sha256),
            cycles: dv.cycles,
            exit: GuestExit::Halted(0),
            segment_bytes: old.segment_bytes,
        }];
        let rec2 = record.clone();
        let new_ref = match blocking(move || writer.finish(&rec2, &descriptor_hash_of_abi)).await? {
            Ok(r) => r,
            Err(e) => return Err(trouble(&e)),
        };
        // The new version's pin keeps the lock evidence of the one it replaces.
        let (s, head) = (
            store.clone(),
            self.client.head_block_cached().await.unwrap_or(0),
        );
        let old_pin = self.pin_of(store, &l.bundle);
        let (reopen_count, lock_block) =
            (old_pin.as_ref().and_then(|p| p.reopen_count), l.lock_block);
        let pinned_at_unix = old_pin
            .as_ref()
            .map_or_else(zkminer_chain::client::chain_now, |p| p.pinned_at_unix);
        let pinned = blocking(move || {
            let mut rec = s.pin_record(&new_ref, head)?;
            rec.reopen_count = reopen_count;
            rec.lock_block = lock_block;
            rec.pinned_at_unix = pinned_at_unix;
            s.pin(&rec)
        })
        .await?;
        if let Err(e) = pinned {
            return Err(trouble(&e));
        }
        let wref = bundle_ref(&new_ref);
        run::journal_update(&self.journal, |j| j.record_witness_bundle(jid, wref));
        tracing::warn!(
            "witness lock {}: re-versioned to bundle v{} at po2 {po2} after the divergence; proving it once more",
            short(jid),
            new_ref.version
        );
        l.bundle = new_ref;
        l.record = record;
        l.cycles = dv.cycles;
        // The lock table carries the claim the stage will upload now, for every other gate's
        // pricing (sessions ahead, a claim in flight).
        if let Some((ps, _)) = keccak {
            run::pq_gate::note_lock(
                jid,
                keccak_claim_key(ps, l.descriptor.programId, &dv.journal),
            );
        }
        Ok(())
    }

    /// The readable pin of `r`'s key, if any.
    fn pin_of(&self, store: &Arc<Store>, r: &BundleRef) -> Option<PinRecord> {
        store.pins().into_iter().find(|p| {
            p.job_id == r.job_id && p.descriptor_hash == r.descriptor_hash && p.prover == r.prover
        })
    }

    /// `fulfillJobHashed` under the DA rules (§5.5), retried by class until the job settles or its
    /// window closes, as the inline fulfil is, and never past a pending verifier swap's `readyAt` for
    /// its proof system (a proof for the old verifier can then only be released): every attempt is
    /// budgeted by [`Self::proving_cutoff`], as the proof was.
    async fn fulfil(self: &Arc<Self>, l: &mut LockCtx, proved: Proved) -> Result<()> {
        let jid = l.job_id;
        let Proved {
            proof,
            slot: proved_on,
            on_quarantined,
        } = proved;
        // A proof the router would refuse is the proving device's failure (the caller's guest's
        // unless that device was quarantined); a fulfil that cannot land in time is the chain's (gas,
        // RPC, blockspace).
        let proof_defect = Some(LockFailure {
            slot: proved_on.clone(),
            class: PostLockFailureClass::Gpu,
            caller: !on_quarantined,
            outside: false,
        });
        if proof.journal.len() > MAX_JOURNAL_BYTES {
            l.failure = proof_defect;
            bail!(
                "the proof's journal is {} bytes, over the cap",
                proof.journal.len()
            );
        }
        if let Err(why) = journal_binding(&l.descriptor, &proof.journal, jid, self.client.address) {
            l.failure = proof_defect;
            bail!("the proof's journal does not satisfy the binding ({why}); releasing instead of publishing it");
        }
        // An SP1 job's seal goes on chain as the worker made it (the verifier hash's 4 bytes are
        // its own prefix: no selector is prepended), held first to what the router and the
        // verifier check before they accept it: its length, its prefix and, under the proof-nonce
        // marker, its nonce word, `getProofNonce(jobId, prover)`.
        if is_sp1_proof_system(l.descriptor.proofSystemId) {
            if let Err(why) = check_sp1_fulfil_seal(&proof.seal, self.job_proof_nonce(l)) {
                l.failure = proof_defect;
                bail!("the SP1 proof's seal would not settle the job ({why}); releasing instead of publishing it");
            }
            let seal = proof.seal.clone();
            return self.send_fulfil(l, &proof, seal, proof_defect).await;
        }
        let keccak = keccak_stark_id(l.descriptor.proofSystemId);
        // Today's Groth16 seal (`risczero.groth16.v1` and the hybrid's Groth16 leg); a single-leg
        // Keccak STARK proof has none (its fulfil carries the adapter's selector).
        let seal = if keccak.is_none_or(|p| p.carries_risc0_groth16()) {
            let selector = run::risc0_seal_selector();
            let mut seal = Vec::with_capacity(selector.len() + proof.seal.len());
            seal.extend_from_slice(&selector);
            seal.extend_from_slice(&proof.seal);
            seal
        } else {
            Vec::new()
        };
        // A Groth16 seal (`risczero.groth16.v1`, and the hybrid's leg) goes on chain as the inline
        // one does: any other length or prefix, or a proof that does not verify for the job's
        // programId and this journal, would revert after the fulfil's gas. Held to all three here,
        // in the miner, before the Keccak stage and the fulfil.
        if keccak.is_none_or(|p| p.carries_risc0_groth16()) {
            let defect = run::fulfil::risc0_onchain_seal_defect(
                l.descriptor.programId,
                &proof.journal,
                &seal,
            )
            .await;
            if let Some(why) = defect {
                l.failure = proof_defect;
                bail!(
                    "the proof's Groth16 seal would not settle the job ({why}); releasing instead \
                     of publishing it"
                );
            }
        }
        if let Some(ps) = keccak {
            // The verifier refusing the fulfil while the registry holds no fact for the claim (an
            // endpoint that answered for a fact not there, a reorg of the fact's block) is no fault
            // of the proof: the session is staged again, once, and the fulfil retried.
            let mut restaged = false;
            loop {
                let staged = self
                    .keccak_stark_stage(l, ps, &proof, seal.clone(), proof_defect.clone())
                    .await?;
                match self
                    .send_fulfil(l, &proof, staged, proof_defect.clone())
                    .await
                {
                    Err(e) if !restaged && e.downcast_ref::<KeccakFactMissing>().is_some() => {
                        tracing::warn!(
                            "witness lock {}: the verifier refused the fulfil and the Facts \
                             registry holds no fact for its claim: staging its session again",
                            short(jid)
                        );
                        restaged = true;
                    }
                    r => return r,
                }
            }
        }
        self.send_fulfil(l, &proof, seal, proof_defect).await
    }

    /// Whether the Facts registry holds the fact for the claim `proof` proves under `ps` (read at
    /// the head); `None` when it cannot be read or `ps` has no verified route.
    async fn keccak_fact_held(
        &self,
        l: &LockCtx,
        ps: ProofSystem,
        proof: &ProofOutput,
    ) -> Option<bool> {
        let route = run::keccak_stark_route(ps)?;
        let claim = run::pq::claim_digest(l.descriptor.programId, &proof.journal);
        match zkminer_chain::pq_session::verified_at(&self.client, route.facts, claim, None).await {
            Ok(block) => Some(block != 0),
            Err(e) => {
                tracing::warn!(
                    "witness lock {}: reading the Keccak STARK fact for claim {claim}: {e:#}",
                    short(l.job_id)
                );
                None
            }
        }
    }

    /// The fulfil itself, once its `proofBytes` (`seal`) are final: see [`Self::fulfil`].
    /// `proof_defect` is how a proof the router refuses is tallied.
    async fn send_fulfil(
        self: &Arc<Self>,
        l: &mut LockCtx,
        proof: &ProofOutput,
        seal: Vec<u8>,
        proof_defect: Option<LockFailure>,
    ) -> Result<()> {
        use zkminer_chain::revert::{FulfilClass, FulfilFailure};
        let jid = l.job_id;
        // A fulfil that cannot land before the window closes (an endpoint down, fees above the
        // ceiling, the DA throttle holding it, a send that is not mined) is the chain's or this
        // host's: nothing of the caller's guest caused it (its levers on the fulfil, journal size,
        // callback gas and extra data, were held to the operator's caps at the claim gate). Counted
        // against the caller, one outage stranding three of its locks cut it off for a week.
        let chain = Some(LockFailure::host(PostLockFailureClass::GasOrRpc));
        run::journal_update(&self.journal, |j| j.mark_fulfilling(jid));
        {
            let mut s = self.state.write().await;
            if let Some(j) = s.active_jobs.iter_mut().find(|j| j.info.job_id == jid) {
                j.status = MinerJobStatus::Submitting;
            }
            s.add_log(
                LogLevel::Info,
                format!("Submitting witness fulfilment for {}...", short(jid)),
            );
        }
        let clear_submitting = |why: &'static str| {
            let state = self.state.clone();
            async move {
                let mut s = state.write().await;
                if let Some(j) = s.active_jobs.iter_mut().find(|j| j.info.job_id == jid) {
                    j.status = MinerJobStatus::Skipped { reason: why.into() };
                }
            }
        };
        let da = FulfilDa {
            rule: NonceRuleConfig::default(),
            backlog: self.backlog.clone(),
        };
        let hashed = HashedFulfil::from_descriptor(&l.descriptor);
        let psid = l.descriptor.proofSystemId;
        let public_values = Bytes::from(proof.journal.clone());
        let seal = Bytes::from(seal);
        // A release because a verifier swap's readyAt comes first is governance's: no caller's.
        let swap_cut = Some(LockFailure::host(PostLockFailureClass::GasOrRpc));
        loop {
            run::refresh_lock_deadline(
                &self.client,
                &self.state,
                &self.journal,
                jid,
                &mut l.lock_deadline,
            )
            .await;
            let min = Duration::from_secs(run::MIN_ATTEMPT_BUDGET_SECS);
            let cutoff = self.proving_cutoff(l);
            let swap = cutoff < l.lock_deadline;
            let budget = match run::deadline_proof_budget(cutoff) {
                None => None,
                Some(b) if b < min && swap => {
                    clear_submitting("verifier swap pending — releasing").await;
                    l.failure = swap_cut.clone();
                    bail!(
                        "a verifier swap for witness lock {}'s proof system is ready in {} s: its proof can only be \
                         released then; releasing",
                        short(jid),
                        b.as_secs()
                    );
                }
                Some(b)
                    if b < min && run::clock_stopped_or_unknown(&self.client, psid, b).await =>
                {
                    if self.client.job_clock_stopped(psid).await {
                        Some(min * 2)
                    } else {
                        Some(b)
                    }
                }
                Some(b) if b < min => {
                    clear_submitting("fulfil window closing — releasing").await;
                    l.failure = chain.clone();
                    bail!(
                        "the fulfil window of witness lock {} is closing ({} s left); releasing",
                        short(jid),
                        b.as_secs()
                    );
                }
                Some(b) => Some(b),
            };
            let sent = self
                .client
                .fulfill_job_hashed(
                    jid,
                    hashed.clone(),
                    public_values.clone(),
                    seal.clone(),
                    budget,
                    Some(l.lock_block),
                    Some(&da),
                )
                .await;
            let e = match sent {
                Ok(()) => break,
                Err(e) => e,
            };
            // A fulfil of ours may still be pending (broadcast, not seen mined). Not so after a
            // mined revert: nothing is out then, the next round is a new transaction, and the two
            // the chain client allows on a guess are for a cause that has passed, which takes time.
            let published_unconfirmed = e
                .downcast_ref::<FulfilFailure>()
                .is_some_and(FulfilFailure::pending_unconfirmed);
            let (class, reason) = match e.downcast_ref::<FulfilFailure>() {
                Some(f) => (f.class, f.reason.clone()),
                None => (
                    FulfilClass::Unknown,
                    zkminer_chain::programs::sanitize_log(&format!("{e:#}")),
                ),
            };
            match class {
                FulfilClass::ProofDefect => {
                    clear_submitting("proof rejected — releasing").await;
                    l.failure = proof_defect.clone();
                    bail!("fulfil rejected ({reason}); releasing");
                }
                FulfilClass::VerifierFailed => match self
                    .client
                    .verifier_failure_has_governance_cause(psid)
                    .await
                {
                    Ok(false) => {
                        clear_submitting("verifier rejected the proof — releasing").await;
                        // A Keccak STARK adapter checks the Facts registry for the claim the host
                        // computed and the CPU unit and the host check already proved: a refusal
                        // without the fact is the session's (staged again by the caller, once), and
                        // with it the single leg has nothing of the proof's left to refuse. Only the
                        // hybrid's Groth16 leg can then be the proof's.
                        if let Some(ps) = keccak_stark_id(psid) {
                            let held = self.keccak_fact_held(l, ps, proof).await;
                            match keccak_verifier_refusal(held, ps.carries_risc0_groth16()) {
                                KeccakRefusal::FactMissing => {
                                    l.failure =
                                        Some(LockFailure::host(PostLockFailureClass::GasOrRpc));
                                    return Err(anyhow::Error::new(KeccakFactMissing));
                                }
                                KeccakRefusal::Host => {
                                    l.failure =
                                        Some(LockFailure::host(PostLockFailureClass::GasOrRpc));
                                    bail!(
                                        "fulfil rejected by the Keccak STARK verifier (VerifierCallFailed, \
                                         no governance cause; the fact for its claim {}); releasing",
                                        if held.is_some() { "is held" } else { "could not be read" }
                                    );
                                }
                                KeccakRefusal::Proof => {}
                            }
                        }
                        l.failure = proof_defect.clone();
                        bail!("fulfil rejected by the verifier (VerifierCallFailed, no governance cause); releasing");
                    }
                    Ok(true) => tracing::warn!(
                        "KEEP: witness lock {} VerifierCallFailed while paused or disabled",
                        short(jid)
                    ),
                    Err(err) => tracing::warn!(
                        "KEEP: witness lock {} VerifierCallFailed, governance unreadable ({err:#})",
                        short(jid)
                    ),
                },
                FulfilClass::Keep => {
                    tracing::warn!("KEEP: witness lock {} fulfil held ({reason})", short(jid))
                }
                FulfilClass::Stale => {
                    tracing::warn!("LOCK-LOST: witness lock {} — {reason}", short(jid));
                    run::journal_update(&self.journal, |j| j.remove(jid));
                    self.client.settle_abandoned_nonce(jid).await;
                    let mut s = self.state.write().await;
                    s.active_jobs.retain(|j| j.info.job_id != jid);
                    drop(s);
                    self.unpin_or_clean(jid, l.bundle, None).await;
                    return Ok(());
                }
                FulfilClass::Late => {
                    tracing::error!(
                        "PAGE: LOCK-LATE: witness lock {} — {reason}; the lock will be slashed",
                        short(jid)
                    );
                    clear_submitting("past the fulfil window").await;
                    l.failure = chain.clone();
                    bail!(
                        "the fulfil window of witness lock {} passed: {reason}",
                        short(jid)
                    );
                }
                FulfilClass::Gas | FulfilClass::Unknown => {
                    tracing::warn!(
                        "witness lock {}: fulfil not settled ({reason}); retrying",
                        short(jid)
                    )
                }
            }
            if shutting_down() && matches!(class, FulfilClass::Keep | FulfilClass::VerifierFailed) {
                clear_submitting("shutdown during a held fulfil").await;
                return Err(
                    run::HandBack(format!("shutdown while the fulfil is held: {reason}")).into(),
                );
            }
            let cutoff = self.proving_cutoff(l);
            if cutoff < l.lock_deadline
                && run::deadline_proof_budget(cutoff)
                    .is_some_and(|b| b <= run::FULFIL_RETRY_WAIT + min)
            {
                clear_submitting("verifier swap pending — releasing").await;
                l.failure = swap_cut.clone();
                bail!("a verifier swap for witness lock {}'s proof system is ready before a retry could land; releasing", short(jid));
            }
            match run::deadline_proof_budget(l.lock_deadline) {
                Some(b) if b <= run::FULFIL_RETRY_WAIT + min => {
                    if run::refresh_lock_deadline(
                        &self.client,
                        &self.state,
                        &self.journal,
                        jid,
                        &mut l.lock_deadline,
                    )
                    .await
                    {
                        continue;
                    }
                    if run::clock_stopped_or_unknown(&self.client, psid, b).await {
                        tokio::time::sleep(run::FULFIL_RETRY_WAIT).await;
                        continue;
                    }
                    clear_submitting("fulfil window closing — releasing").await;
                    l.failure = chain.clone();
                    bail!(
                        "the fulfil window of witness lock {} is closing; releasing",
                        short(jid)
                    );
                }
                _ if published_unconfirmed => tokio::time::sleep(Duration::from_secs(1)).await,
                _ => tokio::time::sleep(run::FULFIL_RETRY_WAIT).await,
            }
        }
        // Settled.
        run::journal_update(&self.journal, |j| j.remove(jid));
        {
            let mut s = self.state.write().await;
            // Into the history (bounded there) with what the fulfil's JobFulfilled log paid.
            s.record_finished(
                jid,
                MinerJobStatus::Fulfilled {
                    payout: run::fulfil_payout(jid),
                },
            );
            s.active_jobs.retain(|j| j.info.job_id != jid);
            s.add_log_logged(
                LogLevel::Success,
                format!("Witness job {} fulfilled on-chain", short(jid)),
            );
        }
        tracing::info!(
            "WITNESS-LOCK {}: fulfilled with fulfillJobHashed",
            short(jid)
        );
        {
            let mut f = lock(&self.fulfilled);
            if f.len() >= PER_JOB_CAP {
                f.clear();
            }
            f.insert(jid);
        }
        // Read at or after the head the fulfil was mined by, not the lock's block: a replica behind
        // the fulfil shows the job still locked by us, and the pin was left to a pass that drove
        // the job again, proof and fulfil, to a LOCK-LOST (and, behind a replica that still lagged,
        // a reverted fulfil).
        let mined_by = self
            .client
            .head_block_cached()
            .await
            .unwrap_or(0)
            .max(l.lock_block);
        self.unpin_or_clean(jid, l.bundle, Some(mined_by)).await;
        Ok(())
    }

    /// A Keccak STARK lock's stage between its proof and its fulfil, as the inline path runs it
    /// (`run::pq_share::keccak_stark_stage`, one stage and one session per claim, resumed from the
    /// seal `pq-seals/<job>` recorded before a restart): the CPU unit re-proves the succinct
    /// receipt, the host checks and encodes it, the session goes to the Facts registry from an
    /// uploader key, and the fact is read back. Returns the fulfil's `proofBytes` (the single leg's
    /// selector, or `groth16_seal`, the hybrid's checked 260-byte seal). Before every `Err` that is
    /// not a hand-back, `l.failure` says how it failed: this host's (the CPU unit, the upload, the
    /// time left), never the caller's.
    async fn keccak_stark_stage(
        &self,
        l: &mut LockCtx,
        ps: ProofSystem,
        proof: &ProofOutput,
        groth16_seal: Vec<u8>,
        proof_defect: Option<LockFailure>,
    ) -> Result<Vec<u8>> {
        let jid = l.job_id;
        let host = |class| Some(LockFailure::host(class));
        let Some(pool) = zkminer_prover::engine::worker_pool() else {
            l.failure = host(PostLockFailureClass::ProverCrash);
            bail!("no worker pool for the Keccak STARK stage");
        };
        let Some(route) = run::keccak_stark_route(ps) else {
            l.failure = host(PostLockFailureClass::GasOrRpc);
            bail!("{} is no longer verified: releasing", ps.label());
        };
        let Some(succinct) = proof.succinct.clone() else {
            l.failure = host(PostLockFailureClass::ProverCrash);
            bail!("the risc0 worker returned no succinct receipt for the Keccak STARK stage");
        };
        let budget =
            run::deadline_proof_budget(self.proving_cutoff(l)).unwrap_or(Duration::from_secs(3600));
        // The fulfil keeps its own minimum attempt after the session.
        let reserve = Duration::from_secs(2 * run::MIN_ATTEMPT_BUDGET_SECS);
        if budget <= reserve + Duration::from_secs(60) {
            l.failure = host(PostLockFailureClass::ProveTimeEstimate);
            bail!(
                "{} s left before the release cutoff, too little for the Keccak STARK stage",
                budget.as_secs()
            );
        }
        // As the inline lifecycle's: a deadline a sleep of the machine counts against.
        let stage_deadline = zkminer_prover::slept::Deadline::after(budget - reserve);
        self.state.write().await.set_job_note(
            jid,
            zkminer_tui::state::JobNoteKind::Submit,
            "Keccak STARK: re-proving on the CPU and uploading the session",
        );
        let started = Instant::now();
        let staged = run::pq_share::keccak_stark_stage(
            pool,
            &self.client,
            jid,
            ps,
            route,
            l.descriptor.programId,
            &proof.journal,
            succinct,
            &groth16_seal,
            keccak_stark_bound(&l.descriptor),
            stage_deadline,
        )
        .await;
        match staged {
            Ok((proof_bytes, report, served)) => {
                run::pq_share::note_stage_done(
                    jid,
                    ps,
                    served,
                    &report,
                    proof.duration,
                    started.elapsed(),
                );
                tracing::info!(
                    "WITNESS-LOCK {}: Keccak STARK fact for its claim at block {}",
                    short(jid),
                    report.fact_block
                );
                Ok(proof_bytes)
            }
            // A stopped clock or an unreadable lock keeps it (`run::HandBack`).
            Err(e) if e.downcast_ref::<run::HandBack>().is_some() => Err(e),
            // The receipt the worker returned is at fault (the unit refused it, or what it made of
            // it does not prove the job's claim): a defect of the proof, tallied as one (the
            // proving card's, and the caller's guest's unless that card was quarantined).
            Err(e) if run::pq::is_receipt_defect(&e) => {
                l.failure = proof_defect;
                Err(e.context("the Keccak STARK stage"))
            }
            Err(e) => {
                l.failure = host(PostLockFailureClass::GasOrRpc);
                Err(e.context("the Keccak STARK stage"))
            }
        }
    }

    /// After a lock ended: on an authoritative terminal read, unpin and delete the job's bundles
    /// (§15.2); otherwise only unpin once the job reads Open or another prover's (our lock is gone).
    /// A read that fails leaves everything to the next store pass.
    async fn unpin_or_clean(&self, jid: B256, bundle: BundleRef, min_block: Option<u64>) {
        let Some(store) = self.store() else { return };
        for i in 0..TERMINAL_READS {
            let Ok((rec, at)) =
                with_lane(Lane::HeldLock, self.client.read_job_record(jid, min_block)).await
            else {
                return;
            };
            if let Some(state) = terminal_state(&rec) {
                self.delete_terminal(&store, jid, state, at).await;
                return;
            }
            if rec.prover != self.client.address || rec.status == JOB_STATUS_OPEN {
                let s = store.clone();
                if let Ok(Ok(true)) =
                    blocking(move || s.unpin(bundle.job_id, bundle.descriptor_hash, bundle.prover))
                        .await
                {
                    tracing::info!(
                        "witness job {}: unpinned (our lock ended; the bundle stays a cache)",
                        short(jid)
                    );
                }
                return;
            }
            // Still Locked by us on this replica: a fulfil just mined may not show yet.
            if i + 1 < TERMINAL_READS {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }

    /// Unpins every pin of a terminal job and deletes its bundles.
    async fn delete_terminal(
        &self,
        store: &Arc<Store>,
        jid: B256,
        state: TerminalState,
        read_at_block: u64,
    ) {
        let s = store.clone();
        let result = blocking(move || {
            for p in s.pins().into_iter().filter(|p| p.job_id == jid) {
                s.unpin(p.job_id, p.descriptor_hash, p.prover)?;
            }
            s.delete_job(
                jid,
                &TerminalProof {
                    job_id: jid,
                    state,
                    read_at_block,
                },
            )
        })
        .await;
        match result {
            Ok(Ok(r)) => tracing::info!(
                "WITNESS-LOCK {}: bundle deleted ({state:?} at block {read_at_block}; {} version(s), {} bytes)",
                short(jid),
                r.versions_removed,
                r.freed.bytes
            ),
            Ok(Err(e)) => tracing::warn!("witness job {}: deleting its bundle failed ({e}); the store pass retries", short(jid)),
            Err(e) => tracing::warn!("witness job {}: deleting its bundle failed ({e:#})", short(jid)),
        }
    }

    // ── recovery ──────────────────────────────────────────────────────────────

    /// Re-drives a witness lock of ours from its bundle (single flight). `false` when a task owns it,
    /// or once shutdown has begun (held locks are then the drain's: a lock re-driven during the drain
    /// would race its release). Until its bundle is found and pinned, eviction waits for it (§15.2).
    pub(crate) fn drive_recovered(self: &Arc<Self>, jid: B256) -> bool {
        if self.stopping() {
            return false;
        }
        // Fulfilled here: a read that shows it locked by us is a replica behind the fulfil.
        if lock(&self.fulfilled).contains(&jid) {
            tracing::debug!(
                "witness lock {}: fulfilled here; not driven again on a read that lags it",
                short(jid)
            );
            return false;
        }
        {
            let mut t = lock(&self.tasks);
            if t.contains_key(&jid) {
                return false;
            }
            t.insert(jid, Task::new(AbortToken::new(), Phase::Locked));
        }
        lock(&self.unpinned_recoveries).insert(jid);
        let rt = self.clone();
        tokio::spawn(async move {
            let _entry = TaskEntry {
                rt: rt.clone(),
                job_id: jid,
            };
            if let Some(l) = with_lane(Lane::HeldLock, rt.recover_lock(jid)).await {
                rt.run_locked(l).await;
            }
        });
        true
    }

    /// A recovered lock needs no more protection from eviction: pinned, gone, or its bundle missing.
    fn recovery_resolved(&self, jid: B256) {
        lock(&self.unpinned_recoveries).remove(&jid);
    }

    /// A held witness lock's context, from the store (§15.2): the pin, else the journal's bundle
    /// reference, else the store's latest version for (job, descriptor, prover) — the store is the
    /// authoritative index, and a lock whose pin is unreadable or gone is proven from what the store
    /// holds; its descriptor, ELF, po2 set and journals come from the bundle, never from the chain or
    /// the lock journal. The version proven is pinned (again) with the lock's evidence.
    async fn recover_lock(self: &Arc<Self>, jid: B256) -> Option<LockCtx> {
        let us = self.client.address;
        let (rec, at) = self.client.read_job_record(jid, None).await.ok()?;
        if rec.prover != us || rec.status != JOB_STATUS_LOCKED {
            self.recovery_resolved(jid);
            return None;
        }
        let Some(store) = self.store() else {
            tracing::error!(
                "PAGE: RETENTION-UNAVAILABLE witness lock {} is kept: the retention store is unavailable; \
                 it is released only as its window closes",
                short(jid)
            );
            return None;
        };
        let pin = store
            .pins()
            .into_iter()
            .filter(|p| {
                p.job_id == jid && p.prover == us && p.descriptor_hash == rec.descriptor_hash
            })
            .max_by_key(|p| p.bundle_version);
        let pinned = pin
            .as_ref()
            .map(|p| BundleKey::of_pin(p).at(p.bundle_version));
        let from_journal = lock(&self.journal)
            .witness_bundle(jid)
            .filter(|w| w.prover == us && w.descriptor_hash == rec.descriptor_hash)
            .map(|w| BundleKey::new(w.job_id, w.descriptor_hash, w.prover).at(w.version));
        let (s, pidf) = (store.clone(), self.program_id_fn());
        let unavailable_before = self.image_id_unavailable.load(Ordering::SeqCst);
        let dh = rec.descriptor_hash;
        let verified = blocking(move || {
            let mut tried = Vec::new();
            let mut last: Option<StoreError> = None;
            for r in [pinned, from_journal].into_iter().flatten() {
                if tried.contains(&r) {
                    continue;
                }
                tried.push(r);
                match verify_bundle(&s, &r, &pidf) {
                    Ok((record, elf)) => return Ok((r, record, elf)),
                    // An unavailable store is not a reason to look elsewhere.
                    Err(e) if e.is_unavailable() => return Err(e),
                    Err(e) => last = Some(e),
                }
            }
            match s.latest(jid, dh, us) {
                Ok(r) if !tried.contains(&r) => {
                    verify_bundle(&s, &r, &pidf).map(|(record, elf)| (r, record, elf))
                }
                // The latest is one already tried, and its failure (set when it was) is the answer.
                Ok(r) => Err(last.unwrap_or_else(|| StoreError::Missing {
                    path: s.root().join(format!("v{}", r.version)),
                })),
                Err(e) => Err(last.unwrap_or(e)),
            }
        })
        .await
        .ok()?;
        let (bref, record, elf) = match verified {
            Ok(v) => v,
            Err(e) => {
                let derivation = e.is_corrupt()
                    && self.image_id_unavailable.load(Ordering::SeqCst) != unavailable_before;
                let _ = self.bundle_trouble(
                    jid,
                    rec.lock_deadline.saturating_add(PROVER_GRACE_SECS),
                    &e,
                    derivation,
                );
                if !(e.is_unavailable() || e.is_full() || derivation) {
                    if e.is_missing() {
                        tracing::error!(
                            "PAGE: BUNDLE-MISSING witness lock {} (D+G {}) has no bundle in the store at {}: kept until \
                             its window closes, then released",
                            short(jid),
                            rec.lock_deadline.saturating_add(PROVER_GRACE_SECS),
                            store.root().display()
                        );
                    }
                    // Nothing in the store to protect for it.
                    self.recovery_resolved(jid);
                }
                return None;
            }
        };
        let descriptor = hex::decode(&record.descriptor_hex)
            .ok()
            .and_then(|b| JobDescriptor::abi_decode(&b).ok())?;
        if compute_descriptor_hash(&descriptor) != rec.descriptor_hash
            || record.proof_system_id != descriptor.proofSystemId
        {
            tracing::error!(
                "PAGE: BUNDLE-MISSING witness lock {}: its bundle's descriptor (or proof system) is \
                 not the job's",
                short(jid)
            );
            self.recovery_resolved(jid);
            return None;
        }
        // Its backend, which the claim gates read (`sp1_claim_held_back`): a recovered lock was
        // never classified here.
        self.note_job_system(jid, record.proof_system_id);
        // Pin what is proven, with the lock's evidence (a read here shows it ours and Locked at `at`).
        let needs_pin = pin.as_ref().is_none_or(|p| {
            p.bundle_version != bref.version
                || p.lock_block == 0
                || p.reopen_count != Some(rec.reopen_count)
        });
        if needs_pin {
            let (s, b) = (store.clone(), bref);
            let reopen = rec.reopen_count;
            let pinned_at_unix = pin
                .as_ref()
                .map_or_else(zkminer_chain::client::chain_now, |p| p.pinned_at_unix);
            let res = blocking(move || {
                let mut r = s.pin_record(&b, at)?;
                r.reopen_count = Some(reopen);
                r.lock_block = at;
                r.pinned_at_unix = pinned_at_unix;
                s.pin(&r)
            })
            .await;
            match res {
                Ok(Ok(())) => {
                    if pin.is_none() {
                        tracing::warn!("witness lock {}: had no readable pin; pinned bundle v{} from the store", short(jid), bref.version);
                    }
                    self.recovery_resolved(jid);
                }
                Ok(Err(e)) => tracing::warn!(
                    "witness lock {}: pinning its bundle failed ({e}); eviction waits",
                    short(jid)
                ),
                Err(e) => tracing::warn!(
                    "witness lock {}: pinning its bundle failed ({e:#}); eviction waits",
                    short(jid)
                ),
            }
        } else {
            self.recovery_resolved(jid);
        }
        let view = self.client.get_job_status_view_at(jid, at).await.ok()?;
        let lock_deadline = run::effective_cutoff(&view);
        let wref = bundle_ref(&bref);
        run::journal_update(&self.journal, |j| {
            if !j.entries.contains_key(&jid) {
                j.mark_claimed(jid, None, lock_deadline);
            }
            j.record_witness_bundle(jid, wref);
            j.note_lock_seen(jid, Some(at), view.reopenCount);
        });
        let cycles = record
            .po2_results
            .iter()
            .map(|r| r.cycles)
            .max()
            .unwrap_or(0);
        {
            let mut s = self.state.write().await;
            if !s.active_jobs.iter().any(|j| j.info.job_id == jid) {
                s.active_jobs.push(TrackedJob {
                    info: zkminer_chain::jobs::JobInfo {
                        job_id: jid,
                        program_id: descriptor.programId,
                        caller: rec.caller,
                        status: rec.status,
                        reopen_count: rec.reopen_count,
                        descriptor_hash: rec.descriptor_hash,
                        lock_deadline,
                        prover: rec.prover,
                        locked_collateral: rec.locked_collateral,
                        fulfillment_timeout: rec.fulfillment_timeout,
                        ..Default::default()
                    },
                    status: MinerJobStatus::Queued,
                    current_price: rec.settled_price,
                    gpu_bus_id: None,
                    prover_backend: String::new(),
                    estimated_cycles: cycles,
                });
            }
        }
        tracing::info!(
            "WITNESS-LOCK {}: recovered from bundle v{}; re-driving",
            short(jid),
            bref.version
        );
        let execute_peak_bytes = if is_sp1_proof_system(record.proof_system_id) {
            sp1_bundle_peak(
                record.execute_peak_bytes,
                self.witness.sp1_execute_memory_bytes,
            )
        } else {
            0
        };
        Some(LockCtx {
            job_id: jid,
            caller: rec.caller,
            descriptor,
            bundle: bref,
            record,
            elf,
            lock_block: at,
            lock_deadline,
            locked_collateral: 0,
            cycles,
            execute_peak_bytes,
            failure: None,
        })
    }

    async fn store_pass_loop(self: Arc<Self>) {
        loop {
            if self.stopping() {
                return;
            }
            if !self.store_pass_running.swap(true, Ordering::SeqCst) {
                self.store_pass().await;
                // What the store holds now, for the next open ([`load_store_held`]).
                if let (Some(s), Some(r)) = (self.store(), self.retention.as_ref()) {
                    if !s.is_poisoned() {
                        save_store_held(&store_held_path(), &r.store_uuid, s.usage().inodes);
                    }
                }
                self.store_pass_running.store(false, Ordering::SeqCst);
            }
            tokio::time::sleep(STORE_PASS_EVERY).await;
        }
    }

    /// The store's reconciliation with the chain (§15.2): drive held witness locks, unpin locks that
    /// provably ended ([`pin_lock_gone`]), delete bundles of terminal jobs, and once a complete pass
    /// has run and the brain's recovery has handed over (and this runtime pinned) every witness lock,
    /// enable eviction and evict; page a low or unavailable store. Reads for pins (possible held
    /// locks) go in the held-lock lane; reads for unpinned bundles in the pre-claim lane.
    async fn store_pass(self: &Arc<Self>) {
        if self.store().is_none() {
            self.open_store().await;
        }
        let Some(store) = self.store() else { return };
        let us = self.client.address;
        if store.is_poisoned() {
            tracing::error!(
                "PAGE: RETENTION-UNAVAILABLE the retention store is poisoned (a write failed after it became \
                 visible): held witness locks are still proven from their pinned bundles (every byte re-verified); \
                 nothing is pinned, unpinned, deleted or evicted, and no new witness lock is taken until the \
                 miner restarts — check the disk"
            );
            let owned = self.owned_jobs();
            for pin in store
                .pins()
                .into_iter()
                .filter(|p| p.prover == us && !owned.contains(&p.job_id))
            {
                if let Ok((rec, _)) = with_lane(
                    Lane::HeldLock,
                    self.client.read_job_record(pin.job_id, None),
                )
                .await
                {
                    if rec.prover == us
                        && rec.status == JOB_STATUS_LOCKED
                        && !kept_through_pause(pin.job_id)
                        && self.drive_recovered(pin.job_id)
                    {
                        tracing::info!(
                            "witness lock {}: held, re-driven from its pinned bundle",
                            short(pin.job_id)
                        );
                    }
                }
            }
            return;
        }
        let s = store.clone();
        let scan = match blocking(move || s.scan()).await {
            Ok(Ok(scan)) => scan,
            Ok(Err(e)) => {
                tracing::error!("PAGE: RETENTION-UNAVAILABLE the retention store scan failed ({e}): every witness lock is kept");
                return;
            }
            Err(e) => {
                tracing::error!(
                    "PAGE: RETENTION-UNAVAILABLE the retention store scan failed ({e:#})"
                );
                return;
            }
        };
        let mut complete = scan.unreadable_pins.is_empty();
        for k in &scan.unreadable_pins {
            tracing::error!(
                "PAGE: BUNDLE-MISSING the pin of witness job {} cannot be read; its bundles are kept (a held lock \
                 is proven from the store's latest version)",
                short(k.job_id)
            );
        }
        let mut reads = 0usize;
        let owned = self.owned_jobs();
        let mut pinned_jobs: HashSet<B256> = HashSet::new();
        for pin in &scan.pins {
            pinned_jobs.insert(pin.job_id);
            if owned.contains(&pin.job_id) {
                continue;
            }
            if reads >= STORE_PASS_MAX_READS {
                complete = false;
                break;
            }
            reads += 1;
            // At or after the pin's block (and the lock's): an earlier replica says nothing about it.
            let min_block = pin.pinned_at_block.max(pin.lock_block);
            let Ok((rec, at)) = with_lane(
                Lane::HeldLock,
                self.client.read_job_record(pin.job_id, Some(min_block)),
            )
            .await
            else {
                complete = false;
                continue;
            };
            if rec.prover == us && rec.status == JOB_STATUS_LOCKED && pin.prover == us {
                if kept_through_pause(pin.job_id) {
                    tracing::debug!(
                        "witness lock {}: kept through the pause after its failure; driven again \
                         after the lift",
                        short(pin.job_id)
                    );
                } else if self.drive_recovered(pin.job_id) {
                    tracing::info!(
                        "witness lock {}: held, found by the store pass; re-driving",
                        short(pin.job_id)
                    );
                }
            } else if let Some(state) = terminal_state(&rec) {
                self.delete_terminal(&store, pin.job_id, state, at).await;
            } else {
                let facts = PinFacts {
                    reopen_count: pin.reopen_count,
                    lock_block: pin.lock_block,
                    pinned_at_block: pin.pinned_at_block,
                    pinned_at_unix: pin.pinned_at_unix,
                };
                let mut read = PinRead {
                    status: rec.status,
                    prover: rec.prover,
                    reopen_count: rec.reopen_count,
                    at_block: at,
                    at_timestamp: None,
                };
                // A claim never confirmed: the read counts only if its own block was mined late enough.
                if pin_read_needs_time(&facts, &read, us) {
                    read.at_timestamp = with_lane(Lane::HeldLock, self.client.block_timestamp(at))
                        .await
                        .ok();
                }
                if pin_lock_gone(&facts, &read, us, run::CLAIM_INTENT_MAX_AGE_SECS) {
                    let (s, p) = (store.clone(), pin.clone());
                    if let Ok(Ok(true)) =
                        blocking(move || s.unpin(p.job_id, p.descriptor_hash, p.prover)).await
                    {
                        tracing::info!(
                            "witness job {}: unpinned (status {}, prover {}, reopen {}): the lock it was taken for is \
                             gone; the bundle stays a cache",
                            short(pin.job_id),
                            rec.status,
                            rec.prover,
                            rec.reopen_count
                        );
                    }
                } else {
                    tracing::debug!(
                        "witness job {}: pin kept (status {}, prover {}): no proof yet that its lock is gone",
                        short(pin.job_id),
                        rec.status,
                        rec.prover
                    );
                }
            }
        }
        // Bundles of jobs with no pin: deleted once their job is terminal (bounded per pass).
        let mut unpinned: Vec<B256> = scan
            .bundles
            .iter()
            .map(|m| m.bundle.job_id)
            .filter(|j| !pinned_jobs.contains(j) && !owned.contains(j))
            .collect();
        unpinned.sort();
        unpinned.dedup();
        for jid in unpinned {
            if reads >= STORE_PASS_MAX_READS {
                break;
            }
            reads += 1;
            if let Ok((rec, at)) =
                with_lane(Lane::PreClaim, self.client.read_job_record(jid, None)).await
            {
                if let Some(state) = terminal_state(&rec) {
                    self.delete_terminal(&store, jid, state, at).await;
                }
            }
        }
        // Post-lock verdicts last until their job is terminal (an Open job never expires on chain, and
        // its bundle may be evicted long before): read each such job (bounded per pass, starting at a
        // random one so none waits forever) and drop its records with its bundles once it is.
        let s = store.clone();
        if let Ok(Ok(verdicts)) = blocking(move || s.verdicts()).await {
            let mut lasting: Vec<B256> = verdicts
                .iter()
                .filter(|v| lasts_until_terminal(v.reason, v.expires_at))
                .map(|v| v.job_id)
                .filter(|j| !owned.contains(j) && !pinned_jobs.contains(j))
                .collect();
            if !lasting.is_empty() {
                let start = rand::random::<u64>() as usize % lasting.len();
                lasting.rotate_left(start);
            }
            for jid in lasting {
                if reads >= STORE_PASS_MAX_READS {
                    break;
                }
                reads += 1;
                if let Ok((rec, at)) =
                    with_lane(Lane::PreClaim, self.client.read_job_record(jid, None)).await
                {
                    if let Some(state) = terminal_state(&rec) {
                        self.delete_terminal(&store, jid, state, at).await;
                        lock(&self.verdict_until).remove(&jid);
                    }
                }
            }
        }
        // A handed-over lock that recovery could not pin, and that provably ended since (a terminal
        // read, or the journal's evidence: a risen reopen count, another prover at or after the lock
        // block), has nothing left to protect. An unpinned read alone may lag: it keeps waiting.
        let waiting: Vec<B256> = lock(&self.unpinned_recoveries)
            .iter()
            .copied()
            .filter(|j| !owned.contains(j))
            .collect();
        for jid in waiting {
            if reads >= STORE_PASS_MAX_READS {
                break;
            }
            reads += 1;
            if let Ok((rec, _)) =
                with_lane(Lane::HeldLock, self.client.read_job_record(jid, None)).await
            {
                let ended = terminal_state(&rec).is_some()
                    || (!(rec.prover == us && rec.status == JOB_STATUS_LOCKED)
                        && run::lock_ownership(&self.client, &self.journal, jid, rec.reopen_count)
                            .await
                            == run::LockOwnership::Gone);
                if ended {
                    self.recovery_resolved(jid);
                }
            }
        }
        // Eviction (§15.2: "nothing is evicted until this process has completed one full recovery
        // scan"): this pass read every pin, a brain recovery pass with a complete chain scan has
        // handed over every witness lock it decided (the jobs it left undecided are spared in the
        // store), and each of those is pinned.
        let handed = self.brain_recovered.load(Ordering::SeqCst);
        let waiting = lock(&self.unpinned_recoveries).len();
        if complete && handed && waiting == 0 && !self.scan_complete.swap(true, Ordering::SeqCst) {
            store.mark_recovery_scan_complete();
            tracing::info!(
                "witness: the retention store's recovery scan is complete; eviction is enabled"
            );
        } else if !store.recovery_scan_complete() {
            tracing::debug!(
                "witness: eviction waits (pass complete {complete}, brain recovery done {handed}, {waiting} recovered \
                 lock(s) not pinned yet)"
            );
        }
        if store.recovery_scan_complete() {
            let (s, target) = (
                store.clone(),
                self.witness
                    .max_witness_bytes
                    .saturating_add(BUNDLE_JSON_ALLOWANCE),
            );
            match blocking(move || s.evict_to(target, &*eviction_by_age())).await {
                Ok(Ok(r)) if !r.evicted.is_empty() => {
                    tracing::info!(
                        "witness: evicted {} unpinned bundle version(s), {} bytes",
                        r.evicted.len(),
                        r.freed.bytes
                    )
                }
                Ok(Err(e)) => tracing::warn!("witness: eviction failed: {e}"),
                _ => {}
            }
        }
        // An expired verdict still carries its attempt count, which the next skip of its job builds
        // on (a one-retry verdict is final on the second failure): drop verdicts only once they have
        // been expired for as long as a final verdict lasts.
        let s = store.clone();
        let _ = blocking(move || s.expire_verdicts(super::policy::verdict_drop_cutoff(now_unix())))
            .await;
        let quota = store.options().quota_bytes;
        let used = store.usage().bytes;
        if quota > 0 && used as f64 >= RETENTION_LOW_SHARE * quota as f64 {
            tracing::error!(
                "PAGE: RETENTION-LOW the retention store holds {used} of its {quota}-byte quota: a full store \
                 stops witness locks"
            );
        }
    }
}

// ── the pipeline's hooks ──────────────────────────────────────────────────────

/// What run.rs supplies to one simulation: the chain gates, the guest ELF, the artifact budget, the
/// abort token.
struct Hooks {
    rt: Arc<WitnessRuntime>,
    gate: ChainGateInput,
    token: AbortToken,
    budget: ArtifactBudget,
    /// The claimability quote the chain gates read, for the claim gate.
    quote: Mutex<Option<ClaimQuote>>,
    /// The job's `programId`, which the ELF's image id must equal.
    program_id: B256,
    /// The guest ELF once fetched, for the lock (its prove dispatch).
    elf: Mutex<Option<Vec<u8>>>,
}

impl PipelineHooks for Hooks {
    fn claimable(&self) -> HookFuture<'_, Result<(), SkipReason>> {
        Box::pin(async move {
            let q = self.rt.chain_gates(&self.gate).await?;
            *lock(&self.quote) = Some(q);
            Ok(())
        })
    }

    fn admit_artifact_charge(&self, charge: ArtifactCharge) -> HookFuture<'_, bool> {
        let ok = self.budget.admits(charge.length, charge.chunks);
        if !ok {
            tracing::info!(
                "witness job {}: the builder artifact ({} bytes in {} chunks) is over the per-job budget ({} bytes, {} chunks)",
                short(self.gate.job_id),
                charge.length,
                charge.chunks,
                self.budget.max_bytes,
                self.budget.max_chunks
            );
        }
        Box::pin(async move { ok })
    }

    fn abort_token(&self) -> &AbortToken {
        &self.token
    }

    /// An SP1 execute may take its sandbox's whole cap (16 GiB by default, two simulations at
    /// once), beside the warm sp1-gpu-server and the proofs the ledger admitted: the cap is charged
    /// there for the execute alone (not across the vkey derivation, whose own measure charge must
    /// fit beside it, or the builder), so every proof and claim admitted meanwhile counts it, and a
    /// claimed proof that cannot otherwise fit takes it back (the simulation is aborted and tried
    /// again later). Room that is not there now defers the job (`HostBusy`, never the caller's).
    fn sp1_execute_charge(
        &self,
    ) -> Result<zkminer_witness_host::pipeline::ExecuteCharge, (SkipReason, String)> {
        match self.rt.charge_sp1_simulation(self.gate.job_id, &self.token) {
            Ok(c) => Ok(c.map(|c| Box::new(c) as Box<dyn Send>)),
            Err(why) => Err((SkipReason::HostBusy, why)),
        }
    }

    /// Today's ELF path (after the static gates, §5.2 step 3), then the image id derived on a
    /// measure worker (waiting for one) and checked against `programId`: the bundle's retention of
    /// the ELF later hits the derived id, so no builder or execute runs for an ELF that cannot be
    /// retained.
    fn guest_elf(&self) -> HookFuture<'_, Result<Vec<u8>, (SkipReason, String)>> {
        Box::pin(async move {
            let rt = &self.rt;
            let fetched = with_lane(
                Lane::PreClaim,
                tokio::time::timeout(
                    FETCH_BUDGET,
                    run::fetch_or_download_elf(&rt.client, &rt.state, self.program_id, None, false),
                ),
            )
            .await;
            let elf = match fetched {
                Ok(Ok(elf)) => {
                    // Its jobs rank as ones this miner can measure (`run::open_key`).
                    run::note_program_fetched(self.program_id);
                    elf
                }
                Ok(Err(e)) => return Err((SkipReason::ElfUnavailable, format!("{e:#}"))),
                Err(_) => return Err((SkipReason::ElfUnavailable, "ELF fetch timed out".into())),
            };
            // A requester's new SP1 ELF: bounded as `derive_sp1_vkey` says.
            if is_sp1_proof_system(self.gate.proof_system_id) {
                let id = rt
                    .derive_sp1_vkey(self.gate.caller, elf.clone(), &self.token)
                    .await?;
                elf_image_id_outcome(Some(id), self.program_id, false)?;
                *lock(&self.elf) = Some(elf.clone());
                return Ok(elf);
            }
            let (pidf, bytes, ps) = (rt.program_id_fn(), elf.clone(), self.gate.proof_system_id);
            let before = rt.image_id_unavailable.load(Ordering::SeqCst);
            let id = blocking(move || pidf(ps, &bytes))
                .await
                .map_err(|e| (SkipReason::HostInternal, format!("{e:#}")))?;
            let unavailable = rt.image_id_unavailable.load(Ordering::SeqCst) != before;
            elf_image_id_outcome(id, self.program_id, unavailable)?;
            *lock(&self.elf) = Some(elf.clone());
            Ok(elf)
        })
    }
}

// ── helpers ───────────────────────────────────────────────────────────────────

/// The gate's `fits` (cards, fastest first, with its estimate on each) less the cards no longer
/// `enabled`; empty `fits` (any card) stays empty.
fn enabled_fits(fits: &[(String, u64)], enabled: &[String]) -> Vec<(String, u64)> {
    fits.iter()
        .filter(|(d, _)| enabled.contains(d))
        .cloned()
        .collect()
}

/// A Keccak STARK fulfil the verifier refused while the Facts registry holds no fact for its claim:
/// [`WitnessRuntime::fulfil`] stages the session again (once) and retries; past that the lock is
/// released as the host's (`GasOrRpc`), never the proof's.
#[derive(Debug)]
struct KeccakFactMissing;

impl std::fmt::Display for KeccakFactMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "fulfil rejected by the Keccak STARK verifier (VerifierCallFailed, no governance \
             cause) and the Facts registry holds no fact for its claim; releasing",
        )
    }
}

impl std::error::Error for KeccakFactMissing {}

/// How a Keccak STARK fulfil's `VerifierCallFailed` with no governance cause is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeccakRefusal {
    /// The fact is not held: the session's, staged again.
    FactMissing,
    /// The host's (the fact unreadable, or held for a single leg, which checks nothing else).
    Host,
    /// The hybrid's Groth16 leg, with the fact held: the proof's.
    Proof,
}

/// [`KeccakRefusal`] from whether the fact is held (`None`: unreadable) and whether the proof
/// system carries a Groth16 leg.
fn keccak_verifier_refusal(fact_held: Option<bool>, groth16_leg: bool) -> KeccakRefusal {
    match (fact_held, groth16_leg) {
        (Some(false), _) => KeccakRefusal::FactMissing,
        (Some(true), true) => KeccakRefusal::Proof,
        _ => KeccakRefusal::Host,
    }
}

/// [`WitnessRuntime::sp1_execute_room`] from the cap `bytes`, the most one proof may budget here
/// (`max_admissible_budget`) and whether the cap was admitted now.
fn sp1_execute_room_verdict(
    bytes: u64,
    admissible: u64,
    fits_now: bool,
) -> Option<(SkipReason, String)> {
    if bytes > admissible {
        return Some((
            SkipReason::LimitsAboveHostMaxima,
            format!(
                "the {bytes}-byte cap of its SP1 execute ([witness] sp1_execute_memory_bytes) is \
                 above the {admissible} bytes one proof may budget on this host"
            ),
        ));
    }
    (!fits_now).then(|| {
        (
            SkipReason::HostBusy,
            format!(
                "the {bytes}-byte cap of its SP1 execute does not fit in host RAM beside what is \
                 reserved now ([witness] sp1_execute_memory_bytes); not simulated until it does"
            ),
        )
    })
}

/// The start-time warning for an SP1 execute cap (`bytes`) above the most one proof may budget on
/// this host (`admissible`): every SP1 witness job would be skipped (`sp1_execute_room_verdict`).
fn sp1_execute_cap_warning(bytes: u64, admissible: u64) -> Option<String> {
    const GIB: f64 = (1u64 << 30) as f64;
    (bytes > admissible).then(|| {
        let guest = admissible
            .saturating_sub(zkminer_witness_host::pipeline::SP1_EXECUTE_RING_HEADROOM_BYTES);
        format!(
            "witness: every sp1.groth16.v1 witness job will be skipped: [witness] \
             sp1_execute_memory_bytes ({bytes} bytes, {:.1} GiB) is above the {admissible} bytes \
             ({:.1} GiB) one proof may budget on this host's RAM, so its SP1 execute can never be \
             admitted. Set it to at most {admissible} (guests then get up to about {:.1} GiB)",
            bytes as f64 / GIB,
            admissible as f64 / GIB,
            guest as f64 / GIB,
        )
    })
}

/// Why the SP1 execute worker's build (`execute`) may not simulate for the SP1 prove workers whose
/// builds are `prove`: it is none of theirs (another install's binary, another SP1 fork commit).
fn sp1_execute_build_mismatch(execute: &str, prove: &[String]) -> Option<String> {
    (!prove.iter().any(|b| b == execute)).then(|| {
        format!(
            "the SP1 execute worker is {execute} and the SP1 prove workers are {} — point [witness] \
             sp1_execute_binary at the zkminer-prove-sp1 the prove workers run",
            prove.join(", ")
        )
    })
}

/// For a held SP1 lock (`sp1`) whose bundle recorded the guest-memory limit `recorded`: that limit
/// and the prove workers' (`now`, read only for an SP1 lock) when theirs is lower now. A record
/// without one (an older format) is not judged.
fn held_sp1_limit_lowered(
    sp1: bool,
    recorded: Option<u64>,
    now: impl FnOnce() -> u64,
) -> Option<(u64, u64)> {
    let recorded = recorded.filter(|_| sp1)?;
    let now = now();
    (recorded > now).then_some((recorded, now))
}

/// Whether an SP1 bundle simulated under the guest-memory limit `recorded` may be proven under the
/// prove workers' limit `now`: only at least as large (a record without one is simulated again).
fn sp1_memory_limit_holds(recorded: Option<u64>, now: u64) -> bool {
    recorded.is_some_and(|r| r <= now)
}

/// The miner's own record of what its retention store held when last open (inodes), beside its
/// other private state (`~/.zkminer`), never in the store: the store's other writers could inflate
/// a count kept there, and with it every walk's bound.
const STORE_HELD_FILE: &str = "witness_store_held.json";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct StoreHeld {
    store_uuid: String,
    inodes: u64,
}

fn store_held_path() -> PathBuf {
    run::zkminer_home().join(STORE_HELD_FILE)
}

/// The inodes the store `store_uuid` held when last open, 0 when not known (no record, another
/// store's, unreadable): `Store::open` then bounds its walks by the quota alone, as before.
fn load_store_held(path: &Path, store_uuid: &str) -> u64 {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<StoreHeld>(&b).ok())
        .filter(|h| h.store_uuid == store_uuid)
        .map_or(0, |h| h.inodes)
}

/// Records what the store holds now (best effort: a failure only leaves the last count).
fn save_store_held(path: &Path, store_uuid: &str, inodes: u64) {
    let held = StoreHeld {
        store_uuid: store_uuid.to_string(),
        inodes,
    };
    let Ok(content) = serde_json::to_vec(&held) else {
        return;
    };
    let tmp = path.with_extension("json.tmp");
    let written = zkminer_config::replace::replace_file(path, &tmp, |tmp| {
        #[cfg(windows)]
        {
            zkminer_prover::windows_sandbox::write_secret_file(tmp, &content)
        }
        #[cfg(not(windows))]
        {
            std::fs::write(tmp, &content)
        }
    });
    if written.is_err() {
        tracing::debug!("witness: recording what the retention store holds failed");
    }
}

/// The `n`-th SP1 simulation of a job that ran its builder and could not run its execute.
fn sp1_execute_deferral_reason(n: u32, reason: SkipReason) -> SkipReason {
    if n >= SP1_EXECUTE_DEFERRALS_MAX {
        SkipReason::ProveResources
    } else {
        reason
    }
}

/// Whether a job's row says its proof has finished (submitting, or ended): a witness lock past its
/// proof no longer waits for SP1 room.
fn proof_finished(status: &MinerJobStatus) -> bool {
    !matches!(
        status,
        MinerJobStatus::Open | MinerJobStatus::Queued | MinerJobStatus::Proving { .. }
    )
}

/// Why one more SP1 claim must wait, given the SP1 claims not proved yet (`inline` and `witness`),
/// the SP1 proofs the host can stage at once (`room`) and whether one is running: the inline gate's
/// rule (`run::sp1_waiting_limit`).
fn sp1_claims_queued(inline: usize, witness: usize, room: usize, proving: bool) -> Option<String> {
    let waiting = inline.saturating_add(witness);
    (waiting > run::sp1_waiting_limit(room, proving)).then(|| {
        format!(
            "{waiting} SP1 claim(s) already wait for a proof ({inline} inline, {witness} witness), \
             and this host stages {room} SP1 proof(s) at once"
        )
    })
}

/// The SP1 execute worker `bin`'s build id (`sp1/<sdk>/<worker>`), from its handshake in the execute
/// worker's sandbox with the SP1 flavour's limits, asked before any guest ran in it; refused unless
/// it answers as the SP1 worker (the risc0 CPU worker answers the same handshake). Windows: the
/// sandbox check, on a thread of its own (it blocks), which is that handshake in the AppContainer.
async fn sp1_execute_build(bin: &Path, root: &Path) -> Result<String, String> {
    #[cfg(windows)]
    let build = {
        let _ = root;
        let bin = bin.to_path_buf();
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("witness-sp1-execute-check".into())
            .spawn(move || {
                let _ = tx.send(zkminer_witness_host::sandbox_check::sp1_execute_check(
                    &bin,
                    EXECUTE_BUILD_TIMEOUT,
                ));
            })
            .map_err(|e| format!("spawning the SP1 execute check: {e}"))?;
        rx.await
            .map_err(|_| "the SP1 execute check thread is gone".to_string())??
    };
    #[cfg(target_os = "linux")]
    let build = execute_worker_build_of(
        zkminer_prover::witness_exec::ExecFlavour::Sp1,
        bin,
        root,
        EXECUTE_BUILD_TIMEOUT,
    )
    .await
    .map_err(|e| format!("its build handshake: {e}"))?;
    if !build.starts_with("sp1/sp1-sdk ") {
        return Err(format!(
            "{} is not the SP1 worker: its execute mode names {build} (set [witness] \
             sp1_execute_binary to zkminer-prove-sp1)",
            bin.display()
        ));
    }
    Ok(build)
}

/// The backend whose workers execute and prove a witness job of `proof_system_id`: the SP1 workers
/// for `sp1.groth16.v1`, the risc0 workers for every other id served (the risc0 ids).
fn backend_of(proof_system_id: B256) -> &'static str {
    if is_sp1_proof_system(proof_system_id) {
        zkminer_prover_protocol::BACKEND_SP1
    } else {
        zkminer_prover_protocol::BACKEND_RISC0
    }
}

/// The router's journal check for a witness job's journal: `check_journal_binding`, or for an SP1
/// job the journal's part of it (`check_statement_binding`: under the proof-nonce marker FULL and
/// FIELDS bind the whole journal, and the seal's nonce word is checked before the fulfil).
fn journal_binding(
    d: &JobDescriptor,
    journal: &[u8],
    jid: B256,
    prover: Address,
) -> Result<(), zkminer_chain::binding::BindingMismatch> {
    if is_sp1_proof_system(d.proofSystemId) {
        zkminer_chain::binding::check_statement_binding(d, journal, jid, prover)
    } else {
        check_journal_binding(d, journal, jid, prover)
    }
}

/// Whether an SP1 proof's seal would settle its job: `check_sp1_seal` with the job's nonce
/// (`nonce`: its limbs under the proof-nonce marker, from [`proof_nonce_of`]), checked before the
/// fulfil is sent, so a seal the router or the verifier would refuse never costs its gas.
fn check_sp1_fulfil_seal(
    seal: &[u8],
    nonce: Option<[u32; 4]>,
) -> Result<(), zkminer_chain::binding::Sp1SealMismatch> {
    zkminer_chain::binding::check_sp1_seal(seal, nonce.map(zkminer_chain::binding::nonce_of_limbs))
}

/// The proof nonce an SP1 job under the proof-nonce marker is proven with, as `getProofNonce(jobId,
/// prover)` limbs on `router`; `None` for every other job.
fn proof_nonce_of(
    d: &JobDescriptor,
    chain_id: u64,
    router: Address,
    jid: B256,
    prover: Address,
) -> Option<[u32; 4]> {
    (is_sp1_proof_system(d.proofSystemId)
        && zkminer_chain::binding::marker(d.journalFields)
            == Some(zkminer_chain::binding::PROOF_NONCE_MARKER))
    .then(|| zkminer_chain::binding::proof_nonce(chain_id, router, jid, prover).1)
}

/// The Keccak STARK id (single leg or hybrid) `proof_system_id` is, if it is one: its proof ends in
/// the Keccak stage's fact on the Facts registry (`run::pq`), uploaded before the fulfil.
fn keccak_stark_id(proof_system_id: B256) -> Option<ProofSystem> {
    ProofSystem::from_id(proof_system_id).filter(|p| p.needs_keccak_stark())
}

/// Whether new witness claims of `proof_system_id` may be made now, as the inline gate claims:
/// `risczero.groth16.v1` while its adapter is verified claimable, a Keccak STARK id while its route
/// (adapter, Facts registry, selector or Groth16 verifier) is verified and the CPU unit answers this
/// build's parameters, `sp1.groth16.v1` while its adapter and circuit v6.1.0 verifier are verified
/// claimable. Never another id.
fn proof_system_claimable(proof_system_id: B256) -> bool {
    match ProofSystem::from_id(proof_system_id) {
        Some(ProofSystem::Risc0Groth16) => run::risc0_claimable(),
        Some(ProofSystem::Sp1Groth16) => run::sp1_claimable(),
        Some(p) if p.needs_keccak_stark() => run::keccak_stark_claimable(p),
        _ => false,
    }
}

/// The seal a witness fulfil of `proof_system_id` carries, for its DA estimate: today's 260-byte
/// RISC Zero Groth16 seal (`risczero.groth16.v1` and the hybrid), an SP1 Groth16 seal's 356 bytes
/// (`sp1.groth16.v1`: no selector is prepended), or exactly the single-leg adapter's 4-byte selector
/// (the proof itself is the fact on the Facts registry).
fn fulfil_seal_spec(proof_system_id: B256) -> Result<SealSpec, String> {
    if is_sp1_proof_system(proof_system_id) {
        return Ok(SealSpec::Placeholder {
            len: zkminer_chain::binding::SP1_GROTH16_SEAL_BYTES,
        });
    }
    match keccak_stark_id(proof_system_id) {
        Some(ps @ ProofSystem::Risc0KeccakStark) => run::keccak_stark_route(ps)
            .and_then(|r| r.selector)
            .map(|sel| SealSpec::Exact(Bytes::from(sel.to_vec())))
            .ok_or_else(|| "the Keccak STARK adapter's selector is not verified".to_string()),
        _ => Ok(SealSpec::risc0_groth16()),
    }
}

/// Whether a Keccak STARK job's session may publish its whole opening (nothing withheld, plan
/// risc0-full App. E.2): its journal names this prover (the journal-prefix marker), or only its
/// assigned prover can lock it (NONE). As the inline path judges it.
fn keccak_stark_bound(d: &JobDescriptor) -> bool {
    zkminer_chain::binding::marker(d.journalFields)
        == Some(zkminer_chain::binding::JOURNAL_PREFIX_MARKER)
        || d.expectedJournalHash == B256::ZERO
}

/// The claim a Keccak STARK job's fact is written for, on its route's Facts registry: the key the
/// claim gate plans sessions by (`run::pq_gate`). `None` while the route is not verified.
fn keccak_claim_key(ps: ProofSystem, program_id: B256, journal: &[u8]) -> Option<(Address, B256)> {
    run::keccak_stark_route(ps).map(|r| (r.facts, run::pq::claim_digest(program_id, journal)))
}

fn host_abort(r: GovAbort) -> AbortReason {
    match r {
        GovAbort::Cancelled { .. } => AbortReason::JobCancelled,
        GovAbort::ClaimedByOther { .. } => AbortReason::JobClaimed,
        GovAbort::BidSubmitted { .. } => AbortReason::BidSubmitted,
    }
}

/// [`WitnessRuntime::outstanding_besides`] on what it read: the prover backends of the unfinished
/// inline jobs (a slot key such as `sp1:cuda:0`, empty before a proof starts: unknown, so counted as
/// `backend`'s) and those of the other witness locks holding a card. How many jobs are outstanding,
/// and how many of them are `backend`'s.
fn outstanding_on(
    backend: &str,
    unfinished: &[String],
    witness_holding: &[&str],
) -> (usize, usize) {
    let inline = unfinished
        .iter()
        .filter(|b| b.is_empty() || b.split(':').next() == Some(backend))
        .count();
    let witness = witness_holding.iter().filter(|b| **b == backend).count();
    (unfinished.len() + witness_holding.len(), inline + witness)
}

/// Whether a witness claim other than `jid` of the backend (`of_backend`) holds a card: the claim
/// that took it first keeps the warm-worker credit both claim gates gave
/// ([`WitnessRuntime::take_card`]).
fn warm_credit_taken(
    tasks: &HashMap<B256, Task>,
    jid: B256,
    of_backend: impl Fn(B256) -> bool,
) -> bool {
    tasks
        .iter()
        .any(|(j, t)| *j != jid && t.phase.holds_card() && of_backend(*j))
}

/// Clears a witness claim's note (`JobNoteKind::Claim`) when its claim attempt ends, whichever way.
struct ClaimNote {
    state: SharedState,
    jid: B256,
}

impl Drop for ClaimNote {
    fn drop(&mut self) {
        let (state, jid) = (self.state.clone(), self.jid);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                state
                    .write()
                    .await
                    .clear_job_note(jid, zkminer_tui::state::JobNoteKind::Claim);
            });
        }
    }
}

/// How a held lock's proof failed, from its typed errors (never from text, §16): the class its
/// device's tally counts.
/// The execute peak a retained or recovered SP1 bundle is charged by: the one it recorded, else the
/// SP1 sandbox's cap `memory_cap` (the most its execute could have used). Never 0.
///
/// Not clamped to `memory_cap`: the recorded peak was clamped to the cap its simulation ran under
/// when it was measured (`pipeline::sp1_execute_peak`), and the proof's execute runs in a prove
/// worker, under no sandbox cap. Clamped to today's, a bundle simulated before the operator lowered
/// `[witness] sp1_execute_memory_bytes` was under-charged for its proof.
fn sp1_bundle_peak(recorded: Option<u64>, memory_cap: u64) -> u64 {
    match recorded {
        Some(peak) if peak > 0 => peak,
        _ => memory_cap,
    }
}

/// The failure a held lock's last proof attempt leaves: [`failure_class`]'s on the card it ran on,
/// except a proof refused before it started for want of memory (GPU memory held elsewhere, or host
/// RAM the attempt never reached; not one stopped part-way for Windows' eviction), which is this
/// host's: the caller's guest never ran, and a card
/// that was busy is not a faulty one, so neither tally counts it.
///
/// `guest_failure`: the failure of the last earlier attempt that ran the guest, which a refusal
/// before the start does not forgive: it stands.
fn prove_failure(
    e: &anyhow::Error,
    used: Option<String>,
    quarantined: &HashSet<String>,
    guest_failure: Option<LockFailure>,
    outside: bool,
) -> LockFailure {
    if refused_for_memory_before_start(e) {
        guest_failure.unwrap_or(LockFailure::host(PostLockFailureClass::ResourceLimit))
    } else if outside {
        // This host's by the dispatcher's typing (or its disk): an earlier attempt of the guest that
        // failed otherwise stands.
        guest_failure.unwrap_or(LockFailure::outside(used, failure_class(e)))
    } else {
        LockFailure::on(used, failure_class(e), quarantined)
    }
}

/// Whether the dispatcher typed a failed attempt as this host's, whatever ran: memory another
/// program took (a proof that stayed within what it was given, `ShortageOutsideTheJob`), a proof
/// another program's VRAM pushed off its card or that waited for it in vain (`GpuMemoryShortage`,
/// reported only with evidence of that other program), or a worker that declined. The inline
/// lifecycle marks no program or submitter for any of these.
fn hosts_doing(e: &anyhow::Error) -> bool {
    use zkminer_prover_protocol::types::{
        GpuMemoryShortage, ShortageOutsideTheJob, WorkerDeclined,
    };
    e.downcast_ref::<ShortageOutsideTheJob>().is_some()
        || e.downcast_ref::<GpuMemoryShortage>().is_some()
        || e.downcast_ref::<WorkerDeclined>().is_some()
}

/// Whether a job's clock is held (a pause or a Disabled adapter), and the credit still coming to its
/// window: a full RESUME_GRACE (900 s) while held, the remaining tail of a running grace otherwise.
/// An unreadable state is neither, as the inline loop reads it.
fn clock_credit(clock: Option<&zkminer_chain::jobs::JobClockState>) -> (bool, Duration) {
    match clock {
        Some(c) if c.hold.is_some() => (true, Duration::from_secs(900)),
        Some(c) => (false, Duration::from_secs(c.tail)),
        None => (false, Duration::ZERO),
    }
}

/// A proof refused before it started for want of memory, by this host's admission: GPU memory
/// held elsewhere (not a proof stopped part-way for Windows' eviction), or host RAM the attempt
/// never reached. Not a refusal the worker reported itself (`WorkerReportedRefusal`): the worker
/// is the process that runs the guest.
fn refused_for_memory_before_start(e: &anyhow::Error) -> bool {
    use zkminer_prover_protocol::types::{
        GpuMemoryShortage, HostMemoryShortage, WorkerReportedRefusal,
    };
    if e.downcast_ref::<WorkerReportedRefusal>().is_some() {
        return false;
    }
    e.downcast_ref::<GpuMemoryShortage>()
        .is_some_and(|g| g.evicted_bytes == 0)
        || e.downcast_ref::<HostMemoryShortage>()
            .is_some_and(|h| !h.attempted)
}

/// A proof attempt that never ran the guest: refused for memory before it started, or for want
/// of time to start (the dispatcher's deadline check before any work).
fn refused_before_start(e: &anyhow::Error) -> bool {
    refused_for_memory_before_start(e)
        || e.downcast_ref::<zkminer_prover_protocol::types::ProofDeadlineReached>()
            .is_some_and(|d| d.before_start)
}

/// What is wrong with the proof a witness lock's worker returned, in the miner's words, if
/// anything: its journal is not the bundle's (`expect_journal`, the hash the worker was told its
/// execution must reach), or (an `output` that wants one) its succinct receipt is missing, not of
/// the job's claim, or does not verify (`run::fulfil::receipt_defect`). A worker answered with
/// the proof of another run as this job's: published, its journal was held to none of the limits
/// the claim was judged on.
async fn worker_proof_defect(
    p: &ProofOutput,
    expect_journal: [u8; 32],
    program_id: B256,
    output: zkminer_prover_protocol::OutputKind,
) -> Option<String> {
    if <[u8; 32]>::from(Sha256::digest(&p.journal)) != expect_journal {
        return Some(format!(
            "its {}-byte journal is not the bundle's",
            p.journal.len()
        ));
    }
    if !output.wants_succinct() {
        return None;
    }
    let proof = p.clone();
    blocking(move || run::fulfil::receipt_defect(program_id, &proof))
        .await
        .unwrap_or(Some(run::fulfil::SealDefect::CheckDied))
        .map(|d| d.to_string())
}

/// Whether an SP1 vkey derivation that ended without an answer counts against the ELF: its own
/// end (`timed_out_or_died`: the watchdog over the whole bound, or a death while deriving), and not
/// one this host caused (`ended_by_host`).
fn sp1_vkey_failed(timed_out_or_died: bool, ended_by_host: bool) -> bool {
    timed_out_or_died && !ended_by_host
}

/// Why witness jobs are not simulated at the chain clock reading `skew` (`chain_clock_skew_secs`:
/// the chain's clock minus this host's; `None` before a header was read, which the claim gate holds
/// for itself): the broker reads a node's head as fresh within `fresh_secs` of this host's clock,
/// and only a host clock BEHIND the chain's makes a lagging node read fresh (one ahead makes the
/// broker stricter). The reading is the true skew less the age of the chain's latest block when it
/// was read (0 to a block time, plus the RPC's lag), so a hold at `skew > fresh_secs` holds only a
/// clock that is behind by at least that much, never a correct one (review F2); it may miss one
/// behind by up to a block's age more.
fn freshness_skew_refusal(skew: Option<i64>, fresh_secs: u64) -> Option<String> {
    let s = skew?;
    (s > 0 && s.unsigned_abs() > fresh_secs).then(|| {
        format!(
            "this host's clock is at least {s}s behind the chain's, more than the broker's \
             head_fresh_secs ({fresh_secs}s) against which it judges a node at the chain's head \
             (check NTP)"
        )
    })
}

/// A lock kept through a pause after its lifecycle failed (`run::is_pause_kept`): the brain drives
/// it again after the lift. Driven by the store pass meanwhile, it ran the proof that had failed
/// again every five minutes, while the fulfil could not land until the lift anyway.
fn kept_through_pause(job_id: B256) -> bool {
    run::is_pause_kept(job_id)
}

/// A dispatch that ended before it chose any card (`used`: none), with none of the typed refusals
/// (memory, the deadline): its filters left no card the lock may take now (none enabled, none at
/// an executed size, none of those it finishes in time on). No card ran its guest.
fn dispatched_nowhere(e: &anyhow::Error, used: Option<&String>) -> bool {
    use zkminer_prover_protocol::types::{
        GpuMemoryShortage, HostMemoryShortage, ProofDeadlineReached,
    };
    used.is_none()
        && e.downcast_ref::<ProofDeadlineReached>().is_none()
        && e.downcast_ref::<GpuMemoryShortage>().is_none()
        && e.downcast_ref::<HostMemoryShortage>().is_none()
}

/// Whether a verdict of `reason` that expires at `expires_at` declines its job for good, for the
/// status line: final (`final_verdict`, or a reason that never retries), until this host changes,
/// or until the job is terminal.
fn verdict_lasts(reason: SkipReason, expires_at: u64, final_verdict: bool) -> bool {
    final_verdict
        || expires_at == VERDICT_UNTIL_TERMINAL
        || matches!(
            reason.verdict().retry,
            zkminer_witness::verdict::Retry::OnHostChange | zkminer_witness::verdict::Retry::Never
        )
}

/// Records in `lasting` whether `jid`'s verdict lasts ([`verdict_lasts`]), bounded as the verdict
/// map is.
fn note_lasting(lasting: &Mutex<HashSet<B256>>, jid: B256, lasts: bool) {
    let mut set = lock(lasting);
    if lasts {
        if set.len() >= PER_JOB_CAP {
            set.clear();
        }
        set.insert(jid);
    } else {
        set.remove(&jid);
    }
}

fn failure_class(e: &anyhow::Error) -> PostLockFailureClass {
    use zkminer_prover_protocol::types::{
        ErrorKind, GpuMemoryShortage, HostMemoryShortage, ProofDeadlineReached, WorkerProofError,
    };
    if e.downcast_ref::<ProofDeadlineReached>().is_some() {
        PostLockFailureClass::ProveTimeEstimate
    } else if e.downcast_ref::<GpuMemoryShortage>().is_some()
        || e.downcast_ref::<HostMemoryShortage>().is_some()
    {
        PostLockFailureClass::ResourceLimit
    } else if let Some(w) = e.downcast_ref::<WorkerProofError>() {
        match w.kind {
            _ if w.is_gpu_oom() => PostLockFailureClass::ResourceLimit,
            ErrorKind::ResourceExhausted => PostLockFailureClass::ResourceLimit,
            // A device's failure (v25) is the device's too. (`JobUnprovable` stays a prover crash
            // here: it has no witness class of its own yet.)
            ErrorKind::ProofFailed | ErrorKind::CardFault => PostLockFailureClass::Gpu,
            ErrorKind::InputMismatch => PostLockFailureClass::BundleLoss,
            _ => PostLockFailureClass::ProverCrash,
        }
    } else if e
        .downcast_ref::<zkminer_chain::revert::FulfilFailure>()
        .is_some()
    {
        PostLockFailureClass::GasOrRpc
    } else {
        PostLockFailureClass::ProverCrash
    }
}

fn bundle_ref(r: &BundleRef) -> WitnessBundleRef {
    WitnessBundleRef {
        job_id: r.job_id,
        descriptor_hash: r.descriptor_hash,
        prover: r.prover,
        version: r.version,
    }
}

/// The job's terminal state on an authoritative read (§15.2): Fulfilled, Cancelled, or Open at the
/// reopen limit.
fn terminal_state(rec: &JobRecord) -> Option<TerminalState> {
    match rec.status {
        JOB_STATUS_FULFILLED => Some(TerminalState::Fulfilled),
        JOB_STATUS_CANCELLED => Some(TerminalState::Cancelled),
        JOB_STATUS_OPEN if rec.reopen_count >= MAX_REOPEN_COUNT => Some(TerminalState::ReopenLimit),
        _ => None,
    }
}

/// The witness verdict for a collateral-cap refusal (`run::collateral`), `None` when admitted: a job
/// whose terms alone ask for more than one job may lock is over this host's limit (looked at again
/// when the host changes: a larger stake, another fraction); one over its program's or caller's share,
/// or the stake's, is not admitted now (deferred: the locks here settle soon). Neither is the
/// caller's doing.
fn cap_refusal(v: run::collateral::CapVerdict) -> Option<(SkipReason, String)> {
    let why = v.describe()?;
    Some((
        if v.is_final() {
            SkipReason::LimitsAboveHostMaxima
        } else {
            SkipReason::NotAdmitted
        },
        why,
    ))
}

/// What one [`WitnessRuntime::self_test_round`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelfTestRound {
    /// The configuration file switched serving off.
    SwitchedOff,
    /// The miner did not start with serving enabled.
    NotEnabled,
    /// Serving had not started: the start was tried again.
    StartRetried,
    /// Serving had not started, and a start is running.
    Starting,
    /// The broker had exited on its own: serving went off and a new broker is owed.
    BrokerExited,
    Passed,
    Failed,
    /// Failed only because an endpoint did not answer the broker's self-test: serving went off
    /// and the self-tests run again within minutes.
    EndpointsUnanswered,
}

/// `[witness] enabled` as the configuration file at `path` says it now; an error when the file is gone
/// or does not parse (a missing file is not "the defaults": the kill switch never flips on a file
/// that is merely absent).
fn configured_witness_enabled(path: &Path) -> Result<bool> {
    if !path.is_file() {
        bail!("{} is not a file", path.display());
    }
    Ok(
        ZkMinerConfig::load_for(Some(path), zkminer_config::ConfigUse::Quiet)?
            .witness
            .enabled,
    )
}

/// A self-test bounded by [`SELF_TEST_TIMEOUT`]: one that does not finish is a failure.
async fn bounded_self_test(
    name: &str,
    test: impl std::future::Future<Output = Result<(), String>>,
) -> Result<(), String> {
    match tokio::time::timeout(SELF_TEST_TIMEOUT, test).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(why)) => Err(format!("the {name} self-test failed: {why}")),
        Err(_) => Err(format!(
            "the {name} self-test did not finish in {} s",
            SELF_TEST_TIMEOUT.as_secs()
        )),
    }
}

/// The broker's self-test from inside its sandbox and its connector's in this process (both must
/// pass), bounded by [`SELF_TEST_TIMEOUT`] as [`bounded_self_test`] bounds the sandbox's. A failure
/// says whether it was only an endpoint that did not answer ([`only_unanswered`]); one that did
/// not finish, or that the broker could not report, never is.
async fn broker_self_test(
    client: &BrokerClient,
    connector: &Arc<zkminer_witness_broker::connector::Connector>,
) -> Result<(), BrokerTestFailure> {
    let failed = |why: String, unanswered_only| BrokerTestFailure {
        why: format!("the broker self-test failed: {why}"),
        unanswered_only,
    };
    let test = zkminer_witness_host::broker_proc::self_test(client, connector);
    match tokio::time::timeout(SELF_TEST_TIMEOUT, test).await {
        Ok(Ok(r)) if r.ok => Ok(()),
        Ok(Ok(r)) => Err(failed(
            r.checks
                .iter()
                .filter(|(_, ok)| !ok)
                .map(|(c, _)| format!("{c:?}"))
                .collect::<Vec<_>>()
                .join(", "),
            only_unanswered(&r.checks),
        )),
        Ok(Err(e)) => Err(failed(e.to_string(), false)),
        Err(_) => Err(BrokerTestFailure {
            why: format!(
                "the broker self-test did not finish in {} s",
                SELF_TEST_TIMEOUT.as_secs()
            ),
            unanswered_only: false,
        }),
    }
}

#[cfg(test)]
mod tests {
    /// A retained or recovered SP1 bundle is charged the execute peak it recorded, or its sandbox's
    /// cap when it recorded none or 0: never 0, which skips the check beside the warm server. A
    /// peak recorded under a larger cap than today's is charged in full: its proof does not run
    /// under the sandbox's cap.
    #[test]
    fn a_retained_sp1_bundle_is_charged_its_recorded_peak_or_the_cap() {
        assert_eq!(super::sp1_bundle_peak(Some(5 << 30), 16 << 30), 5 << 30);
        assert_eq!(super::sp1_bundle_peak(None, 16 << 30), 16 << 30);
        assert_eq!(super::sp1_bundle_peak(Some(0), 16 << 30), 16 << 30);
        assert_eq!(super::sp1_bundle_peak(Some(14 << 30), 8 << 30), 14 << 30);
    }

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use zkminer_witness_store::{ExpectedIdentity, StoreIdentityInit, StoreOptions};

    const TEST_CHAIN: u64 = 31_337;

    /// A JSON-RPC endpoint that answers `eth_chainId` (all a `ChainClient` reads to connect) and
    /// refuses everything else: these tests exercise the runtime's own bookkeeping, with no chain.
    async fn chainless_client() -> ChainClient {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let mut chunk = [0u8; 4096];
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                        let len: usize = head
                            .split("content-length:")
                            .nth(1)
                            .and_then(|v| v.split("\r\n").next())
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        if buf.len() < end + 4 + len {
                            continue;
                        }
                        let req: serde_json::Value =
                            serde_json::from_slice(&buf[end + 4..end + 4 + len]).unwrap();
                        let answer = |r: &serde_json::Value| match r["method"].as_str() {
                            Some("eth_chainId") => {
                                serde_json::json!({"jsonrpc": "2.0", "id": r["id"], "result": format!("{TEST_CHAIN:#x}")})
                            }
                            _ => {
                                serde_json::json!({"jsonrpc": "2.0", "id": r["id"], "error": {"code": -32601, "message": "no chain here"}})
                            }
                        };
                        let resp = match &req {
                            serde_json::Value::Array(rs) => {
                                serde_json::Value::Array(rs.iter().map(answer).collect())
                            }
                            r => answer(r),
                        };
                        let body = serde_json::to_vec(&resp).unwrap();
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        if sock.write_all(hdr.as_bytes()).await.is_err()
                            || sock.write_all(&body).await.is_err()
                        {
                            return;
                        }
                        buf.drain(..end + 4 + len);
                    }
                });
            }
        });
        let mut c = ZkMinerConfig::default();
        c.chain.rpc_url = url;
        c.chain.chain_id = TEST_CHAIN;
        c.chain.max_requests_per_sec = Some(1000);
        c.contracts.hemi_prove = format!("{:#x}", Address::repeat_byte(0x11));
        c.contracts.hemi_prove_registry = format!("{:#x}", Address::repeat_byte(0x12));
        c.contracts.hemi_prove_staking = format!("{:#x}", Address::repeat_byte(0x13));
        c.contracts.hemi_token = format!("{:#x}", Address::repeat_byte(0x14));
        ChainClient::new_watch_only(&c, Address::repeat_byte(0x77))
            .await
            .unwrap()
    }

    /// A retention store in a fresh directory, removed when dropped.
    struct TestStore {
        dir: PathBuf,
        store: Arc<Store>,
    }

    impl Drop for TestStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn test_store(client: &ChainClient) -> TestStore {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zkminer-witness-rt-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (chain_id, router, prover) = (client.chain_id, client.hemi_prove, client.address);
        let id = Store::init(
            &dir,
            &StoreIdentityInit {
                chain_id,
                router,
                prover,
                require_dedicated_mount: false,
                allow_any_filesystem: true,
            },
        )
        .unwrap();
        let store = Store::open(
            &dir,
            &ExpectedIdentity {
                chain_id,
                router,
                prover,
                store_uuid: id.store_uuid,
            },
            StoreOptions {
                quota_bytes: 1 << 30,
                quota_inodes: 100_000,
                free_space_floor_bytes: 0,
                require_dedicated_mount: false,
                allow_any_filesystem: true,
            },
        )
        .unwrap();
        TestStore {
            dir,
            store: Arc::new(store),
        }
    }

    /// A runtime as `start` builds it (no serving, no tasks), with `store` open.
    /// The collateral cap's refusals as witness verdicts: a job over the cap by its own terms is over
    /// this host's limit, one over its program's or caller's share is deferred; neither is the
    /// caller's.
    #[test]
    fn a_collateral_cap_refusal_is_the_hosts_limit_or_deferred() {
        use run::collateral::CapVerdict;
        assert_eq!(cap_refusal(CapVerdict::Admit), None);
        let (reason, why) = cap_refusal(CapVerdict::OverJob {
            required: 600,
            cap: 500,
        })
        .unwrap();
        assert_eq!(reason, SkipReason::LimitsAboveHostMaxima);
        assert!(why.contains("one job may lock"), "{why}");
        for v in [
            CapVerdict::OverProgram {
                held: 400,
                required: 200,
                cap: 500,
            },
            CapVerdict::OverSubmitter {
                held: 400,
                required: 200,
                cap: 500,
            },
        ] {
            assert_eq!(cap_refusal(v).unwrap().0, SkipReason::NotAdmitted);
        }
        for (r, _) in [
            CapVerdict::OverJob {
                required: 2,
                cap: 1,
            },
            CapVerdict::OverProgram {
                held: 1,
                required: 1,
                cap: 1,
            },
        ]
        .into_iter()
        .filter_map(cap_refusal)
        {
            assert!(!r.verdict().blames_caller);
        }
    }

    async fn test_runtime(store: bool) -> (Arc<WitnessRuntime>, Option<TestStore>) {
        let client = chainless_client().await;
        let gov = GovernanceWatcher::new(
            client.clone(),
            GovernanceConfig::new(client.address, vec![]),
        )
        .view();
        let rt = WitnessRuntime::new(
            &client,
            &zkminer_tui::state::new_shared_state(),
            &Arc::new(Mutex::new(Default::default())),
            &ZkMinerConfig::default(),
            PathBuf::new(),
            gov,
            BacklogSource::Fixed(BacklogReading::fixed(Backlog::Known(0), Some(0))),
            DaCapPolicy::default(),
            Duration::from_secs(600),
            DEFAULT_KECCAK_PO2,
        );
        let ts = store.then(|| test_store(&client));
        *lock(&rt.store) = ts.as_ref().map(|t| t.store.clone());
        (Arc::new(rt), ts)
    }

    /// An SP1 execute worker that exists but fails its first check (a handshake that timed out on a
    /// loaded host, say) is kept, unserved, so the self-test rounds check it again; one that does
    /// not exist is left out.
    #[tokio::test]
    async fn an_sp1_execute_worker_that_fails_its_first_check_is_checked_again() {
        let dir = tempfile::tempdir().unwrap();
        let not_a_worker = dir.path().join("zkminer-prove-sp1-not-a-worker");
        std::fs::write(&not_a_worker, b"not a program").unwrap();
        let (rt, _) = test_runtime(false).await;
        let mut rt = Arc::try_unwrap(rt).ok().unwrap();
        rt.witness.sp1_execute_binary = Some(not_a_worker.clone());
        assert_eq!(
            rt.sp1_execute_worker(dir.path()).await,
            Some(not_a_worker.clone())
        );
        assert!(lock(&rt.sp1_execute_build).is_none(), "not served");
        rt.witness.sp1_execute_binary = Some(dir.path().join("missing"));
        assert_eq!(rt.sp1_execute_worker(dir.path()).await, None);
    }

    /// A Keccak STARK fulfil refused by its verifier is the proof's only when the fact is held and
    /// the hybrid's Groth16 leg is left to refuse; a missing fact is the session's, staged again.
    #[test]
    fn a_keccak_verifier_refusal_is_the_proofs_only_with_the_fact_held() {
        use KeccakRefusal::*;
        assert_eq!(keccak_verifier_refusal(Some(false), false), FactMissing);
        assert_eq!(keccak_verifier_refusal(Some(false), true), FactMissing);
        assert_eq!(keccak_verifier_refusal(Some(true), false), Host);
        assert_eq!(keccak_verifier_refusal(None, false), Host);
        assert_eq!(keccak_verifier_refusal(None, true), Host);
        assert_eq!(keccak_verifier_refusal(Some(true), true), Proof);
        assert!(anyhow::Error::new(KeccakFactMissing)
            .downcast_ref::<KeccakFactMissing>()
            .is_some());
    }

    /// A retained SP1 bundle is reused only while the prove workers' guest-memory limit is at least
    /// the one it was simulated under.
    #[test]
    fn a_retained_sp1_bundle_needs_its_guest_memory_limit() {
        let gib = 1u64 << 30;
        assert!(sp1_memory_limit_holds(Some(16 * gib), 24 * gib));
        assert!(sp1_memory_limit_holds(Some(24 * gib), 24 * gib));
        assert!(!sp1_memory_limit_holds(Some(24 * gib), 16 * gib));
        assert!(!sp1_memory_limit_holds(None, 24 * gib));
    }

    /// An SP1 execute worker simulates only for prove workers of its own build (one SP1 executor
    /// commit); the build ids name that commit.
    #[test]
    fn an_sp1_execute_worker_of_another_build_does_not_simulate() {
        let ours = sp1_build_id("sp1-sdk v6.1.0", "0.1.0+sp1-70867c364bb8");
        let other = sp1_build_id("sp1-sdk v6.1.0", "0.1.0+sp1-9c3feb5e3aaa");
        assert_ne!(ours, other);
        assert_eq!(
            sp1_execute_build_mismatch(&ours, std::slice::from_ref(&ours)),
            None
        );
        assert_eq!(
            sp1_execute_build_mismatch(&ours, &[other.clone(), ours.clone()]),
            None
        );
        let why = sp1_execute_build_mismatch(&ours, std::slice::from_ref(&other)).expect("refused");
        assert!(why.contains(&ours) && why.contains(&other), "{why}");
    }

    /// A held SP1 lock whose bundle's guest-memory limit is above the prove workers' now is the
    /// host's to fail; at or below it, a risc0 lock, or a record without a limit is not judged.
    #[test]
    fn a_held_sp1_lock_under_a_lowered_limit_is_the_hosts() {
        let gib = 1u64 << 30;
        assert_eq!(
            held_sp1_limit_lowered(true, Some(24 * gib), || 16 * gib),
            Some((24 * gib, 16 * gib))
        );
        assert_eq!(
            held_sp1_limit_lowered(true, Some(16 * gib), || 16 * gib),
            None
        );
        assert_eq!(
            held_sp1_limit_lowered(true, Some(9 * gib), || 24 * gib),
            None
        );
        assert_eq!(held_sp1_limit_lowered(true, None, || 1), None);
        assert_eq!(
            held_sp1_limit_lowered(false, Some(24 * gib), || unreachable!("risc0")),
            None
        );
        let f = LockFailure::host(PostLockFailureClass::ResourceLimit);
        assert!(!f.caller && f.slot.is_none());
    }

    /// A cap above one proof's budget is warned about at start (every SP1 witness job would be
    /// skipped), with the figure that works and the guest size it gives; one within it is not.
    /// On a 32 GB host (about 31.3 GiB seen) the budget is about 20.5 GiB, so 31 GiB is refused.
    #[test]
    fn an_sp1_execute_cap_the_host_can_never_charge_is_warned_about() {
        let gib = 1u64 << 30;
        let admissible = zkminer_prover::memory::max_admissible_budget(31 * gib + gib / 4);
        assert!(
            admissible < 21 * gib && admissible > 20 * gib,
            "{admissible}"
        );
        let w = sp1_execute_cap_warning(31 * gib, admissible).expect("warned");
        assert!(w.contains("sp1_execute_memory_bytes"), "{w}");
        assert!(w.contains(&format!("at most {admissible}")), "{w}");
        assert!(w.contains("13."), "{w}");
        assert_eq!(sp1_execute_cap_warning(16 * gib, admissible), None);
        assert_eq!(sp1_execute_cap_warning(admissible, admissible), None);
        // Whatever the warning names is admitted by the room check.
        assert_eq!(sp1_execute_room_verdict(admissible, admissible, true), None);
    }

    /// An SP1 execute's cap that can never fit is refused until the host changes, one that does
    /// not fit now is deferred before the builder; one that ran its builder and then could not run
    /// its execute is deferred a bounded number of times, then a bounded backoff, never the
    /// caller's.
    #[test]
    fn an_sp1_execute_without_room_is_judged_before_the_builder_and_bounded_after() {
        let gib = 1u64 << 30;
        assert_eq!(sp1_execute_room_verdict(16 * gib, 40 * gib, true), None);
        assert_eq!(
            sp1_execute_room_verdict(16 * gib, 40 * gib, false).map(|v| v.0),
            Some(SkipReason::HostBusy)
        );
        let never = sp1_execute_room_verdict(16 * gib, 9 * gib, true).unwrap();
        assert_eq!(never.0, SkipReason::LimitsAboveHostMaxima);
        assert!(!never.0.verdict().blames_caller);
        for n in 1..SP1_EXECUTE_DEFERRALS_MAX {
            assert_eq!(
                sp1_execute_deferral_reason(n, SkipReason::HostBusy),
                SkipReason::HostBusy
            );
        }
        let r = sp1_execute_deferral_reason(SP1_EXECUTE_DEFERRALS_MAX, SkipReason::HostBusy);
        assert_eq!(r, SkipReason::ProveResources);
        assert!(!r.verdict().blames_caller);
    }

    /// One more SP1 claim waits when the SP1 claims not proving yet, inline and witness together,
    /// already fill what the host stages, as the inline gate rules.
    #[test]
    fn an_sp1_witness_claim_counts_the_sp1_claims_waiting() {
        // Room for one, nothing proving: one claim may wait, not two.
        assert!(sp1_claims_queued(0, 0, 1, false).is_none());
        assert!(sp1_claims_queued(0, 1, 1, false).is_some());
        assert!(sp1_claims_queued(1, 0, 1, false).is_some());
        // One proving (counted among the waiting, inline or witness): one may queue behind it.
        assert!(sp1_claims_queued(1, 0, 1, true).is_none());
        assert!(sp1_claims_queued(0, 1, 1, true).is_none());
        let why = sp1_claims_queued(1, 1, 1, true).unwrap();
        assert!(why.contains("1 inline, 1 witness"), "{why}");
        assert!(sp1_claims_queued(0, 2, 1, true).is_some());
        // A witness lock's proof counts until it has finished.
        assert!(!proof_finished(&MinerJobStatus::Queued));
        assert!(!proof_finished(&MinerJobStatus::Proving {
            progress: 0.5,
            elapsed_secs: 1
        }));
        assert!(proof_finished(&MinerJobStatus::Submitting));
        // Room unread: no limit.
        assert!(sp1_claims_queued(5, 5, usize::MAX, false).is_none());
    }

    /// The lock takes a card only among those still enabled; a gate that fit any card still does.
    #[test]
    fn a_lock_takes_only_cards_still_enabled() {
        let fits = vec![("gpu0".to_string(), 10), ("gpu1".to_string(), 20)];
        assert_eq!(
            enabled_fits(&fits, &["gpu1".to_string()]),
            vec![("gpu1".to_string(), 20)]
        );
        assert!(enabled_fits(&fits, &["gpu2".to_string()]).is_empty());
        assert!(enabled_fits(&[], &["gpu0".to_string()]).is_empty());
    }

    /// A proof refused before it started because the card's memory was held elsewhere (or host RAM
    /// the attempt never reached) is this host's: counted against the caller, three such locks in a
    /// row left a well-behaved caller no longer admitted. One stopped part-way because another
    /// program's memory pushed it off the card (Windows' eviction, which the dispatcher reports only
    /// with evidence of that program) is this host's too, by the dispatcher's typing: on its slot,
    /// but neither the caller's nor the card's (counted apart). A GPU OOM stays the card's.
    #[test]
    fn a_proof_refused_for_memory_before_it_started_is_not_the_callers() {
        use zkminer_prover_protocol::types::{GpuMemoryShortage, WorkerProofError};
        let q = HashSet::new();
        let short = |evicted_bytes| {
            anyhow::Error::new(GpuMemoryShortage {
                slot_key: "risc0:cuda:0".into(),
                foreign_bytes: 19 << 30,
                sibling_bytes: 0,
                available_bytes: 12 << 30,
                needed_bytes: Some(15 << 30),
                ours_in_the_way: false,
                total_bytes: 32 << 30,
                evicted_bytes,
            })
        };
        let refused = prove_failure(
            &short(0),
            Some("risc0:cuda:0".into()),
            &q,
            None,
            hosts_doing(&short(0)),
        );
        assert_eq!(
            refused,
            LockFailure::host(PostLockFailureClass::ResourceLimit)
        );
        assert!(!refused.caller && refused.slot.is_none());
        assert!(hosts_doing(&short(4 << 30)));
        let stopped = prove_failure(&short(4 << 30), Some("risc0:cuda:0".into()), &q, None, true);
        assert!(!stopped.caller && stopped.outside);
        assert_eq!(stopped.slot.as_deref(), Some("risc0:cuda:0"));
        assert_eq!(stopped.class, PostLockFailureClass::ResourceLimit);
        let crashed = anyhow::Error::new(WorkerProofError {
            kind: zkminer_prover_protocol::types::ErrorKind::ProofFailed,
            slot_key: "risc0:cuda:0".into(),
            message: "boom".into(),
        });
        assert!(!hosts_doing(&crashed));
        assert_eq!(
            prove_failure(&crashed, Some("gpu0".into()), &q, None, false),
            LockFailure::on(Some("gpu0".into()), PostLockFailureClass::Gpu, &q)
        );
    }

    /// The witness lock's GPU-memory wait reads the job clock as the inline loop does: held, it
    /// waits; otherwise the credit still coming (a full grace after a hold, a running grace's tail)
    /// is counted in the time left.
    #[test]
    fn the_gpu_memory_wait_counts_the_job_clock_as_the_inline_loop_does() {
        use zkminer_chain::jobs::{GovernanceHold, JobClockState};
        let s = Duration::from_secs;
        let held = JobClockState {
            hold: Some(GovernanceHold::Paused),
            tail: 0,
        };
        assert_eq!(clock_credit(Some(&held)), (true, s(900)));
        let tail = JobClockState {
            hold: None,
            tail: 420,
        };
        assert_eq!(clock_credit(Some(&tail)), (false, s(420)));
        assert_eq!(clock_credit(None), (false, s(0)));
        // A running tail turns a release into a wait: 60 s on the view, 420 s still coming.
        let left = s(60) + clock_credit(Some(&tail)).1;
        assert_eq!(
            run::gpu_memory_wait(Some(s(120)), Some(s(60)), 0, false),
            run::GpuMemoryWait::ReleaseForTime
        );
        assert_eq!(
            run::gpu_memory_wait(Some(s(120)), Some(left), 0, false),
            run::GpuMemoryWait::Wait
        );
        // The loop itself: the clock is read on a shortage, held waits, the credit is added, and
        // our own memory in the way is never released for time.
        let src = include_str!("runtime.rs");
        let arm = &src[src
            .find("let (held, coming) = clock_credit(clock.as_ref());")
            .unwrap()..];
        let arm = &arm[..arm.find("run::GpuMemoryWait::CapReached => {").unwrap()];
        assert!(arm.contains("let held_wait = held && estimate.is_some();"));
        assert!(arm.contains("let next = if held_wait {"));
        assert!(arm.contains(".map(|b| b.saturating_sub(reserve) + coming);"));
        assert!(arm.contains("shortage.ours_in_the_way,"));
        // The cap counts only its own waits, and a capped refusal still backs off (both loops).
        assert!(arm.contains("capped_gpu_waits,\n"));
        assert!(arm.contains("capped_gpu_waits += 1;"));
        let capped = &src[src.find("run::GpuMemoryWait::CapReached => {\n").unwrap()..];
        assert!(capped[..700].contains("run::GPU_MEMORY_BACKOFF_SECS"));
        let inline = include_str!("../../run.rs");
        let out = &inline[inline.find("ran out of free GPU-memory waits").unwrap()..];
        assert!(
            out[..600].contains("tokio::time::sleep(Duration::from_secs(GPU_MEMORY_BACKOFF_SECS))")
        );
        assert!(inline.contains("capped_gpu_memory_waits,\n"));
        assert!(inline.contains("capped_gpu_memory_waits += 1;"));
    }

    /// An attempt refunded (killed at a stale cutoff that a pause credit moved, or a wait for GPU
    /// memory) leaves the earlier guest failure as it was: it is not the job's failure, and a later
    /// refusal before the start must not charge it to the caller. An overrun after a GPU-memory wait
    /// is not the caller's either.
    #[test]
    fn a_refunded_attempt_is_not_kept_as_the_guests_failure() {
        let src = include_str!("runtime.rs");
        let start = src
            .find("let earlier_failure = guest_failure.clone();")
            .unwrap();
        let arm = &src[start..];
        let arm = &arm[..arm
            .find("} else if let Some(shortage) = e.downcast_ref::<HostMemoryShortage>()")
            .unwrap()];
        // Both refunds restore it, before they continue, and so does a wait for a backend that
        // cannot run here (nothing of the job ran).
        assert_eq!(arm.matches("guest_failure = earlier_failure;").count(), 3);
        let refund = arm.find("guest_failure = earlier_failure;").unwrap();
        assert!(arm[refund..].trim_start().starts_with(
            "guest_failure = earlier_failure;
                            attempt = attempt.saturating_sub(1);
                            continue;"
        ));
        assert!(arm.contains("f.caller &= !waited_for_gpu_memory;"));
        assert!(src.contains(
            "caller: ran\n                            && cutoff == l.lock_deadline\n                            \
             && !waited_for_gpu_memory\n                            && !waiting_for_backend,"
        ));
        // The wait forgives only the overrun built for this refusal, never a carried guest
        // failure: the exemption sits in the overrun's own arm, after the carried one is taken.
        let carried = arm
            .find("guest_failure.take().unwrap_or(LockFailure::host(")
            .unwrap();
        let exempt = arm.find("f.caller &= !waited_for_gpu_memory;").unwrap();
        let own = arm.find("PostLockFailureClass::ProveTimeEstimate,\n                                &quarantined,").unwrap();
        assert!(carried < own && own < exempt);
        // And the abandon at the top of the loop keeps a carried guest failure too.
        assert!(src.contains("l.failure = Some(guest_failure.take().unwrap_or(LockFailure {\n                        slot: None,\n                        class: PostLockFailureClass::ProveTimeEstimate,"));
    }

    /// A host-RAM refusal before the proof ran is the host's, one after it ran (an OOM kill) the
    /// card's; one the worker reported itself (SP1 Metal's marker) is not taken as the host's; and
    /// a refusal before the start does not forgive an earlier attempt that ran the guest and
    /// failed.
    #[test]
    fn a_refusal_before_the_start_forgives_no_earlier_guest_failure() {
        use zkminer_prover_protocol::types::{
            HostMemoryKind, HostMemoryShortage, WorkerReportedRefusal,
        };
        let q = HashSet::new();
        let host = |attempted| {
            anyhow::Error::new(HostMemoryShortage {
                kind: HostMemoryKind::Ram,
                attempted,
                slot_key: "sp1:cuda:0".into(),
                needed: 30 << 30,
                reserved: 0,
                available: 8 << 30,
            })
        };
        let slot = || Some("sp1:cuda:0".to_string());
        assert_eq!(
            prove_failure(&host(false), slot(), &q, None, false),
            LockFailure::host(PostLockFailureClass::ResourceLimit)
        );
        assert!(refused_before_start(&host(false)));
        let oom = prove_failure(&host(true), slot(), &q, None, hosts_doing(&host(true)));
        assert!(oom.caller);
        assert_eq!(oom.slot, slot());
        assert!(!refused_before_start(&host(true)));
        let reported = host(false).context(WorkerReportedRefusal);
        assert!(!refused_before_start(&reported));
        assert!(prove_failure(&reported, slot(), &q, None, false).caller);
        let earlier = gpu_failure("sp1:cuda:1");
        assert_eq!(
            prove_failure(&host(false), slot(), &q, Some(earlier.clone()), false),
            earlier
        );
        // Killed while it stayed within what it was given, because the host ran short for
        // another reason (`ShortageOutsideTheJob`): this host's, not the caller's; an earlier
        // attempt of the guest that failed otherwise stands.
        let outside = host(true).context(zkminer_prover_protocol::types::ShortageOutsideTheJob);
        assert!(hosts_doing(&outside));
        let f = prove_failure(&outside, slot(), &q, None, true);
        assert!(!f.caller && f.outside && f.slot == slot());
        assert_eq!(
            prove_failure(&outside, slot(), &q, Some(earlier.clone()), true),
            earlier
        );
        // A refusal for want of time to start never ran the guest either.
        let late = anyhow::Error::new(zkminer_prover_protocol::types::ProofDeadlineReached {
            detail: "x".into(),
            before_start: true,
        });
        assert!(refused_before_start(&late));
    }

    /// The status line counts a verdict as declining its job when it lasts: final, until this
    /// host changes, or until the job is terminal; a deferral or a backoff still to run is a retry.
    #[test]
    fn a_lasting_verdict_is_counted_as_declined_not_as_a_retry() {
        let now = now_unix();
        assert!(verdict_lasts(
            SkipReason::CapabilityNotProvisioned,
            now + 60,
            false
        ));
        assert!(verdict_lasts(
            SkipReason::NotAdmitted,
            VERDICT_UNTIL_TERMINAL,
            false
        ));
        assert!(verdict_lasts(SkipReason::NotAdmitted, now + 60, true));
        assert!(!verdict_lasts(SkipReason::NotAdmitted, now + 60, false));
        let set = Mutex::new(HashSet::new());
        let j = B256::repeat_byte(0x77);
        note_lasting(&set, j, true);
        assert!(lock(&set).contains(&j));
        note_lasting(&set, j, false);
        assert!(!lock(&set).contains(&j));
    }

    /// The warm worker is credited at the claim gate only when nothing else of its backend is
    /// outstanding: no other witness lock of it holding a card, and no unfinished inline job on it
    /// or on a backend not known yet.
    #[test]
    fn a_warm_worker_is_credited_only_when_nothing_else_of_its_backend_is_outstanding() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(outstanding_on("sp1", &[], &[]), (0, 0));
        assert_eq!(outstanding_on("sp1", &s(&["risc0:cuda:0"]), &[]), (1, 0));
        assert_eq!(outstanding_on("sp1", &s(&["sp1:intel:0"]), &[]), (1, 1));
        assert_eq!(
            outstanding_on("sp1", &s(&[""]), &[]),
            (1, 1),
            "not known yet: counted"
        );
        assert_eq!(outstanding_on("sp1", &[], &["sp1"]), (1, 1));
        assert_eq!(outstanding_on("sp1", &[], &["risc0"]), (1, 0));
    }

    /// A witness proof's host-memory verdict: RAM first, then, on Windows only, commit. A proof that
    /// fits RAM but not what can be committed (an SP1 proof commits far more than it holds in RAM)
    /// is refused there, and elsewhere commit is never asked.
    #[test]
    fn a_witness_claim_is_held_to_commit_on_windows_as_its_dispatch_is() {
        const GIB: u64 = 1 << 30;
        let reserve = zkminer_prover::memory::DEFAULT_HOST_RESERVE_BYTES;
        let roomy = (0, 0, 40 * GIB + reserve, 64 * GIB);
        assert_eq!(host_room_verdict(true, 40 * GIB, roomy, || false), None);
        let short = host_room_verdict(true, 40 * GIB, roomy, || true).expect("short of commit");
        assert!(short.starts_with("host commit:"), "{short}");
        assert_eq!(
            host_room_verdict(false, 40 * GIB, roomy, || panic!(
                "commit is Windows' alone"
            )),
            None
        );
        // RAM short: refused for RAM, commit not asked.
        let ram = host_room_verdict(true, 41 * GIB, roomy, || panic!("RAM decided it"))
            .expect("short of RAM");
        assert!(ram.starts_with("host RAM:"), "{ram}");
        // The warm worker's holding is credited against free RAM.
        assert_eq!(
            host_room_verdict(
                true,
                41 * GIB,
                (GIB, 0, 40 * GIB + reserve, 64 * GIB),
                || false
            ),
            None
        );
    }

    /// Of two witness claims of one backend whose gates both credited its warm worker, the first to
    /// take a card keeps the credit; the second is judged without it, and turned away when it does
    /// not fit so. A claim of the other backend, or one that fits without the credit, is not.
    #[tokio::test]
    async fn two_witness_claims_of_a_backend_do_not_both_take_its_warm_worker_credit() {
        let (rt, _) = test_runtime(false).await;
        rt.note_cards(0, 4, vec![], vec![]);
        let sp1_ps = zkminer_chain::auction::ProofSystem::Sp1Groth16.id();
        let (a, b, c, d) = (
            B256::repeat_byte(0xa1),
            B256::repeat_byte(0xb2),
            B256::repeat_byte(0xc3),
            B256::repeat_byte(0xd4),
        );
        for j in [a, b, c, d] {
            lock(&rt.tasks).insert(j, task(Phase::Simulating));
        }
        for j in [a, b, d] {
            rt.note_job_system(j, sp1_ps);
        }
        let gate = |ps| GateOk {
            proof_system_id: ps,
            reservation: 0,
            window: 3_600,
            fulfil_gas: 0,
            exposure: run::collateral::Exposure {
                program: B256::ZERO,
                submitter: Address::ZERO,
                collateral: 0,
            },
            fits: vec![],
            prove_secs: 60,
            post_proof_secs: 0,
            executed_po2s: vec![],
            host_room: None,
        };
        let short = || Some(("sp1", Some("host RAM: short".to_string())));
        assert_eq!(rt.take_card(a, &gate(sp1_ps), &[], short()), Ok(true));
        assert_eq!(
            rt.take_card(b, &gate(sp1_ps), &[], short()),
            Err("host RAM: short".to_string())
        );
        assert!(!lock(&rt.tasks)[&b].phase.holds_card());
        // Fits without the credit: takes its card.
        assert_eq!(
            rt.take_card(d, &gate(sp1_ps), &[], Some(("sp1", None))),
            Ok(true)
        );
        // A risc0 claim beside them keeps its own backend's credit.
        assert_eq!(
            rt.take_card(
                c,
                &gate(B256::ZERO),
                &[],
                Some(("risc0", Some("host RAM: short".to_string())))
            ),
            Ok(true)
        );
    }

    fn gpu_failure(slot: &str) -> LockFailure {
        LockFailure::on(
            Some(slot.into()),
            PostLockFailureClass::Gpu,
            &HashSet::new(),
        )
    }

    /// The brain's room rule released a witness lock it found too close to its deadline, with no
    /// verdict: the job reopened, and after a restart it could be locked again. And a store pass that
    /// re-drove the lock just as the brain spawned that release could not see it. The release now
    /// takes the job in the runtime first (a store pass then leaves it alone, and one that took it
    /// first wins), and records the job's verdict before the release is sent.
    #[tokio::test]
    async fn a_room_rule_release_owns_the_lock_and_records_a_verdict() {
        let (rt, s) = test_runtime(true).await;
        let jid = B256::repeat_byte(0x51);
        note_class(jid, Class::Witness);
        let ReleaseClaim::Witness(release) = rt.claim_release(jid) else {
            panic!("a witness lock")
        };
        assert!(rt.owns(jid));
        assert!(
            !rt.drive_recovered(jid),
            "the store pass cannot re-drive it meanwhile"
        );
        assert!(
            matches!(rt.claim_release(jid), ReleaseClaim::Owned),
            "nor a second release"
        );
        assert_eq!(rt.witness_locks(), 0, "a release holds no card");
        release
            .record_verdict("released by the recovery room rule")
            .await;
        let v = s.as_ref().unwrap().store.verdict(jid).unwrap().unwrap();
        assert_eq!(
            (v.reason, v.expires_at),
            (SkipReason::PostLockFailure, VERDICT_UNTIL_TERMINAL)
        );
        assert_eq!(
            rt.caller_post_lock_failures_now(Address::ZERO).await,
            0,
            "no caller is counted"
        );
        drop(release);
        assert!(!rt.owns(jid));
        // The other way round: a store pass that took the lock first keeps it, and no release goes.
        let other = B256::repeat_byte(0x52);
        note_class(other, Class::Witness);
        lock(&rt.tasks).insert(other, task(Phase::Locked));
        assert!(matches!(rt.claim_release(other), ReleaseClaim::Owned));
        // An inline lock is not the runtime's.
        assert!(matches!(
            rt.claim_release(B256::repeat_byte(0x53)),
            ReleaseClaim::NotWitness
        ));
        // A shutdown release records it too, once.
        let third = B256::repeat_byte(0x54);
        note_class(third, Class::Witness);
        rt.note_release(third, "released at shutdown").await;
        rt.note_release(third, "released at shutdown").await;
        assert_eq!(
            s.as_ref()
                .unwrap()
                .store
                .verdict(third)
                .unwrap()
                .unwrap()
                .attempts,
            1
        );
    }

    /// What the drain waits for: a task that drives a claim or a lock (its intent journaled, the
    /// claim sent, the lock held or being released), not one still simulating (it holds no
    /// collateral, and shutdown aborts it).
    #[tokio::test]
    async fn the_drain_waits_for_claims_and_locks_not_simulations() {
        let (rt, _s) = test_runtime(false).await;
        let jid = B256::repeat_byte(0x71);
        assert!(!rt.drives_lock(jid));
        for (phase, drives) in [
            (Phase::Simulating, false),
            (Phase::Claiming, true),
            (Phase::Locked, true),
            (Phase::Proved, true),
            (Phase::Releasing, true),
        ] {
            lock(&rt.tasks).insert(jid, task(phase));
            assert_eq!(rt.drives_lock(jid), drives, "{phase:?}");
            assert!(rt.owns(jid));
        }
        lock(&rt.tasks).remove(&jid);
    }

    /// A job waiting only for collateral room reserves it and is looked at again soon, with the
    /// short retry persisted too (a restart, or an expired cache entry, reads the store's); any other
    /// verdict takes the reservation back.
    #[tokio::test]
    // The guard only keeps the registry's other tests out meanwhile (a single-threaded test runtime).
    #[allow(clippy::await_holding_lock)]
    async fn waiting_for_room_reserves_it_and_retries_soon() {
        let (rt, s) = test_runtime(true).await;
        let jid = B256::repeat_byte(0x61);
        let _turn = run::collateral::registry_turn();
        run::collateral::unreserve(jid);
        let exposure = run::collateral::Exposure {
            program: B256::repeat_byte(0x62),
            submitter: Address::repeat_byte(0x63),
            collateral: 100,
        };
        rt.wait_for_room(
            jid,
            Address::repeat_byte(0x63),
            CapWait {
                exposure,
                caps: run::collateral::Caps::default(),
                why: "full".into(),
            },
            "claim gate",
        )
        .await;
        assert!(run::collateral::is_reserved(jid));
        let v = s.as_ref().unwrap().store.verdict(jid).unwrap().unwrap();
        assert_eq!(v.reason, SkipReason::NotAdmitted);
        assert_eq!(v.expires_at - v.recorded_at, CAP_WAIT_RETRY_SECS);
        // Renewed by the next wait, still short.
        rt.wait_for_room(
            jid,
            Address::repeat_byte(0x63),
            CapWait {
                exposure,
                caps: run::collateral::Caps::default(),
                why: "full".into(),
            },
            "at the lock",
        )
        .await;
        let v = s.as_ref().unwrap().store.verdict(jid).unwrap().unwrap();
        // A deferral takes no attempt and keeps what the count is of (counts are per reason).
        assert_eq!(
            (v.attempts, v.expires_at - v.recorded_at),
            (0, CAP_WAIT_RETRY_SECS)
        );
        // Held back by this host for the moment (no card, the signer): it keeps its room, and is
        // looked at again soon, so the pass that does renews it before it lapses.
        rt.record_verdict(jid, Address::ZERO, SkipReason::NotAdmitted, "no card free")
            .await;
        assert!(run::collateral::is_reserved(jid));
        let v = s.as_ref().unwrap().store.verdict(jid).unwrap().unwrap();
        assert_eq!(v.expires_at - v.recorded_at, CAP_WAIT_RETRY_SECS);
        // A backoff reason (RAM, an endpoint) gives the room up: it is retried after minutes.
        rt.record_verdict(jid, Address::ZERO, SkipReason::ProveResources, "RAM busy")
            .await;
        assert!(!run::collateral::is_reserved(jid));
        assert!(run::collateral::reserve(
            jid,
            exposure,
            run::collateral::Caps::default()
        ));
        // Judged otherwise: it no longer waits for room.
        rt.record_verdict(jid, Address::ZERO, SkipReason::DeadlineMargin, "too late")
            .await;
        assert!(!run::collateral::is_reserved(jid));
    }

    /// A brain pass that stayed deferred over one unreadable job (or a claim that might still be
    /// pending) never enabled eviction, so the store filled. A pass whose chain scan was complete now
    /// enables it, sparing only the bundles of the jobs it left undecided; a pass whose scan failed
    /// still does not (a lock of ours could be anywhere).
    #[tokio::test]
    async fn an_undecided_job_no_longer_holds_eviction_back() {
        let (rt, _s) = test_runtime(true).await;
        rt.note_recovery_pass(false, vec![]);
        assert!(
            !rt.brain_recovered.load(Ordering::SeqCst),
            "a failed chain scan hands over nothing"
        );
        let undecided = B256::repeat_byte(0x81);
        rt.note_recovery_pass(true, vec![undecided]);
        assert!(rt.brain_recovered.load(Ordering::SeqCst));
        assert!(lock(&rt.undecided).contains(&undecided));
        rt.note_recovery_pass(true, vec![]);
        assert!(lock(&rt.undecided).is_empty(), "decided by a later pass");
    }

    /// `[witness] enabled = false` was read only at startup, although §20.4 calls it a hot kill
    /// switch. The configuration file is read again: `false` switches serving off at once (running
    /// simulations aborted) and keeps it off through the self-tests; `true` again resumes; a file that
    /// is gone changes nothing.
    #[tokio::test]
    async fn the_kill_switch_is_hot() {
        let (rt, _s) = test_runtime(false).await;
        *lock(&rt.serve) = Some(Arc::new(ZkMinerConfig::default()));
        rt.enabled.store(true, Ordering::SeqCst);
        let sim = AbortToken::new();
        lock(&rt.tasks).insert(
            B256::repeat_byte(0x91),
            Task::new(sim.clone(), Phase::Simulating),
        );
        let held = AbortToken::new();
        lock(&rt.tasks).insert(
            B256::repeat_byte(0x92),
            Task::new(held.clone(), Phase::Locked),
        );

        let dir = std::env::temp_dir().join(format!("zkminer-killswitch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "[witness]\nenabled = false\n").unwrap();
        assert!(!configured_witness_enabled(&path).unwrap());
        rt.apply_enabled(configured_witness_enabled(&path).unwrap());
        assert!(!rt.enabled.load(Ordering::SeqCst), "switched off at once");
        assert!(sim.is_aborted(), "a running simulation is aborted");
        assert!(!held.is_aborted(), "a held lock continues");
        assert_eq!(
            rt.self_test_round().await,
            SelfTestRound::SwitchedOff,
            "the self-tests do not switch it back on"
        );
        assert!(!rt.try_start_serving().await, "nor does a start");
        std::fs::write(&path, "[witness]\nenabled = true\n").unwrap();
        rt.apply_enabled(configured_witness_enabled(&path).unwrap());
        assert!(!rt.switched_off.load(Ordering::SeqCst));
        std::fs::remove_file(&path).unwrap();
        assert!(
            configured_witness_enabled(&path).is_err(),
            "a missing file is not the defaults"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A serving start whose self-test timed out left serving off until a restart: the hourly loop
    /// skipped while nothing was serving. It now tries the start again.
    #[tokio::test]
    async fn the_hourly_round_retries_a_failed_start() {
        let (rt, _s) = test_runtime(false).await;
        assert_eq!(rt.self_test_round().await, SelfTestRound::NotEnabled);
        // A start that fails at once (this configuration does not validate): tried again each round.
        *lock(&rt.serve) = Some(Arc::new(ZkMinerConfig::default()));
        assert_eq!(rt.self_test_round().await, SelfTestRound::StartRetried);
        assert!(!rt.enabled.load(Ordering::SeqCst));
        assert_eq!(
            rt.self_test_round().await,
            SelfTestRound::StartRetried,
            "and again"
        );
        rt.starting.store(true, Ordering::SeqCst);
        assert_eq!(
            rt.self_test_round().await,
            SelfTestRound::Starting,
            "never two starts at once"
        );
    }

    /// A broker that exited on its own was never replaced: every hourly round found it gone and
    /// switched serving off again, until the miner was restarted. The first one is replaced at
    /// once; brokers that keep exiting early, after a wait that doubles up to the hourly round's;
    /// one that had run for an hour starts the count over.
    #[test]
    fn a_broker_that_exited_is_replaced_with_a_growing_wait() {
        let secs = |n: u32| broker_restart_wait(n).as_secs();
        assert_eq!(
            (0..9).map(secs).collect::<Vec<_>>(),
            vec![0, 60, 120, 240, 480, 960, 1920, 3600, 3600]
        );
        assert_eq!(secs(u32::MAX), 3600, "never longer than the hourly round");

        let t0 = Instant::now();
        let mut r = BrokerRestarts::default();
        assert!(r.due.is_none(), "nothing is owed while the broker runs");
        // Ran for a day, then crashed: replaced now.
        assert_eq!(r.exited(Duration::from_secs(86_400), t0), Duration::ZERO);
        assert_eq!(r.due, Some(t0));
        // Its replacement dies after five seconds, and the next ones too.
        let early = Duration::from_secs(5);
        assert_eq!(r.exited(early, t0), Duration::from_secs(60));
        assert_eq!(r.due, Some(t0 + Duration::from_secs(60)));
        assert_eq!(r.exited(early, t0), Duration::from_secs(120));
        assert_eq!(r.exited(early, t0), Duration::from_secs(240));
        // One that stayed up for the stable time starts over.
        assert_eq!(r.exited(BROKER_STABLE_AFTER, t0), Duration::ZERO);
        assert_eq!(r.exited(early, t0), Duration::from_secs(60));
    }

    /// One `eth_chainId` that an endpoint did not answer at the hourly self-test switched all
    /// witness serving off until the next hourly round. When that is all that failed, the
    /// self-tests run again after 5 minutes (doubling up to the hour); any other failed check, a
    /// wrong chain id among them, waits for the hourly round as before.
    #[tokio::test]
    async fn a_self_test_that_only_found_an_endpoint_silent_runs_again_within_minutes() {
        use SelfTestCheck::*;
        let passed = [(LoopbackDenied, true), (SeccompActive, true)];
        let with = |failed: &[SelfTestCheck]| {
            let mut c = passed.to_vec();
            c.extend(failed.iter().map(|f| (*f, false)));
            c.push((ConnectorRefusesBadIndex, true));
            c
        };
        assert!(only_unanswered(&with(&[EndpointsReachable])));
        assert!(only_unanswered(&with(&[ArtifactEndpointReachable])));
        assert!(only_unanswered(&with(&[
            EndpointsReachable,
            ArtifactEndpointReachable
        ])));
        assert!(!only_unanswered(&with(&[])), "nothing failed");
        for other in [
            EndpointsChainId,
            ArtifactEndpointChainId,
            SeccompActive,
            LandlockActive,
            LoopbackDenied,
            RoleEntriesPublic,
            ConnectedPrefixDenied,
            SocketOptionsDenied,
            ConnectorRefusesPrivate,
        ] {
            assert!(!only_unanswered(&with(&[other])), "{other:?}");
            assert!(
                !only_unanswered(&with(&[EndpointsReachable, other])),
                "{other:?} beside a silent endpoint"
            );
        }
        assert_eq!(
            (0..6)
                .map(|n| endpoint_retry_wait(n).as_secs() / 60)
                .collect::<Vec<_>>(),
            vec![5, 10, 20, 40, 60, 60]
        );
        assert_eq!(endpoint_retry_wait(u32::MAX), SELF_TEST_EVERY);

        let (rt, _s) = test_runtime(false).await;
        rt.enabled.store(true, Ordering::SeqCst);
        let failure = |unanswered_only| BrokerTestFailure {
            why: "the broker self-test failed: EndpointsReachable".into(),
            unanswered_only,
        };
        let t0 = Instant::now();
        rt.broker_test_failed(failure(true));
        assert!(
            !rt.enabled.load(Ordering::SeqCst),
            "serving is off meanwhile"
        );
        let due = lock(&rt.restarts).round_due.expect("a round is owed");
        assert!(due >= t0 + ENDPOINT_RETRY_WAIT && due < t0 + ENDPOINT_RETRY_WAIT * 2);
        assert!(!lock(&rt.restarts).early_round(t0), "not yet");
        assert!(lock(&rt.restarts).early_round(due), "then, once");
        assert!(!lock(&rt.restarts).early_round(due));
        // Still silent at the next round: twice as long.
        rt.broker_test_failed(failure(true));
        let due = lock(&rt.restarts).round_due.unwrap();
        assert!(due >= t0 + ENDPOINT_RETRY_WAIT * 2);
        // Another kind of failure, or a pass, goes back to the hourly round.
        rt.broker_test_failed(failure(false));
        assert!(lock(&rt.restarts).round_due.is_none());
        assert_eq!(lock(&rt.restarts).unanswered, 0);
    }

    /// The look between rounds starts the broker that is owed once its wait is over, and not
    /// before, not beside a start that is running, and not while serving is switched off.
    #[tokio::test]
    async fn the_owed_broker_is_started_when_its_wait_is_over() {
        let (rt, _s) = test_runtime(false).await;
        // A start that fails at once (this configuration does not validate) still is a start.
        *lock(&rt.serve) = Some(Arc::new(ZkMinerConfig::default()));
        let owed = |rt: &WitnessRuntime| lock(&rt.restarts).due;

        rt.watch_broker().await;
        assert!(owed(&rt).is_none(), "nothing owed, nothing started");

        let later = Instant::now() + Duration::from_secs(3600);
        lock(&rt.restarts).due = Some(later);
        rt.watch_broker().await;
        assert_eq!(owed(&rt), Some(later), "not before its wait is over");

        lock(&rt.restarts).due = Some(Instant::now());
        rt.switched_off.store(true, Ordering::SeqCst);
        rt.watch_broker().await;
        assert!(owed(&rt).is_some(), "not while serving is switched off");
        rt.switched_off.store(false, Ordering::SeqCst);

        rt.starting.store(true, Ordering::SeqCst);
        rt.watch_broker().await;
        assert!(owed(&rt).is_some(), "not beside a start that is running");
        rt.starting.store(false, Ordering::SeqCst);

        rt.watch_broker().await;
        assert!(
            owed(&rt).is_none(),
            "started (and failed, with its own page)"
        );
        assert!(!rt.enabled.load(Ordering::SeqCst));
    }

    /// A sandbox self-test that did not finish held the one spawner thread, so every later builder,
    /// execute and broker start queued behind it. It runs on a thread of its own, and while one that
    /// did not finish still runs, the next fails at once.
    #[tokio::test]
    async fn a_stuck_sandbox_self_test_holds_nothing_else() {
        let (rt, _s) = test_runtime(false).await;
        rt.sandbox_test_running.store(true, Ordering::SeqCst);
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            rt.sandbox_self_test(Path::new("/nonexistent")),
        )
        .await;
        assert_eq!(
            r.expect("returns at once"),
            Err("the previous sandbox self-test has not finished".to_string())
        );
        rt.sandbox_test_running.store(false, Ordering::SeqCst);
        // A probe that does not exist fails the test on its own thread, and frees it.
        let r = rt
            .sandbox_self_test(Path::new("/nonexistent/zkminer-witness-sandbox-probe"))
            .await;
        assert!(r.is_err());
        assert!(!rt.sandbox_test_running.load(Ordering::SeqCst));
    }

    /// A store pass running as shutdown began re-drove held locks beside the drain's releases. Once
    /// shutdown has begun nothing re-drives a lock.
    #[tokio::test]
    async fn nothing_re_drives_a_lock_once_shutdown_began() {
        let (rt, _s) = test_runtime(false).await;
        rt.shutdown();
        assert!(!rt.drive_recovered(B256::repeat_byte(0x61)));
        assert!(rt.owned_jobs().is_empty());
    }

    /// A builder whose memory gave out while the host's commit was at its low-water mark
    /// (`ProveResources` at the builder) is set aside like a gate's passing refusal: no attempt,
    /// never final, never the caller's. Recorded as a backoff verdict, the eighth was final.
    #[test]
    fn a_builder_the_hosts_commit_ended_is_set_aside() {
        let src = include_str!("runtime.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        assert!(code.contains("|| (step == Step::Builder && reason == SkipReason::ProveResources)"));
        assert!(super::super::policy::passes_on_its_own(
            SkipReason::ProveResources
        ));
    }

    /// Witness jobs are held back while the host clock is behind the chain's by more than the
    /// broker's freshness tolerance; ahead, within it, or before any header, they are not.
    #[test]
    fn a_clock_off_by_more_than_the_brokers_freshness_holds_witness_jobs() {
        assert!(freshness_skew_refusal(Some(100), 36)
            .unwrap()
            .contains("behind"));
        assert_eq!(freshness_skew_refusal(Some(36), 36), None);
        // Ahead, or a reading that is only the latest block's age: never held (review F2).
        assert_eq!(freshness_skew_refusal(Some(-37), 36), None);
        assert_eq!(freshness_skew_refusal(Some(-8), 6), None);
        assert_eq!(freshness_skew_refusal(Some(-5), 36), None);
        assert_eq!(freshness_skew_refusal(None, 36), None);
        let src = include_str!("runtime.rs");
        let offer = &src[src.find("    fn offer(\n").unwrap()..];
        let offer = &offer[..offer.find("\n    }\n").unwrap()];
        assert!(
            offer.contains("return unserved(SERVING_OFF_SET_ASIDE, super::UNSERVED_CLOCK_SKEW);")
        );
    }

    /// An SP1 vkey derivation that ended without an answer counts against its ELF (and caller) only
    /// when it ended on its own: one this host ended (the machine slept through its watchdog, the
    /// host's memory ran short, the host stopped the worker) is retried with nothing counted, as the
    /// risc0 path treats the same ends.
    #[test]
    fn a_vkey_derivation_the_host_ended_is_not_the_elfs() {
        assert!(sp1_vkey_failed(true, false));
        assert!(!sp1_vkey_failed(true, true));
        assert!(!sp1_vkey_failed(false, false));
    }

    /// A refusal before the claim for a condition that passes on its own (host RAM or commit in use,
    /// a price still rising, fees, stake our own locks hold, an endpoint) sets the job aside for
    /// ten minutes, however often: as a backoff verdict, the eighth look in about an hour was final
    /// for 8 days. A judgement of the job's own run keeps its verdict.
    #[tokio::test]
    async fn a_passing_condition_before_the_claim_sets_the_job_aside_and_is_never_final() {
        let (rt, _s) = test_runtime(true).await;
        let jid = B256::repeat_byte(0x5a);
        for _ in 0..20 {
            rt.record_gate_refusal(jid, Address::ZERO, SkipReason::ProveResources, "host RAM")
                .await;
        }
        let v = rt.store().unwrap().verdict(jid).unwrap().unwrap();
        assert_eq!((v.reason, v.attempts), (SkipReason::ProveResources, 0));
        let left = v.expires_at.saturating_sub(now_unix());
        assert!(
            (super::super::policy::PASSING_SET_ASIDE_SECS - 5
                ..=super::super::policy::PASSING_SET_ASIDE_SECS)
                .contains(&left),
            "{left}"
        );
        assert!(!lock(&rt.verdict_lasting).contains(&jid), "not declined");
        // A guest's own failure is still judged.
        let guest = B256::repeat_byte(0x5b);
        rt.record_gate_refusal(guest, Address::ZERO, SkipReason::GuestFailed, "x")
            .await;
        rt.record_gate_refusal(guest, Address::ZERO, SkipReason::GuestFailed, "x")
            .await;
        let v = rt.store().unwrap().verdict(guest).unwrap().unwrap();
        assert_eq!(v.attempts, 2);
    }

    /// A fulfil that cannot land in its window (an endpoint down, fees above the ceiling, the DA
    /// throttle, a send not mined) is not counted against the caller: nothing of its guest caused
    /// it. Counted, one outage that stranded three of a caller's locks cut it off for a week.
    #[test]
    fn a_fulfil_that_cannot_land_is_not_the_callers() {
        assert!(!LockFailure::host(PostLockFailureClass::GasOrRpc).caller);
        let src = include_str!("runtime.rs");
        let send = &src[src.find("    async fn send_fulfil(").unwrap()..];
        let send = &send[..send.find("\n    }\n").unwrap()];
        assert!(
            send.contains("let chain = Some(LockFailure::host(PostLockFailureClass::GasOrRpc));")
        );
        assert!(send.matches("l.failure = chain.clone();").count() >= 3);
    }

    /// What a witness lock's worker returns is held to the bundle before anything is built on it:
    /// the journal it proved must be the bundle's (another run's was published, held to none of the
    /// limits the claim was judged on), and a Keccak STARK output's succinct receipt must be there
    /// and the job's (its checks: `fulfil::a_keccak_proofs_succinct_receipt_is_checked...`). A
    /// refusal ends that worker and proves the lock again elsewhere, never on the caller's account.
    #[tokio::test]
    async fn a_proof_of_another_run_from_the_worker_is_refused() {
        use zkminer_prover_protocol::OutputKind;
        let journal = b"the bundle's journal".to_vec();
        let expect: [u8; 32] = Sha256::digest(&journal).into();
        let proof = |journal: &[u8], succinct: Option<Vec<u8>>| ProofOutput {
            journal: journal.to_vec(),
            seal: Vec::new(),
            duration: Duration::from_secs(1),
            cycles: 1,
            succinct,
            host_peaks: None,
        };
        let groth16 = OutputKind::Groth16;
        assert_eq!(
            worker_proof_defect(&proof(&journal, None), expect, B256::ZERO, groth16).await,
            None
        );
        let other =
            worker_proof_defect(&proof(b"another run's", None), expect, B256::ZERO, groth16).await;
        assert!(other.is_some_and(|w| w.contains("not the bundle's")));
        let keccak = OutputKind::KeccakStark;
        let missing = worker_proof_defect(&proof(&journal, None), expect, B256::ZERO, keccak).await;
        assert!(missing.is_some_and(|w| w.contains("succinct receipt")));
        let garbage = worker_proof_defect(
            &proof(&journal, Some(vec![1, 2, 3])),
            expect,
            B256::ZERO,
            keccak,
        )
        .await;
        assert!(garbage.is_some_and(|w| w.contains("does not decode")));
        // In the loop: checked before the proof is returned; a refusal recycles the worker and is
        // this host's (counted apart), not the caller's.
        let src = include_str!("runtime.rs");
        let arm = &src[src.find("Ok(WitnessProveOutcome::Proved(p)) => {").unwrap()..];
        let ok = arm.find("return Ok(Proved {").unwrap();
        let check = arm.find("worker_proof_defect(").unwrap();
        assert!(check < ok);
        assert!(arm[..ok].contains("pool.recycle_slot(&slot)"));
        assert!(arm[..ok].contains("LockFailure::outside("));
    }

    /// A failure this host's by the dispatcher's account (memory another program took, a proof
    /// another program's VRAM pushed off its card, a declined worker, a full segment volume)
    /// strikes neither the caller nor the card: two callers' such failures on one card quarantine
    /// nothing, and a caller's are counted apart, every HOST_FAILURES_PER_STRIKE of them a strike
    /// (a worker a guest took over can make a failure read so).
    #[tokio::test]
    async fn host_failures_strike_neither_the_caller_nor_the_card() {
        let (rt, _s) = test_runtime(true).await;
        let (a, b) = (Address::repeat_byte(0xa8), Address::repeat_byte(0xb8));
        let outside =
            || LockFailure::outside(Some("gpu0".into()), PostLockFailureClass::ResourceLimit);
        rt.record_post_lock_failure(B256::repeat_byte(0x81), a, &outside())
            .await;
        rt.record_post_lock_failure(B256::repeat_byte(0x82), b, &outside())
            .await;
        assert_eq!(rt.caller_post_lock_failures_now(a).await, 0);
        assert_eq!(rt.caller_post_lock_failures_now(b).await, 0);
        assert!(
            rt.quarantined(&["gpu0".to_string()]).await.is_empty(),
            "two callers, and the card is not quarantined"
        );
        rt.record_post_lock_failure(B256::repeat_byte(0x83), a, &outside())
            .await;
        assert_eq!(
            rt.caller_post_lock_failures_now(a).await,
            1,
            "the second such of a's locks is one strike"
        );
        // Its job still gets its final verdict.
        let v = rt
            .store()
            .unwrap()
            .verdict(B256::repeat_byte(0x81))
            .unwrap()
            .unwrap();
        assert_eq!(v.reason, SkipReason::PostLockFailure);
    }

    /// The deadline checks before a claim judge this host as it is now (the cards enabled, their
    /// rates, the margin, its own queued Keccak STARK sessions), not the job, whose window starts at
    /// its lock: their refusals are looked at again, never final. `DeadlineMargin` was final at once,
    /// for 8 days: a card switched off for a minute declined every witness job judged meanwhile.
    #[test]
    fn the_deadline_checks_before_a_claim_are_not_final() {
        for reason in [SkipReason::LimitsAboveHostMaxima, SkipReason::NotAdmitted] {
            for prior in 0..20 {
                assert!(
                    !verdict_plan(reason, prior, 0.0).final_verdict,
                    "{reason:?}"
                );
            }
        }
        let src = include_str!("runtime.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests {").unwrap()];
        assert!(!code.contains("SkipReason::DeadlineMargin"));
    }

    /// A lock counts once against its caller however often it is driven again after its failure
    /// (kept through a pause or an unreadable lock state, re-driven every store pass): one lock alone
    /// took its caller to the limit. And the store pass leaves a lock kept through a pause to the
    /// brain, which drives it after the lift.
    #[tokio::test]
    async fn a_lock_driven_again_after_its_failure_counts_once() {
        let (rt, _s) = test_runtime(true).await;
        let c = Address::repeat_byte(0xc7);
        for _ in 0..3 {
            rt.record_post_lock_failure(B256::repeat_byte(0x71), c, &gpu_failure("gpu0"))
                .await;
        }
        assert_eq!(rt.caller_post_lock_failures_now(c).await, 1);
        rt.record_post_lock_failure(B256::repeat_byte(0x72), c, &gpu_failure("gpu0"))
            .await;
        assert_eq!(rt.caller_post_lock_failures_now(c).await, 2, "another lock");
        let src = include_str!("runtime.rs");
        let pass = &src[src
            .find("    async fn store_pass(self: &Arc<Self>) {")
            .unwrap()..];
        let pass = &pass[..pass.find("\n    }\n").unwrap()];
        assert_eq!(pass.matches("kept_through_pause(pin.job_id)").count(), 2);
    }

    /// An expired rate is paged once, then at most hourly, however many jobs ask on however many
    /// passes: one page per open job per 5 s pass turned `pages.log` over within minutes.
    #[test]
    fn an_expired_rate_is_paged_once_an_hour() {
        let last = AtomicU64::new(0);
        let t = 1_800_000_000u64;
        assert!(rate_page_due(&last, t), "the first time");
        for dt in [0, 5, 60, RATE_PAGE_EVERY_SECS - 1] {
            assert!(!rate_page_due(&last, t + dt), "again after {dt} s");
        }
        assert!(rate_page_due(&last, t + RATE_PAGE_EVERY_SECS));
        assert!(!rate_page_due(&last, t + RATE_PAGE_EVERY_SECS + 5));
    }

    /// `offer` decides an expired rate before any task starts (set aside, as serving off is), and
    /// sets a job aside, with a note, when no prove slot of its backend could name a build, instead
    /// of routing it `Witness` (kept, never simulated) on every pass.
    #[test]
    fn offer_sets_aside_jobs_this_host_cannot_serve_before_a_task_starts() {
        let src = include_str!("runtime.rs");
        let offer = &src[src.find("    fn offer(\n").unwrap()..];
        let offer = &offer[..offer.find("\n    }\n").unwrap()];
        let task = offer.find("t.insert(jid, Task::new(").unwrap();
        let rate = offer
            .find("return unserved(SERVING_OFF_SET_ASIDE, super::UNSERVED_RATE_EXPIRED);")
            .unwrap();
        let no_worker = offer
            .find("return unserved(UNSERVED_SET_ASIDE, super::UNSERVED_NO_PROVE_WORKER);")
            .unwrap();
        assert!(rate < task && no_worker < task);
        assert!(offer[..rate].contains("if self.rate_expired() {"));
        assert!(offer[..no_worker].contains("if self.no_prove_slot(sp1) {"));
    }

    /// A dispatch that chose no card (its filters left none) ran nothing: the lock waits for a card
    /// instead of spending its three attempts in seconds and being released. One that chose a card,
    /// or a typed refusal (the deadline, memory), is judged as before.
    #[test]
    fn a_dispatch_that_chose_no_card_is_no_attempt() {
        let none = anyhow!(
            "none of the cards this job was admitted on (gpu0) has a usable risc0 worker, and no \
             other card can prove it in time"
        );
        assert!(dispatched_nowhere(&none, None));
        assert!(!dispatched_nowhere(
            &none,
            Some(&"risc0:cuda:0".to_string())
        ));
        let deadline = anyhow::Error::new(zkminer_prover_protocol::types::ProofDeadlineReached {
            detail: "no card finishes it in time".into(),
            before_start: true,
        });
        assert!(!dispatched_nowhere(&deadline, None));
        // The loop waits on it as on no card at an executed size, before any attempt is counted.
        let src = include_str!("runtime.rs");
        let arm = &src[src
            .find("Err(e) if dispatched_nowhere(&e, used.as_ref()) => {")
            .unwrap()..];
        let arm = &arm[..arm.find("continue;").unwrap()];
        assert!(arm.contains("attempt = attempt.saturating_sub(1);"));
        assert!(arm.contains("run::no_card_wait("));
    }

    /// One caller whose guest reliably fails during proving quarantined a one-card host for 7 days
    /// with two failures, and with it every other caller's witness jobs. A device is now quarantined
    /// by failures of a class from two distinct callers.
    #[tokio::test]
    async fn one_callers_failures_never_quarantine_a_device() {
        let (rt, _s) = test_runtime(true).await;
        let (a, b) = (Address::repeat_byte(0xa1), Address::repeat_byte(0xb1));
        let slots = vec!["gpu0".to_string()];
        for j in 1..=3u8 {
            rt.record_post_lock_failure(B256::repeat_byte(j), a, &gpu_failure("gpu0"))
                .await;
        }
        assert!(rt.quarantined(&slots).await.is_empty(), "one caller alone");
        assert_eq!(
            rt.caller_post_lock_failures_now(a).await,
            3,
            "the caller's own tally counts every one"
        );
        rt.record_post_lock_failure(B256::repeat_byte(9), b, &gpu_failure("gpu0"))
            .await;
        assert_eq!(
            rt.quarantined(&slots).await,
            slots.iter().cloned().collect(),
            "a second caller"
        );
        assert!(
            rt.quarantined(&["gpu1".to_string()]).await.is_empty(),
            "another device"
        );
    }

    /// A failure no attempt of the caller's guest caused (no card proved the lock, the window had no
    /// room, a quarantined device, a verifier swap) is not counted against the caller.
    #[tokio::test]
    async fn failures_the_caller_did_not_cause_are_not_its_strikes() {
        let (rt, _s) = test_runtime(true).await;
        let c = Address::repeat_byte(0xc1);
        rt.record_post_lock_failure(
            B256::repeat_byte(1),
            c,
            &LockFailure::host(PostLockFailureClass::ProveTimeEstimate),
        )
        .await;
        let quarantined: HashSet<String> = ["gpu0".to_string()].into();
        let on_quarantined =
            LockFailure::on(Some("gpu0".into()), PostLockFailureClass::Gpu, &quarantined);
        assert!(!on_quarantined.caller);
        rt.record_post_lock_failure(B256::repeat_byte(2), c, &on_quarantined)
            .await;
        assert_eq!(rt.caller_post_lock_failures_now(c).await, 0);
        // Each job still gets its final verdict.
        let store = rt.store().unwrap();
        for j in [1u8, 2] {
            let v = store.verdict(B256::repeat_byte(j)).unwrap().unwrap();
            assert_eq!(
                (v.reason, v.expires_at),
                (SkipReason::PostLockFailure, VERDICT_UNTIL_TERMINAL)
            );
        }
        rt.record_post_lock_failure(B256::repeat_byte(3), c, &gpu_failure("gpu1"))
            .await;
        assert_eq!(rt.caller_post_lock_failures_now(c).await, 1);
    }

    /// A claim that found no card is looked at again as one frees (an inline proof ends, fewer inline
    /// jobs need a card, a witness lock ends), not after its fixed retry: its deferral is passed over
    /// once, even when the card freed before the deferral was recorded. A judgement of the job is
    /// never passed over.
    #[tokio::test]
    async fn a_freed_card_wakes_a_claim_that_waited_for_one() {
        let (rt, s) = test_runtime(true).await;
        let store = s.as_ref().unwrap().store.clone();
        let (jid, other) = (B256::repeat_byte(0xd1), B256::repeat_byte(0xd2));
        let gpu = vec!["gpu0".to_string()];
        rt.note_cards(1, 1, gpu.clone(), Vec::new());
        lock(&rt.card_waits).insert(jid);
        rt.record_verdict(jid, Address::ZERO, SkipReason::NotAdmitted, "no card")
            .await;
        assert!(rt.verdict_holds(&store, jid).await);
        rt.note_cards(1, 1, gpu.clone(), Vec::new());
        assert!(rt.verdict_holds(&store, jid).await, "nothing freed");
        rt.note_cards(1, 1, Vec::new(), Vec::new());
        assert!(
            !rt.verdict_holds(&store, jid).await,
            "the inline proof ended: passed over once"
        );
        assert!(rt.verdict_holds(&store, jid).await, "then it holds again");
        // Freed before its deferral is recorded: still woken.
        lock(&rt.card_waits).insert(jid);
        rt.note_cards(0, 1, Vec::new(), Vec::new());
        rt.record_verdict(jid, Address::ZERO, SkipReason::NotAdmitted, "no card")
            .await;
        assert!(
            !rt.verdict_holds(&store, jid).await,
            "fewer inline jobs need a card"
        );
        // A witness lock that ends wakes it too.
        rt.note_cards(0, 1, Vec::new(), Vec::new());
        lock(&rt.card_waits).insert(jid);
        lock(&rt.tasks).insert(other, Task::new(AbortToken::new(), Phase::Locked));
        drop(TaskEntry {
            rt: rt.clone(),
            job_id: other,
        });
        assert!(
            !rt.verdict_holds(&store, jid).await,
            "the witness lock ended"
        );
        // An inline SP1 proof's card ending wakes it as well. A card busy with an inline proof of
        // either backend is busy for every witness claim (one physical card, one card line).
        rt.note_cards(0, 2, Vec::new(), gpu.clone());
        assert_eq!(*lock(&rt.busy_sp1_cards), gpu);
        assert!(lock(&rt.busy_cards).is_empty());
        assert_eq!(rt.busy_cards_now(), gpu);
        rt.note_cards(0, 2, gpu.clone(), vec!["gpu0".into(), "gpu1".into()]);
        assert_eq!(rt.busy_cards_now(), vec!["gpu0".to_string(), "gpu1".into()]);
        rt.note_cards(0, 2, gpu.clone(), Vec::new());
        assert_eq!(rt.busy_cards_now(), gpu);
        rt.note_cards(0, 2, Vec::new(), gpu.clone());
        lock(&rt.card_waits).insert(jid);
        rt.record_verdict(jid, Address::ZERO, SkipReason::NotAdmitted, "no card")
            .await;
        rt.note_cards(0, 2, Vec::new(), Vec::new());
        assert!(
            !rt.verdict_holds(&store, jid).await,
            "the inline SP1 proof ended"
        );
        // A judgement recorded meanwhile is not woken.
        lock(&rt.card_waits).insert(jid);
        rt.record_verdict(jid, Address::ZERO, SkipReason::BelowReservation, "price")
            .await;
        rt.note_cards(0, 2, Vec::new(), Vec::new());
        assert!(rt.verdict_holds(&store, jid).await);
    }

    /// What the store held is kept for its next open, per store: another store's record, none, or
    /// an unreadable one reads as 0 (the quota alone bounds the open, as before).
    #[test]
    fn the_stores_held_count_is_kept_for_its_own_next_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(STORE_HELD_FILE);
        assert_eq!(load_store_held(&path, "a"), 0);
        save_store_held(&path, "a", 70_000);
        assert_eq!(load_store_held(&path, "a"), 70_000);
        assert_eq!(load_store_held(&path, "b"), 0);
        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(load_store_held(&path, "a"), 0);
    }

    /// The job's post-lock verdict lasted 8 days, and an Open job can be locked long after: it now
    /// lasts until the job is terminal, across restarts (it is in the store).
    #[tokio::test]
    async fn a_post_lock_verdict_holds_until_the_job_is_terminal() {
        let (rt, s) = test_runtime(true).await;
        let jid = B256::repeat_byte(0x42);
        rt.record_post_lock_failure(jid, Address::repeat_byte(1), &gpu_failure("gpu0"))
            .await;
        let store = s.as_ref().unwrap().store.clone();
        assert_eq!(
            store.verdict(jid).unwrap().unwrap().expires_at,
            VERDICT_UNTIL_TERMINAL
        );
        lock(&rt.verdict_until).clear();
        assert!(
            rt.verdict_holds(&store, jid).await,
            "read back from the store, as after a restart"
        );
        assert_eq!(
            verdict_set_aside(*lock(&rt.verdict_until).get(&jid).unwrap(), now_unix()),
            super::super::policy::MAX_SET_ASIDE
        );
    }

    /// The caller tally read for routing was remembered for 7 days from the read, whatever its own
    /// expiry: a caller stayed refused up to 7 days longer than its tally. It is now remembered until
    /// the tally's own expiry.
    #[tokio::test]
    async fn a_caller_tally_is_remembered_until_its_own_expiry() {
        let (rt, s) = test_runtime(true).await;
        let c = Address::repeat_byte(0xc2);
        let store = s.as_ref().unwrap().store.clone();
        let expires_at = now_unix() + 100;
        store
            .put_verdict(&VerdictRecord {
                job_id: caller_tally_key(c),
                reason: SkipReason::PostLockFailure,
                attempts: POST_LOCK_CALLER_LIMIT,
                recorded_at: now_unix(),
                expires_at,
                wasmtime_version: None,
                count_of: None,
                simulation_failures: 0,
                backoff_verdicts: 0,
            })
            .unwrap();
        assert_eq!(
            rt.caller_post_lock_failures_now(c).await,
            POST_LOCK_CALLER_LIMIT
        );
        assert_eq!(
            lock(&rt.post_lock_callers).get(&c).copied(),
            Some((POST_LOCK_CALLER_LIMIT, expires_at))
        );
        // Once that expiry passes, routing admits the caller again.
        lock(&rt.post_lock_callers).insert(c, (POST_LOCK_CALLER_LIMIT, now_unix()));
        assert_eq!(rt.caller_post_lock_failures(c), Some(0));
    }

    #[test]
    fn terminal_states_are_authoritative_reads_only() {
        let rec = |status, reopen_count| JobRecord {
            status,
            reopen_count,
            ..Default::default()
        };
        assert_eq!(
            terminal_state(&rec(JOB_STATUS_FULFILLED, 0)),
            Some(TerminalState::Fulfilled)
        );
        assert_eq!(
            terminal_state(&rec(JOB_STATUS_CANCELLED, 0)),
            Some(TerminalState::Cancelled)
        );
        assert_eq!(
            terminal_state(&rec(JOB_STATUS_OPEN, MAX_REOPEN_COUNT)),
            Some(TerminalState::ReopenLimit)
        );
        assert_eq!(
            terminal_state(&rec(JOB_STATUS_OPEN, 1)),
            None,
            "a risen reopen count only unpins"
        );
        assert_eq!(terminal_state(&rec(JOB_STATUS_LOCKED, 0)), None);
    }

    fn task(phase: Phase) -> Task {
        Task::new(AbortToken::new(), phase)
    }

    /// The card check before a risc0 witness claim reads each card at the size the lock proves at
    /// there (the largest halted po2 at or below the card's), never the inline fallback below it: a
    /// po2-20 card with a bundle that halted at 19 and 20 is read at 20, and a card no halted size
    /// fits cannot prove it.
    #[test]
    fn a_witness_claim_reads_each_card_at_the_size_its_lock_proves_at() {
        let cards = vec![
            ("risc0:cuda:0".to_string(), "gpu0".to_string(), 20),
            ("risc0:cuda:1".to_string(), "gpu1".to_string(), 19),
            ("risc0:cuda:2".to_string(), "gpu2".to_string(), 18),
        ];
        assert_eq!(
            witness_card_sizes(&cards, &[19, 20]),
            vec![
                ("risc0:cuda:0".to_string(), "gpu0".to_string(), Some(20)),
                ("risc0:cuda:1".to_string(), "gpu1".to_string(), Some(19)),
                ("risc0:cuda:2".to_string(), "gpu2".to_string(), None),
            ]
        );
    }

    /// The backends map is bounded, but a live lock's entry survives the bound: an SP1 lock claimed
    /// long ago and still waiting keeps counting as SP1 in the claim gates.
    #[tokio::test]
    async fn a_live_locks_backend_outlives_the_per_job_cap() {
        let (rt, _) = test_runtime(false).await;
        let sp1 = zkminer_chain::auction::ProofSystem::Sp1Groth16.id();
        let live = B256::repeat_byte(0x61);
        lock(&rt.tasks).insert(live, task(Phase::Locked));
        rt.note_job_system(live, sp1);
        for i in 0..PER_JOB_CAP as u64 {
            rt.note_job_system(B256::from(alloy::primitives::U256::from(i + 1)), B256::ZERO);
        }
        assert_eq!(rt.job_backend(live), zkminer_prover_protocol::BACKEND_SP1);
        assert!(lock(&rt.job_systems).len() <= PER_JOB_CAP);
    }

    /// A witness claim is booked only on a card whose prove worker is up or may start again, the
    /// inline claim gate's rule by slot (`is_backend_healthy` takes a slot key): a declined or
    /// retired risc0 slot counted, and a claim was taken onto a card no worker would prove it on.
    #[test]
    fn a_witness_claim_needs_a_prove_worker_that_may_run() {
        let src = include_str!("runtime.rs");
        let f = &src[src
            .find("    async fn claim_slots(&self, sp1: bool)")
            .unwrap()..];
        let f = &f[..f.find("\n    }\n").unwrap()];
        assert!(f.contains(".filter(|s| pool.is_backend_healthy(s))"));
        let held = &src[src.find("    async fn lock_held_back(").unwrap()..];
        assert!(
            held.find("self.claim_slots(sp1).await").unwrap() < held.find("take_card(").unwrap()
        );
    }

    /// A job whose fulfil this runtime saw mined is never driven again (nor released) on a read
    /// that still shows it locked by us: a replica behind the fulfil showed exactly that, and the
    /// store pass proved and fulfilled the job a second time.
    #[tokio::test]
    async fn a_job_fulfilled_here_is_not_driven_again_on_a_lagging_read() {
        let (rt, _s) = test_runtime(false).await;
        let jid = B256::repeat_byte(0xe1);
        lock(&rt.fulfilled).insert(jid);
        assert!(!rt.drive_recovered(jid));
        assert!(!lock(&rt.tasks).contains_key(&jid), "no task started");
        assert!(matches!(rt.claim_release(jid), ReleaseClaim::Owned));
        let src = include_str!("runtime.rs");
        let send = &src[src.find("    async fn send_fulfil(").unwrap()..];
        let send = &send[..send.find("\n    }\n").unwrap()];
        assert!(send.contains("self.unpin_or_clean(jid, l.bundle, Some(mined_by)).await;"));
    }

    /// A held lock whose proof is over frees its card in the runtime's own book at once: kept there
    /// through its fulfil (minutes for a Keccak STARK stage, the whole window for a held fulfil),
    /// every other witness claim on a one-card host was refused meanwhile.
    #[tokio::test]
    async fn a_lock_whose_proof_is_over_frees_its_card_for_the_next_claim() {
        let (rt, _s) = test_runtime(false).await;
        let (held, next) = (B256::repeat_byte(0xd1), B256::repeat_byte(0xd2));
        let one_card = Some((0, 1));
        {
            let mut tasks = lock(&rt.tasks);
            let mut t = task(Phase::Locked);
            t.card = Some("gpu0".into());
            t.queued = true;
            tasks.insert(held, t);
            tasks.insert(next, task(Phase::Simulating));
            assert!(!take_card(&mut tasks, one_card, &[], next, &[], None));
        }
        rt.proof_over(held);
        let mut tasks = lock(&rt.tasks);
        let t = &tasks[&held];
        assert_eq!(
            (t.phase, t.card.as_deref(), t.queued),
            (Phase::Proved, None, false)
        );
        assert!(!t.phase.holds_card() && !t.phase.abortable());
        assert!(take_card(&mut tasks, one_card, &[], next, &[], None));
    }

    /// Two simulations finished at once on a one-card host: both passed the advisory card check,
    /// and both used to claim (the check and the mark were apart, with awaits between). The card is
    /// now checked and taken in one step, so only one claims; the other gets it once the first gives
    /// it back (its claim not sent) or its lock ends.
    #[test]
    fn two_simulations_cannot_both_claim_the_last_card() {
        let (a, b) = (B256::repeat_byte(0xa), B256::repeat_byte(0xb));
        let one_card = Some((0, 1));
        let mut tasks: HashMap<B256, Task> =
            [(a, task(Phase::Simulating)), (b, task(Phase::Simulating))].into();
        assert!(take_card(&mut tasks, one_card, &[], a, &[], None));
        assert_eq!(tasks[&a].phase, Phase::Claiming);
        assert!(
            !take_card(&mut tasks, one_card, &[], b, &[], None),
            "the card is taken"
        );
        assert!(
            take_card(&mut tasks, one_card, &[], a, &[], None),
            "the claim's second check keeps its own card"
        );
        give_back_card(&mut tasks, a);
        assert_eq!(tasks[&a].phase, Phase::Simulating);
        assert!(
            take_card(&mut tasks, one_card, &[], b, &[], None),
            "given back: the other claims"
        );
        tasks.get_mut(&b).unwrap().phase = Phase::Locked;
        give_back_card(&mut tasks, b);
        assert_eq!(tasks[&b].phase, Phase::Locked, "a held lock keeps its card");
        assert!(!take_card(&mut tasks, one_card, &[], a, &[], None));
        tasks.remove(&b);
        assert!(
            take_card(&mut tasks, one_card, &[], a, &[], None),
            "the lock ended"
        );
        // Inline work needing a card, and no word from the brain yet.
        assert!(
            !take_card(&mut tasks, Some((1, 2)), &[], b, &[], None),
            "no task for it"
        );
        tasks.insert(b, task(Phase::Simulating));
        assert!(
            !take_card(&mut tasks, Some((1, 2)), &[], b, &[], None),
            "a's claim and one inline job fill two cards"
        );
        assert!(!take_card(&mut tasks, None, &[], b, &[], None));
    }

    /// A job that fits only some cards claims only while one of them is free: not proving an inline
    /// job, and not booked by another witness claim. The count alone would let it claim.
    #[test]
    fn a_claim_needs_a_free_card_it_fits() {
        let (a, b) = (B256::repeat_byte(0xa), B256::repeat_byte(0xb));
        let two_cards = Some((0, 2));
        let (fast, slow) = ("gpu0".to_string(), "gpu1".to_string());
        let mut tasks: HashMap<B256, Task> =
            [(a, task(Phase::Simulating)), (b, task(Phase::Simulating))].into();
        // The 5090 proves an inline job: a job fitting only it waits, though a card is free by count.
        assert!(!take_card(
            &mut tasks,
            two_cards,
            std::slice::from_ref(&fast),
            a,
            &[(fast.clone(), 60)],
            None
        ));
        assert_eq!(tasks[&a].phase, Phase::Simulating);
        // One that fits both books the free 4070.
        assert!(take_card(
            &mut tasks,
            two_cards,
            std::slice::from_ref(&fast),
            a,
            &[(fast.clone(), 60), (slow.clone(), 240)],
            None
        ));
        assert_eq!(tasks[&a].card.as_deref(), Some("gpu1"));
        // The 4070 booked: the next job fitting only it waits; the 5090 once free takes the other.
        assert!(!take_card(
            &mut tasks,
            two_cards,
            &[],
            b,
            &[(slow.clone(), 240)],
            None
        ));
        assert!(take_card(
            &mut tasks,
            two_cards,
            &[],
            b,
            &[(fast.clone(), 60), (slow.clone(), 240)],
            None
        ));
        assert_eq!(tasks[&b].card.as_deref(), Some("gpu0"));
        // Given back, the booking goes with it.
        give_back_card(&mut tasks, a);
        assert_eq!(tasks[&a].card, None);
        assert!(take_card(
            &mut tasks,
            two_cards,
            &[],
            a,
            &[(slow.clone(), 240)],
            None
        ));
        // A job that fits any card (none named) goes by the count alone.
        tasks.insert(B256::repeat_byte(0xc), task(Phase::Simulating));
        assert!(
            !take_card(
                &mut tasks,
                two_cards,
                &[],
                B256::repeat_byte(0xc),
                &[],
                None
            ),
            "two cards, two held"
        );
        assert!(take_card(
            &mut tasks,
            Some((0, 3)),
            &[],
            B256::repeat_byte(0xc),
            &[],
            None
        ));
        assert_eq!(tasks[&B256::repeat_byte(0xc)].card, None);
    }

    /// The same race with real threads: of many simulations finishing together on a one-card host,
    /// exactly one takes the card.
    #[test]
    fn concurrent_claims_take_one_card_once() {
        let jobs: Vec<B256> = (1..=8u8).map(B256::repeat_byte).collect();
        let tasks = Arc::new(Mutex::new(
            jobs.iter()
                .map(|j| (*j, task(Phase::Simulating)))
                .collect::<HashMap<_, _>>(),
        ));
        let barrier = Arc::new(std::sync::Barrier::new(jobs.len()));
        let won: usize = jobs
            .iter()
            .map(|j| {
                let (tasks, barrier, j) = (tasks.clone(), barrier.clone(), *j);
                std::thread::spawn(move || {
                    barrier.wait();
                    take_card(&mut lock(&tasks), Some((0, 1)), &[], j, &[], None)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| usize::from(h.join().unwrap()))
            .sum();
        assert_eq!(won, 1);
        assert_eq!(
            lock(&tasks)
                .values()
                .filter(|t| t.phase == Phase::Claiming)
                .count(),
            1
        );
    }

    /// A Keccak STARK claim that queues for a card must fit its stage and upload after the proof in
    /// its window too, not just the wait and the proof.
    #[test]
    fn a_queued_keccak_claim_fits_its_post_proof_stage_too() {
        let a = B256::repeat_byte(0xa);
        let gpu = "gpu-cuda0".to_string();
        let fits = [(gpu.clone(), 900)];
        let busy = std::slice::from_ref(&gpu);
        let terms = |window, post_proof_secs| {
            Some(QueueTerms {
                window,
                wait_secs: queue_wait_secs(1800),
                prove_secs: 900,
                post_proof_secs,
            })
        };
        let need = queue_wait_secs(1800)
            + 900
            + run::DEADLINE_FULFILL_MARGIN_SECS
            + run::MIN_ATTEMPT_BUDGET_SECS
            + super::super::policy::CLAIM_MINE_ALLOWANCE_SECS;
        let mut tasks: HashMap<B256, Task> = [(a, task(Phase::Simulating))].into();
        let cards = Some((1, 1));
        // The window holds the wait and the proof, not the 2400 s stage after it.
        assert!(!take_card(
            &mut tasks,
            cards,
            busy,
            a,
            &fits,
            terms(need, 2400)
        ));
        assert!(take_card(
            &mut tasks,
            cards,
            busy,
            a,
            &fits,
            terms(need + 2400, 2400)
        ));
        assert!(tasks[&a].queued);
        // At the lock, its re-priced stage is checked on top of the wait and its proof there
        // (`keccak_lock_terms`), as `take_card` counted them, with the proofs booked on its card
        // since: here none.
        let wait = queue_wait_secs(1800);
        assert_eq!(queued_before_stage_secs(&tasks, a, wait), Some(wait + 900));
    }

    /// What a queued claim needs before its stage: the wait, the witness proofs booked on its card
    /// (or on any card) besides its own, and its proof; nothing for a claim whose card was free.
    #[test]
    fn a_queued_claim_counts_the_wait_and_the_proofs_ahead_before_its_stage() {
        let (a, b, c, d) = (
            B256::repeat_byte(0xa),
            B256::repeat_byte(0xb),
            B256::repeat_byte(0xc),
            B256::repeat_byte(0xd),
        );
        let booked = |card: Option<&str>, secs, queued| Task {
            card: card.map(str::to_string),
            prove_secs: secs,
            queued,
            ..task(Phase::Claiming)
        };
        let mut tasks: HashMap<B256, Task> = [
            (a, booked(Some("gpu0"), 600, true)),
            (b, booked(Some("gpu0"), 300, false)),
            (c, booked(Some("gpu1"), 1000, false)),
            (d, booked(None, 50, false)),
        ]
        .into();
        assert_eq!(
            queued_before_stage_secs(&tasks, a, 1200),
            Some(1200 + 300 + 50 + 600)
        );
        assert_eq!(queued_before_stage_secs(&tasks, b, 1200), None);
        tasks.get_mut(&b).unwrap().phase = Phase::Simulating;
        assert_eq!(
            queued_before_stage_secs(&tasks, a, 1200),
            Some(1200 + 50 + 600),
            "a claim that gave its card back is not ahead"
        );
        assert_eq!(queued_before_stage_secs(&tasks, B256::ZERO, 1200), None);
    }

    /// With no card free, a claim queues behind a busy card when its window covers the wait for it
    /// (two proving caps), the witness proofs booked there and its own proof, with every margin; one
    /// whose window does not, or past `max_concurrent` queued claims, waits for a card as before.
    #[test]
    fn a_claim_queues_behind_a_busy_card_when_its_window_covers_the_wait() {
        let (a, b, c) = (
            B256::repeat_byte(0xa),
            B256::repeat_byte(0xb),
            B256::repeat_byte(0xc),
        );
        let gpu = "gpu-rocm0".to_string();
        let fits = [(gpu.clone(), 10)];
        let busy = std::slice::from_ref(&gpu);
        let terms = |window| {
            Some(QueueTerms {
                window,
                wait_secs: queue_wait_secs(3600),
                prove_secs: 10,
                post_proof_secs: 0,
            })
        };
        let mut tasks: HashMap<B256, Task> = [
            (a, task(Phase::Simulating)),
            (b, task(Phase::Simulating)),
            (c, task(Phase::Simulating)),
        ]
        .into();
        // The one card proves an inline job and two more inline jobs wait: no card is free.
        let cards = Some((3, 1));
        assert!(
            !take_card(&mut tasks, cards, busy, a, &fits, None),
            "no queueing without terms"
        );
        // A 4.5-hour window covers two hour-long proofs ahead and its own 10 s.
        assert!(take_card(&mut tasks, cards, busy, a, &fits, terms(16_200)));
        assert_eq!(
            (tasks[&a].phase, tasks[&a].card.as_deref(), tasks[&a].queued),
            (Phase::Claiming, Some("gpu-rocm0"), true)
        );
        assert_eq!(tasks[&a].prove_secs, 10);
        // An hour's window does not.
        assert!(!take_card(&mut tasks, cards, busy, b, &fits, terms(3_600)));
        // One queued claim per proof at once (the cap is 1 here).
        assert!(!take_card(&mut tasks, cards, busy, b, &fits, terms(16_200)));
        assert!(take_card(
            &mut tasks,
            Some((3, 2)),
            busy,
            b,
            &fits,
            terms(16_200)
        ));
        // The witness proofs booked ahead count: at exactly the margin, one more 10 s proof does not
        // fit.
        let need = |ahead: u64| {
            queue_wait_secs(3600)
                + ahead
                + 10
                + run::DEADLINE_FULFILL_MARGIN_SECS
                + run::MIN_ATTEMPT_BUDGET_SECS
                + super::super::policy::CLAIM_MINE_ALLOWANCE_SECS
        };
        assert!(
            !take_card(&mut tasks, Some((3, 3)), busy, c, &fits, terms(need(10))),
            "a and b are booked ahead"
        );
        assert!(take_card(
            &mut tasks,
            Some((3, 3)),
            busy,
            c,
            &fits,
            terms(need(20))
        ));
        // Given back, the booking and its queueing go.
        give_back_card(&mut tasks, c);
        assert_eq!(
            (
                tasks[&c].card.as_deref(),
                tasks[&c].prove_secs,
                tasks[&c].queued
            ),
            (None, 0, false)
        );
        // A free card (one neither proving nor booked) is still taken outright, not queued.
        tasks.insert(B256::repeat_byte(0xd), task(Phase::Simulating));
        let both = [(gpu.clone(), 10), ("gpu-rocm1".to_string(), 30)];
        assert!(take_card(
            &mut tasks,
            Some((0, 4)),
            busy,
            B256::repeat_byte(0xd),
            &both,
            terms(16_200)
        ));
        assert_eq!(
            tasks[&B256::repeat_byte(0xd)].card.as_deref(),
            Some("gpu-rocm1")
        );
        assert!(!tasks[&B256::repeat_byte(0xd)].queued);
    }

    #[test]
    fn a_claiming_task_is_still_aborted_and_holds_a_card() {
        assert!(
            Phase::Claiming.abortable()
                && Phase::Simulating.abortable()
                && !Phase::Locked.abortable()
        );
        assert!(
            Phase::Claiming.holds_card()
                && Phase::Locked.holds_card()
                && !Phase::Simulating.holds_card()
        );
    }

    /// The Keccak STARK ids' fulfil and stage inputs: the single leg's DA estimate is its adapter's
    /// selector, exactly, and only once its route is verified; Groth16 and the hybrid carry today's
    /// 260-byte seal. A prefix or NONE job publishes its whole opening (bound), a FULL or FIELDS one
    /// withholds the last query. Only the risc0 ids are claimable here, and none of the SP1 ones.
    #[test]
    fn keccak_stark_witness_jobs_fulfil_with_their_own_seal_and_plan() {
        let (single, hybrid, groth16) = (
            risc_zero_keccak_stark_v1_id(),
            risc_zero_hybrid_v1_id(),
            risc_zero_groth16_v1_id(),
        );
        assert_eq!(keccak_stark_id(single), Some(ProofSystem::Risc0KeccakStark));
        assert_eq!(keccak_stark_id(hybrid), Some(ProofSystem::Risc0Hybrid));
        assert_eq!(keccak_stark_id(groth16), None);
        assert_eq!(
            keccak_stark_id(zkminer_chain::auction::sp1_groth16_v1_id()),
            None
        );
        for id in [
            zkminer_chain::auction::sp1_groth16_v1_id(),
            zkminer_chain::auction::sp1_plonk_v1_id(),
            B256::ZERO,
        ] {
            assert!(!proof_system_claimable(id));
        }
        for id in [groth16, hybrid] {
            assert_eq!(
                fulfil_seal_spec(id).unwrap().bytes().len(),
                zkminer_chain::da::RISC0_GROTH16_SEAL_LEN
            );
        }
        // No route verified for the single leg: no estimate (its selector is unknown).
        assert!(fulfil_seal_spec(single).is_err());
        let route = zkminer_chain::deployment::KeccakStarkRoute {
            adapter: Address::repeat_byte(0xad),
            facts: Address::repeat_byte(0xfa),
            selector: Some([0xde, 0xad, 0xbe, 0xef]),
        };
        run::PQ_ROUTES
            .lock()
            .unwrap()
            .push((ProofSystem::Risc0KeccakStark, route));
        let spec = fulfil_seal_spec(single);
        let key = keccak_claim_key(ProofSystem::Risc0KeccakStark, B256::repeat_byte(1), b"j");
        run::PQ_ROUTES
            .lock()
            .unwrap()
            .retain(|(p, _)| *p != ProofSystem::Risc0KeccakStark);
        assert_eq!(spec.unwrap().bytes().as_ref(), [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            key,
            Some((
                route.facts,
                run::pq::claim_digest(B256::repeat_byte(1), b"j")
            ))
        );

        let d = |expected: B256, fields: B256| JobDescriptor {
            programId: B256::repeat_byte(1),
            proofSystemId: single,
            callbackContract: Address::ZERO,
            assignedProver: Address::ZERO,
            tag: B256::ZERO,
            inputData: Default::default(),
            callbackExtraData: Default::default(),
            extraVerifierData: Default::default(),
            expectedJournalHash: expected,
            journalFields: fields,
        };
        let marker = |m: u32| {
            let mut w = B256::ZERO;
            w.0[..4].copy_from_slice(&m.to_be_bytes());
            w
        };
        let h = B256::repeat_byte(7);
        assert!(keccak_stark_bound(&d(
            h,
            marker(zkminer_chain::binding::JOURNAL_PREFIX_MARKER)
        )));
        assert!(keccak_stark_bound(&d(B256::ZERO, B256::ZERO)));
        assert!(!keccak_stark_bound(&d(h, B256::ZERO)));
        let mut fields = B256::ZERO;
        fields.0[3] = 8;
        assert!(!keccak_stark_bound(&d(h, fields)));
    }

    /// `sp1.groth16.v1` witness jobs: proven by the SP1 workers, claimable only while the SP1
    /// adapter is verified, their fulfil's DA estimated on a 356-byte seal (no selector); the journal
    /// check is the statement binding (the nonce marker's FULL over the whole journal, which the
    /// risc0 check refuses to judge), and the nonce only an SP1 nonce-marker job carries.
    #[test]
    fn sp1_witness_jobs_are_bound_and_estimated_as_sp1_proofs() {
        use zkminer_chain::auction::{sp1_groth16_v1_id, sp1_plonk_v1_id};
        use zkminer_chain::binding::{
            full_hash, proof_nonce, BindingMismatch, JOURNAL_PREFIX_MARKER, PROOF_NONCE_MARKER,
            SP1_GROTH16_SEAL_BYTES,
        };
        let sp1 = sp1_groth16_v1_id();
        assert_eq!(backend_of(sp1), zkminer_prover_protocol::BACKEND_SP1);
        for id in [
            risc_zero_groth16_v1_id(),
            risc_zero_keccak_stark_v1_id(),
            risc_zero_hybrid_v1_id(),
        ] {
            assert_eq!(backend_of(id), zkminer_prover_protocol::BACKEND_RISC0);
        }
        // Not verified here (no deployment check ran): not claimable.
        assert!(!proof_system_claimable(sp1));
        assert!(!proof_system_claimable(sp1_plonk_v1_id()));
        match fulfil_seal_spec(sp1).unwrap() {
            SealSpec::Placeholder { len } => assert_eq!(len, SP1_GROTH16_SEAL_BYTES),
            other => panic!("{other:?}"),
        }
        assert_eq!(SP1_GROTH16_SEAL_BYTES, 356);

        let marker = |m: u32| {
            let mut w = B256::ZERO;
            w.0[..4].copy_from_slice(&m.to_be_bytes());
            w
        };
        let (jid, prover, router) = (
            B256::repeat_byte(0x22),
            Address::repeat_byte(0x33),
            Address::repeat_byte(0x11),
        );
        let journal = 55u64.to_le_bytes();
        let d = |ps: B256, fields: B256| JobDescriptor {
            programId: B256::repeat_byte(1),
            proofSystemId: ps,
            callbackContract: Address::ZERO,
            assignedProver: Address::ZERO,
            tag: B256::ZERO,
            inputData: Default::default(),
            callbackExtraData: Default::default(),
            extraVerifierData: Default::default(),
            expectedJournalHash: full_hash(ps, B256::repeat_byte(1), &journal),
            journalFields: fields,
        };
        let nonce_job = d(sp1, marker(PROOF_NONCE_MARKER));
        assert_eq!(journal_binding(&nonce_job, &journal, jid, prover), Ok(()));
        assert_eq!(
            check_journal_binding(&nonce_job, &journal, jid, prover),
            Err(BindingMismatch::NonceUnchecked)
        );
        assert!(matches!(
            journal_binding(&nonce_job, b"other", jid, prover),
            Err(BindingMismatch::Journal { .. })
        ));
        // A risc0 job keeps the risc0 check, whatever its fields.
        let risc0 = d(risc_zero_groth16_v1_id(), marker(PROOF_NONCE_MARKER));
        assert_eq!(
            journal_binding(&risc0, &journal, jid, prover),
            Err(BindingMismatch::NonceUnchecked)
        );
        // The nonce: an SP1 job under the nonce marker only, on this router, for this prover.
        let limbs = proof_nonce(743111, router, jid, prover).1;
        assert_eq!(
            proof_nonce_of(&nonce_job, 743111, router, jid, prover),
            Some(limbs)
        );
        assert_eq!(proof_nonce_of(&risc0, 743111, router, jid, prover), None);
        assert_eq!(
            proof_nonce_of(
                &d(sp1, marker(JOURNAL_PREFIX_MARKER)),
                743111,
                router,
                jid,
                prover
            ),
            None
        );
        assert_eq!(
            proof_nonce_of(&d(sp1, B256::ZERO), 743111, router, jid, prover),
            None
        );
        assert_ne!(
            proof_nonce_of(&nonce_job, 743111, Address::repeat_byte(0x12), jid, prover),
            Some(limbs)
        );
    }

    /// The fulfil's pre-check of an SP1 seal (`check_sp1_fulfil_seal`), on a mock seal laid out as
    /// an SP1 circuit v6.1.0 Groth16 seal: it passes with the job's nonce word, and is refused with
    /// another nonce, another prefix or another length (a risc0 seal), so such a proof is released
    /// instead of costing a fulfil that reverts. A job without the nonce marker is not held to a
    /// nonce word.
    #[test]
    fn an_sp1_seal_is_checked_for_its_nonce_before_the_fulfil() {
        use zkminer_chain::binding::{proof_nonce, Sp1SealMismatch, SP1_SEAL_NONCE_RANGE};
        let (nonce, limbs) = proof_nonce(
            743111,
            Address::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            Address::repeat_byte(0x33),
        );
        let h = zkminer_chain::deployment::pins::SP1_V6_1_0_GROTH16_VERIFIER_HASH;
        let mock = |word: [u8; 32]| {
            let mut seal = vec![0x5au8; zkminer_chain::binding::SP1_GROTH16_SEAL_BYTES];
            seal[..4].copy_from_slice(&h[..4]);
            seal[SP1_SEAL_NONCE_RANGE].copy_from_slice(&word);
            seal
        };
        let good = mock(nonce.to_be_bytes::<32>());
        assert_eq!(check_sp1_fulfil_seal(&good, Some(limbs)), Ok(()));
        let other = mock(alloy::primitives::U256::from(7u8).to_be_bytes::<32>());
        assert!(matches!(
            check_sp1_fulfil_seal(&other, Some(limbs)),
            Err(Sp1SealMismatch::Nonce { expected, .. }) if expected == nonce
        ));
        // No nonce marker: the word is the SDK's default, never looked at.
        assert_eq!(check_sp1_fulfil_seal(&other, None), Ok(()));
        let mut prefixed = good.clone();
        prefixed[0] ^= 0xff;
        assert!(matches!(
            check_sp1_fulfil_seal(&prefixed, Some(limbs)),
            Err(Sp1SealMismatch::Prefix(_))
        ));
        assert_eq!(
            check_sp1_fulfil_seal(&good[..260], None),
            Err(Sp1SealMismatch::Length(260))
        );
    }

    /// A witness fulfil that was MINED and reverted leaves nothing pending: its loop waits the
    /// ordinary retry interval, as the inline loop does, never the one second it gives a pooled
    /// transaction it is about to re-publish. (The chain client allows two more sends after such a
    /// revert, for a cause that has passed: a second apart, all three would be spent within three
    /// blocks and the lock then held unsent to its release.)
    #[test]
    fn a_mined_revert_waits_the_ordinary_interval() {
        use zkminer_chain::revert::{FulfilClass, FulfilFailure};
        let src = include_str!("runtime.rs");
        let from = src
            .find("\n    async fn send_fulfil(")
            .expect("send_fulfil moved; move this with it");
        let f = &src[from..];
        let f = &f[..f.find("        // Settled.").expect("the loop's end")];
        assert!(
            f.contains(".is_some_and(FulfilFailure::pending_unconfirmed);"),
            "the loop no longer asks the failure whether a send is pending"
        );
        assert!(
            !f.contains("f.published && f.class"),
            "published + Unknown is also what a mined revert with no readable reason looks like"
        );
        // The one-second arm is that flag's alone, and it comes after the release-point check.
        let release_point = f
            .find("Some(b) if b <= run::FULFIL_RETRY_WAIT + min => {")
            .expect("the release-point check");
        let at_once = f
            .find("_ if published_unconfirmed => tokio::time::sleep(Duration::from_secs(1)).await,")
            .expect("the resume-at-once arm");
        let ordinary = f
            .find("_ => tokio::time::sleep(run::FULFIL_RETRY_WAIT).await,")
            .expect("the ordinary wait");
        assert!(release_point < at_once && at_once < ordinary);
        assert_eq!(f.matches("Duration::from_secs(1)").count(), 1);
        // What the flag says of the failures the chain client returns: a mined revert with no
        // readable reason is published and unclassified, and is not a pending send.
        let failure = |mined_revert| FulfilFailure {
            class: FulfilClass::Unknown,
            error_name: String::new(),
            reason: String::new(),
            published: true,
            mined_revert,
        };
        assert!(failure(false).pending_unconfirmed());
        assert!(!failure(true).pending_unconfirmed());
    }

    #[test]
    fn governance_aborts_map_to_simulation_aborts() {
        let a = Address::repeat_byte(1);
        assert_eq!(
            host_abort(GovAbort::Cancelled { caller: a }),
            AbortReason::JobCancelled
        );
        assert_eq!(
            host_abort(GovAbort::ClaimedByOther { prover: a }),
            AbortReason::JobClaimed
        );
        assert_eq!(
            host_abort(GovAbort::BidSubmitted { bidder: a }),
            AbortReason::BidSubmitted
        );
    }
}
