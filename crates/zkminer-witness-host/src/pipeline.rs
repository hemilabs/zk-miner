//! The pre-claim pipeline for one witness job (docs/witness-construction-jobs.md §5.2 steps 1–8):
//! everything a miner does on its own host before a witness job may be locked, and nothing that
//! signs or sends.
//!
//! [`simulate_witness_job`] runs, in order:
//!
//! 1. **Static gates** (§5.3): the envelope decodes strictly; builder type 1 (WASM); a proof system
//!    served here (the risc0 ids, and `sp1.groth16.v1` when the host has an SP1 execute worker); a
//!    binding this host serves (FULL, FIELDS, the journal-prefix marker, NONE only when assigned to
//!    this prover; the SP1 proof-nonce marker for an SP1 job only); the limits within the
//!    host's maxima (§7.1: `maxWitnessBytes` and `maxGuestCycles` reject, the builder-side limits
//!    clamp); every capability provisioned by the broker; then run.rs's chain gates through
//!    [`PipelineHooks::claimable`] (claimability `eth_call`, submission form, deployment, admission).
//!    Only then the guest ELF ([`PipelineHooks::guest_elf`], unless [`JobInput::elf`] carries it):
//!    nothing is downloaded for a job the static gates refuse.
//! 2. **The builder artifact** (§13.4): the operator mirror, then the job's `hemi-code` locators in
//!    envelope order, at most one of them read past its manifest. The broker answers from its
//!    artifact cache before any read (on the mirror request only when a mirror is configured) and
//!    verifies `sha256 == builderId`; the cost is admitted through
//!    [`PipelineHooks::admit_artifact_charge`] before any chunk is read; the bytes are re-hashed here.
//! 3. **The builder** (§9, §10): the sandboxed runner, `W` streamed into a new bundle version of the
//!    retention store ([`Store::begin_caller_bundle`]). Any failure drops the writer, which
//!    discards the version.
//! 4. **Execute** (§5.4, §10.1): `W` sealed (read-only, fsynced), `sha256(prefix ‖ W)` streamed from
//!    the sealed file, the `sys_rand` seed derived by the public rule (`sys_rand::risc0_seed`), and
//!    the sandboxed CPU worker run once at every po2 of the host's set, in its own cgroup, with
//!    `maxGuestCycles` as its cycle cap. Every po2 must halt with 0 and commit the same journal of at
//!    most 32,768 bytes, within `maxGuestCycles`, under an image id equal to `programId`.
//!    An SP1 job ([`HostContext::sp1_execute`]) runs the SP1 worker's sandboxed execute once instead,
//!    on `prefix ‖ W` (the journal-prefix marker) or on `W` with the job's proof nonce (the
//!    proof-nonce marker: `getProofNonce(jobId, prover)`), `maxGuestCycles` in SP1 proving-cost units
//!    (decision 4); it must exit 0 with public values of at most 32,768 bytes. Its one execution is
//!    recorded at the pseudo-po2 [`SP1_PO2`]; its `programId` (the vkey hash) is checked when the ELF
//!    is retained (and by the miner before the builder runs, `PipelineHooks::guest_elf`).
//! 5. **Binding** (§7.2): the router's own check (`zkminer_chain::binding`) at every po2, with the
//!    real prover address for prefix jobs; for an SP1 job the journal part of it
//!    (`check_statement_binding`: under the nonce marker FULL and FIELDS bind the whole journal, and
//!    the seal's nonce word is the prove step's to check).
//! 6. **Publish** (§15.1): the ELF retained under its image id, then the bundle record with every
//!    field of §15.1, verified by the store against what was written, fsynced and renamed into place.
//!
//! The abort token ([`PipelineHooks::abort_token`]) is checked between steps and raced against each
//! of them; a sandbox in flight (the runner, the execute worker) has its cgroup killed when it fires.
//!
//! On Windows the builder and the execute worker run as on Linux, each in its own AppContainer and
//! job object (`zkminer_witness_winsandbox`); the abort kills the job instead of the cgroup.
//!
//! What stays in run.rs: the remaining claim-gate limits (DA size, gas, reservation, deadline
//! margin, prove resources from [`Simulated::per_po2`]), single flight per jobId, pinning at lock
//! time, revalidation, the lock, the prove dispatch and recovery.

use std::fs::File;
use std::future::Future;
use std::io::{self, Read};
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(windows)]
use std::os::windows::io::AsHandle;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::{keccak256, Address, B256};
use alloy_sol_types::SolValue;
use sha2::{Digest, Sha256};
use zkminer_chain::auction::ProofSystem;
use zkminer_chain::binding::{
    check_journal_binding, check_statement_binding, marker, proof_nonce, JOURNAL_PREFIX_MARKER,
    PROOF_NONCE_MARKER,
};
use zkminer_chain::descriptor::compute_descriptor_hash;
use zkminer_contracts::bindings::JobDescriptor;
#[cfg(target_os = "linux")]
use zkminer_prover::witness_exec::CgroupSpec;
#[cfg(windows)]
use zkminer_prover::witness_exec::ExecSpec;
use zkminer_prover::witness_exec::{
    run_sp1_witness_execute, run_witness_execute, witness_execute_build, ExecFlavour,
    WitnessExecError,
};
use zkminer_prover_protocol::{
    sys_rand, Sp1WitnessExecuteRequest, Sp1WitnessExecuteResponse, WitnessExecuteFailure,
    WitnessExecuteRequest, WitnessExecuteResponse, GUEST_EXIT_HALTED, RISC0_JOB_PO2_MAX,
    RISC0_JOB_PO2_MIN,
};
use zkminer_witness::binding::{guest_input_prefix, input_sha256, MAX_JOURNAL_BYTES, PREFIX_BYTES};
use zkminer_witness::bundle::{BundleV1, GuestExit, Po2Result, BUNDLE_FORMAT_VERSION};
use zkminer_witness::context::{build_context, encode_context, DescriptorFields};
use zkminer_witness::cycles;
use zkminer_witness::envelope::{
    decode, effective_limits, usable_builder_sources, BuilderSource, BuilderType, CapabilityKind,
    Envelope, EnvelopeError, HostMaxima, Limits, MethodSet,
};
use zkminer_witness::ipc::{ArtifactFailure, ArtifactSource, JobBudget};
use zkminer_witness::verdict::SkipReason;
use zkminer_witness_broker::client::{
    ArtifactCharge, ArtifactRequest, BrokerClient, JobRegistration,
};
use zkminer_witness_broker::egress::sanitize_log;
use zkminer_witness_store::{
    BundleMeta, BundleRef, BundleWriter, Defect, Reject, Store, StoreError,
};

use crate::abort::{AbortReason, AbortToken};
use crate::builder_run::{run_builder_abortable, BuilderRun, WitnessSink};
use crate::spawner::Spawner;

/// An ELF's program id under a proof system, by its `proofSystemId`: risc0's image id for the
/// risc0 ids, the vkey hash for the SP1 ids (or a lookup of ids the caller already verified).
/// `None` when the bytes are not an ELF of that system, the system is not served here, or the id
/// cannot be derived now. The store's ELF checks take it bound to one system ([`program_id_for`]).
pub type ProgramIdFn = Arc<dyn Fn(B256, &[u8]) -> Option<B256> + Send + Sync>;
/// `f` for the ELFs of `proof_system_id`'s programs, as the store's ELF checks take it.
pub fn program_id_for(
    f: &ProgramIdFn,
    proof_system_id: B256,
) -> impl Fn(&[u8]) -> Option<B256> + '_ {
    move |elf| f(proof_system_id, elf)
}

/// [`Store::verify_with_elf`] with the ELF checked under the proof system the record names (a
/// format-2 record: `risczero.groth16.v1`). The record is read first to learn it; a record that
/// names another system by the time it is verified (replaced in between) is corrupt.
pub fn verify_bundle(
    store: &Store,
    r: &BundleRef,
    program_id_fn: &ProgramIdFn,
) -> Result<(BundleV1, Vec<u8>), StoreError> {
    let ps = store.read(r, &descriptor_hash_of_abi)?.proof_system_id;
    let (record, elf) = store.verify_with_elf(
        r,
        &descriptor_hash_of_abi,
        &program_id_for(program_id_fn, ps),
    )?;
    if record.proof_system_id != ps {
        return Err(StoreError::Corrupt {
            defect: zkminer_witness_store::Defect::FormatVersion,
            path: store.root().join(format!("v{}", r.version)),
        });
    }
    Ok((record, elf))
}

/// The eviction value of an unpinned bundle (lowest evicted first, §15.2).
pub type EvictionValueFn = Arc<dyn Fn(&BundleMeta) -> u64 + Send + Sync>;
/// A hook's answer.
pub type HookFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The largest builder artifact a host reads by default (the broker's default `[artifacts]
/// max_builder_bytes`; the broker also enforces its own).
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 4 << 20;
/// Wall clock of one sandboxed execute (every po2 of the host's set).
pub const DEFAULT_EXECUTE_TIMEOUT: Duration = Duration::from_secs(600);

/// The rate, in SP1 proving-cost units per second, an SP1 job's sandboxed execute is assumed to
/// reach at least: the portable executor with gas metering, at the simulation's low CPU weight
/// beside proofs that keep the CPUs busy (measured well above this; kept low on purpose).
pub const SP1_CONSERVATIVE_EXECUTE_UNITS_PER_SEC: u64 = 5_000_000;

/// The longest wall clock an SP1 job's execute gets, however large its cap: at
/// [`SP1_CONSERVATIVE_EXECUTE_UNITS_PER_SEC`] it covers [`MAX_HOST_GUEST_CYCLES`].
pub const SP1_MAX_EXECUTE_TIMEOUT: Duration = Duration::from_secs(3600);

/// The wall clock of an SP1 job's execute under the cap `max_guest_cycles` (proving-cost units):
/// `base`, or the time the cap takes at [`SP1_CONSERVATIVE_EXECUTE_UNITS_PER_SEC`] when that is
/// longer, at most [`SP1_MAX_EXECUTE_TIMEOUT`] (or `base` when that is longer). With it, whether a
/// guest within its cap could have finished in time: only then is a timeout the guest's own doing
/// (the host advertised that cap, so running out of time below it is the host's).
pub fn sp1_execute_timeout(max_guest_cycles: u64, base: Duration) -> (Duration, bool) {
    let need =
        Duration::from_secs(max_guest_cycles.div_ceil(SP1_CONSERVATIVE_EXECUTE_UNITS_PER_SEC));
    let timeout = need.max(base).min(SP1_MAX_EXECUTE_TIMEOUT.max(base));
    (timeout, need <= timeout)
}
/// The most `maxGuestCycles` a host admits when its configuration names no maximum and nothing
/// lower is derived from its cards (the miner's own derivation is capped here too).
pub const MAX_HOST_GUEST_CYCLES: u64 = 1 << 34;

/// The host maxima and builder clamps of `[witness]` (plan §7.1, §19), with `max_guest_cycles` as
/// the caller derived it: the miner from its cards and proving timeout when the configuration
/// names none. One function for the miner and `zkminer simulate`, so a simulation is judged by the
/// limits a miner with the same configuration applies.
pub fn host_maxima(
    w: &zkminer_config::witness::WitnessConfig,
    max_guest_cycles: u64,
) -> HostMaxima {
    let c = &w.builder_clamps;
    HostMaxima {
        max_witness_bytes: w.max_witness_bytes,
        max_guest_cycles,
        max_fetches: c.fetches,
        max_fetch_bytes: c.fetch_bytes,
        max_request_bytes: c.request_bytes,
        max_response_bytes: c.response_bytes,
        max_builder_fuel: c.fuel,
        max_builder_memory_bytes: c.memory_bytes,
        max_builder_seconds: c.seconds,
    }
}

/// The `pids.max` of an execute cgroup: the worker runs in two tasks (its main thread and the
/// executor's segment thread); the rest is slack. The SP1 worker's: [`SP1_EXECUTE_PIDS_MAX`].
pub const EXECUTE_PIDS_MAX: u32 = ExecFlavour::Risc0.pids_max();
/// The `pids.max` of an SP1 execute cgroup ([`ExecFlavour::pids_max`]): a few runtime threads.
pub const SP1_EXECUTE_PIDS_MAX: u32 = ExecFlavour::Sp1.pids_max();
/// The `cpu.weight` of simulation sandboxes (§10.2: a low-priority cgroup).
pub const SIMULATION_CPU_WEIGHT: u32 = 20;
/// [`SIMULATION_CPU_WEIGHT`] on a Windows job object's CPU weight scale (1–9, 5 the default):
/// low priority, as a fifth of a cgroup's default 100 is.
pub const SIMULATION_CPU_WEIGHT_WINDOWS: u32 = 2;
/// `memory.max` of the execute worker's build handshake (it loads its binary and answers).
pub(crate) const EXECUTE_BUILD_MEMORY_BYTES: u64 = 256 << 20;
/// The longest diagnostic text a [`Skip`] carries.
pub const MAX_DETAIL_BYTES: usize = 4_096;
/// How often a fired abort token re-sends `cgroup.kill` until the execute worker is gone (the
/// worker's cgroup may not exist yet when the token fires).
const EXECUTE_KILL_RETRY: Duration = Duration::from_millis(50);

/// Everything the pipeline needs from the host: long-lived processes and handles, and its
/// configuration.
pub struct HostContext {
    pub spawner: Spawner,
    pub broker: Arc<BrokerClient>,
    pub store: Arc<Store>,
    /// The delegated cgroup directory sandboxes are created in.
    pub cgroup_root: PathBuf,
    /// The builder runner (`zkminer-witness-builder`).
    pub builder_binary: PathBuf,
    /// The risc0 CPU worker, run with `--witness-execute` (`zkminer-prove-risc0-cpu`).
    pub execute_binary: PathBuf,
    /// `[witness]` maxima and builder clamps; the hard ceilings of §9.1 apply on top.
    pub host_maxima: HostMaxima,
    /// The po2 of every card that may prove a witness job: each is executed (§5.1 rule 2).
    pub po2s: Vec<u8>,
    /// How `maxGuestCycles` is judged over `po2s` (the miner: [`CycleJudging::EveryPo2`]).
    pub cycle_judging: CycleJudging,
    /// `RISC0_KECCAK_PO2` of the provers (guest-visible, §5.4).
    pub keccak_po2: u8,
    /// The build id of every prove worker that may prove a bundle (§15.1), as
    /// [`risc0_build_id`] names it. The bundle records these and [`HostContext::execute_build`].
    pub worker_builds: Vec<String>,
    /// The execute worker's build id, from its handshake before any guest ran in it
    /// ([`execute_worker_build`]): what a bundle records as the build its journals came from. A
    /// response naming another build (the binary replaced since) skips the job.
    pub execute_build: String,
    /// `memory.max` of one execute (`[witness] execute_memory_bytes`).
    pub execute_memory_bytes: u64,
    /// Wall clock of one execute (all po2s); past it the worker's cgroup is killed.
    pub execute_timeout: Duration,
    /// The largest builder artifact this host reads (the broker also caps it at its
    /// `[artifacts] max_builder_bytes`).
    pub max_artifact_bytes: u64,
    /// Verifies the guest ELF's program id under the job's proof system when it is retained
    /// ([`Store::put_elf`]). CPU-heavy for a real computation: it runs on a blocking thread.
    pub program_id_fn: ProgramIdFn,
    /// Which unpinned bundles go first when the store needs room for a new one.
    pub eviction_value: EvictionValueFn,
    /// The SP1 execute worker, when this host serves `sp1.groth16.v1` witness jobs: `None` refuses
    /// them at the static gates. For an SP1 job [`HostContext::worker_builds`] are the SP1 prove
    /// workers' ([`sp1_build_id`]), and `po2s`, `cycle_judging`'s po2s and the risc0 execute worker
    /// are not used.
    pub sp1_execute: Option<Sp1Execute>,
}

/// The SP1 execute worker of a host that serves SP1 witness jobs: `zkminer-prove-sp1` in its
/// `--witness-execute` mode, in the execute worker's sandbox with [`ExecFlavour::Sp1`]'s limits.
#[derive(Debug, Clone)]
pub struct Sp1Execute {
    pub binary: PathBuf,
    /// Its build id from its handshake before any guest ran in it
    /// ([`execute_worker_build_of`] with [`ExecFlavour::Sp1`]); a response naming another build
    /// skips the job, as for risc0.
    pub build: String,
    /// `memory.max` of one execute (`[witness] sp1_execute_memory_bytes`).
    pub memory_bytes: u64,
    /// The SP1 prove workers' guest-memory limit
    /// (`zkminer_prover::memory::sp1_prove_worker_memory_limit`). The execute runs under
    /// [`Sp1Execute::simulation_guest_limit`], which is at most this.
    pub guest_memory_limit: u64,
}

impl Sp1Execute {
    /// SP1's own guest-memory limit for the execute ([`Sp1WitnessExecuteRequest::memory_limit`])
    /// and the one its bundle records: [`sp1_simulation_guest_limit`] of the sandbox's cap and
    /// the prove workers' limit.
    pub fn simulation_guest_limit(&self) -> u64 {
        sp1_simulation_guest_limit(self.memory_bytes, self.guest_memory_limit)
    }
}

/// The smallest guest-memory limit an SP1 execute is given, however small its sandbox's cap.
pub const SP1_MIN_SIMULATION_GUEST_LIMIT_BYTES: u64 = 1 << 30;

/// The guest-memory limit an SP1 simulation runs under, in a sandbox capped at `memory_max`, for
/// prove workers whose limit is `prove_limit`: the prove workers' limit, lowered so the sandbox
/// holds it beside the trace ring ([`SP1_EXECUTE_RING_HEADROOM_BYTES`]), and never below
/// [`SP1_MIN_SIMULATION_GUEST_LIMIT_BYTES`].
///
/// So a guest that grows past what this host can simulate is stopped by SP1 in-band
/// (`TooMuchMemory`, a guest fault) before the sandbox's cap kills it, and an OOM kill stays the
/// guest's: a spin-then-allocate guest earns a bounded guest failure, not an unbounded run of
/// unblamed host-limit verdicts. A guest the simulation accepts the prove worker accepts too: its
/// execution before the proof runs under its own limit, which is at least this (the bundle
/// records this limit, and a bundle recording more than the prove workers have now is simulated
/// again). Guests needing more are declined here until `[witness] sp1_execute_memory_bytes`
/// holds the prove workers' limit plus the ring.
pub fn sp1_simulation_guest_limit(memory_max: u64, prove_limit: u64) -> u64 {
    prove_limit
        .min(memory_max.saturating_sub(SP1_EXECUTE_RING_HEADROOM_BYTES))
        .max(SP1_MIN_SIMULATION_GUEST_LIMIT_BYTES.min(prove_limit))
        .max(1)
}

/// The po2 an SP1 bundle records its one execution at: SP1 shards on its own, so there is one
/// execution, which every SP1 card proves (a bundle's results are keyed by po2).
pub const SP1_PO2: u8 = 0;

/// The host peak an SP1 execute is charged by: the launcher's figure (`with_launcher_peak`: never
/// the worker's own, which a guest that took it over could set), at most the sandbox's cap, which
/// the launcher enforces, and the cap when the launcher measured nothing. Never 0, which the claim
/// gate would read as 'unknown, do not gate' and so skip the check that the prove's execution fits
/// beside the warm sp1-gpu-server.
pub fn sp1_execute_peak(measured: u64, memory_cap: u64) -> u64 {
    match (measured, memory_cap) {
        (0, cap) => cap,
        // No cap configured: nothing to bound it by.
        (measured, 0) => measured,
        (measured, cap) => measured.min(cap),
    }
}

/// Whether `proof_system_id` is one whose witness jobs the SP1 workers execute and prove:
/// `sp1.groth16.v1` (never `sp1.plonk.v1`, not served).
pub fn is_sp1_proof_system(proof_system_id: B256) -> bool {
    ProofSystem::from_id(proof_system_id) == Some(ProofSystem::Sp1Groth16)
}

/// How the execute step judges `maxGuestCycles` (§7.1: over the po2s the prover may use).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CycleJudging {
    /// The miner: any card of [`HostContext::po2s`] may prove the job, so it is skipped when the
    /// guest goes over the cap at one of them. One execute runs every po2 and stops at the cap.
    EveryPo2,
    /// `zkminer simulate --descriptor`, which must say at which sizes a job fits: each po2 is
    /// executed on its own under the cap (within one `execute_timeout`), and
    /// [`PipelineHooks::executed_po2`] hears every outcome. The job is skipped when the guest goes
    /// over at a po2 of `required` (the sizes its prover's cards prove at, when known) or at every
    /// po2; otherwise the po2s within the cap go on, and the bundle records those.
    PerPo2 { required: Vec<u8> },
}

/// The default eviction value: the block a bundle was created at (oldest first).
pub fn eviction_by_age() -> EvictionValueFn {
    Arc::new(|m: &BundleMeta| m.record.as_ref().map(|r| r.created_at_block).unwrap_or(0))
}

/// One job, as run.rs has it before simulation.
pub struct JobInput<'a> {
    pub job_id: B256,
    /// The descriptor decoded from the submit transaction, already checked against
    /// `descriptor_hash` (re-checked here).
    pub descriptor: &'a JobDescriptor,
    pub descriptor_hash: B256,
    pub submit_tx_hash: B256,
    /// The job's caller (its submitter).
    pub caller: Address,
    /// This host's staked prover: the address in the journal prefix and in the bundle key.
    pub prover: Address,
    /// The HemiProve chain id and router (the builder context's `hemiChainId`/`router`; `hemi-code`
    /// locators for another chain are ignored).
    pub chain_id: u64,
    pub router: Address,
    /// The guest ELF, with its image id checked against `programId`; `None` to have
    /// [`PipelineHooks::guest_elf`] fetch it once the static gates have passed.
    pub elf: Option<&'a [u8]>,
    /// The builder artifact from the caller instead of the broker (`zkminer simulate --builder`, a
    /// requester trying a builder before publishing it): held to the same checks the broker applies
    /// to a fetched one (its sha256 is `builderId`, its length within the host's cap). The miner
    /// passes `None`: its artifacts come only through the broker.
    pub artifact: Option<&'a [u8]>,
    /// The current block number (the bundle's `created_at_block`).
    pub current_block: u64,
}

/// The decisions that depend on the chain and on admission, which stay in run.rs.
pub trait PipelineHooks: Send + Sync {
    /// The chain-side static gates of §5.3 (the claimability `eth_call` of `claimJob(jobId, 0, 0)`,
    /// its price against the reservation, the submission form, the deployment's core pins, admission
    /// and the self-test). Called once, after every local static gate and the provisioning check have
    /// passed and before any artifact or builder work; `Err` skips the job with that reason.
    fn claimable(&self) -> HookFuture<'_, Result<(), SkipReason>>;

    /// §13.4 step 3: a `hemi-code` read that is not cached will read `charge.length` bytes in
    /// `charge.chunks` chunk reads (plus the manifest). `true` admits it; `false` ends the attempt
    /// with [`SkipReason::NotAdmitted`] before any chunk is read.
    fn admit_artifact_charge(&self, charge: ArtifactCharge) -> HookFuture<'_, bool>;

    /// Fired by run.rs on `JobCancelled`, `JobClaimed` by another prover, `BidSubmitted` and the
    /// governance events that end an attempt.
    fn abort_token(&self) -> &AbortToken;

    /// §5.2 step 3: the guest ELF (today's ELF path), its image id checked against `programId`.
    /// Called once, after the static gates passed and before the artifact, when [`JobInput::elf`] is
    /// `None`; `Err` skips the job with that verdict.
    fn guest_elf(&self) -> HookFuture<'_, Result<Vec<u8>, (SkipReason, String)>> {
        Box::pin(async { Err((SkipReason::HostInternal, "no guest ELF source".to_string())) })
    }

    /// Under [`CycleJudging::PerPo2`], one po2's execute against `maxGuestCycles`: its sized cycles
    /// when the guest halted within the cap, `None` when it went over. Called for every po2 that ran
    /// to either outcome, before the verdict.
    fn executed_po2(&self, _po2: u8, _cycles: Option<u64>) {}

    /// Right before an SP1 job's sandboxed execute (after the ELF, its vkey and the builder): what
    /// is held for that execute alone, such as the host RAM its sandbox may take on the
    /// dispatcher's ledger, dropped as soon as the execute ends. `Err` skips the job with that
    /// verdict.
    fn sp1_execute_charge(&self) -> Result<ExecuteCharge, (SkipReason, String)> {
        Ok(None)
    }
}

/// What [`PipelineHooks::sp1_execute_charge`] holds for one execute (dropped when it ends).
pub type ExecuteCharge = Option<Box<dyn Send>>;

/// The build id a witness bundle records for a risc0 worker: its SDK and worker versions as its
/// `Hello` (or a witness execute's response) names them.
pub fn risc0_build_id(sdk_version: &str, worker_version: &str) -> String {
    format!("risc0/{sdk_version}/{worker_version}")
}

/// [`risc0_build_id`] for the SP1 worker: `sp1/<sdk>/<worker>`.
pub fn sp1_build_id(sdk_version: &str, worker_version: &str) -> String {
    format!("sp1/{sdk_version}/{worker_version}")
}

/// The build id of an execute worker of `flavour` ([`risc0_build_id`], [`sp1_build_id`]).
pub fn execute_build_id(flavour: ExecFlavour, sdk_version: &str, worker_version: &str) -> String {
    match flavour {
        ExecFlavour::Risc0 => risc0_build_id(sdk_version, worker_version),
        ExecFlavour::Sp1 => sp1_build_id(sdk_version, worker_version),
    }
}

/// Where in the pipeline a job was skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    StaticGates,
    Artifact,
    Builder,
    Execute,
    Binding,
    Publish,
}

impl Step {
    /// A stable name for reports (`zkminer simulate`'s JSON): `static_gates`, `artifact`, `builder`,
    /// `execute`, `binding`, `publish`.
    pub fn as_str(self) -> &'static str {
        match self {
            Step::StaticGates => "static_gates",
            Step::Artifact => "artifact",
            Step::Builder => "builder",
            Step::Execute => "execute",
            Step::Binding => "binding",
            Step::Publish => "publish",
        }
    }
}

/// Why a simulation produced no bundle. Nothing was published; a bundle version that was being
/// written was discarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skip {
    /// A §16 verdict: record it under its retry policy ([`SkipReason::verdict`]). `detail` is
    /// diagnostic text for logs (sanitized, at most [`MAX_DETAIL_BYTES`]); it can carry builder or
    /// guest output, so nothing may branch on it.
    Verdict {
        reason: SkipReason,
        step: Step,
        detail: String,
    },
    /// The abort token fired: the attempt was abandoned, and nothing about the job is judged.
    Aborted { reason: AbortReason, step: Step },
}

impl Skip {
    fn new(reason: SkipReason, step: Step, detail: impl Into<String>) -> Self {
        let detail = detail.into();
        Skip::Verdict {
            reason,
            step,
            detail: sanitize_log(detail.as_bytes(), MAX_DETAIL_BYTES),
        }
    }

    /// The verdict, unless the attempt was aborted.
    pub fn reason(&self) -> Option<SkipReason> {
        match self {
            Skip::Verdict { reason, .. } => Some(*reason),
            Skip::Aborted { .. } => None,
        }
    }

    pub fn step(&self) -> Step {
        match self {
            Skip::Verdict { step, .. } | Skip::Aborted { step, .. } => *step,
        }
    }
}

impl std::fmt::Display for Skip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Skip::Verdict {
                reason,
                step,
                detail,
            } => write!(f, "skipped at {step:?}: {reason:?} ({detail})"),
            Skip::Aborted { reason, step } => write!(f, "aborted at {step:?}: {reason:?}"),
        }
    }
}

/// Where the builder artifact came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactOrigin {
    Mirror,
    HemiCode {
        manifest: Address,
    },
    /// The caller's own bytes ([`JobInput::artifact`]).
    Local,
}

/// What the builder run cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuilderStats {
    pub artifact_origin: ArtifactOrigin,
    pub artifact_bytes: u64,
    /// Served from the broker's cache, with no endpoint reads.
    pub artifact_cached: bool,
    pub fetches: u32,
    pub fetch_bytes: u64,
    /// `None` when the runner could not know it (see `BuilderSummary::fuel_used`).
    pub fuel_used: Option<u64>,
    pub compile_ms: Option<u32>,
    pub run_ms: Option<u32>,
    /// The run's wall time as the miner saw it (job registration to `EndJob`).
    pub wall: Duration,
    /// The runner cgroup's peak memory, when the kernel reports it.
    pub memory_peak: Option<u64>,
}

/// Wall time per step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timings {
    pub static_gates: Duration,
    pub artifact: Duration,
    pub builder: Duration,
    pub execute: Duration,
    pub publish: Duration,
    pub total: Duration,
}

/// One po2's execution, beyond what the bundle records: what the claim gate's prove-resources check
/// needs (§15.3: segment disk, host RAM).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutedPo2 {
    pub po2: u32,
    /// Sized cycles (the `maxGuestCycles` unit).
    pub cycles: u64,
    pub segment_bytes: u64,
    /// The execute worker's peak resident set after this po2 (a process-wide high-water mark).
    pub peak_host_bytes: u64,
    /// The guest's `sys_rand` calls past its runtime's own draw (`Some(0)` in a published bundle:
    /// any other count is refused), `None` when no call was seen at all.
    pub sys_rand_draws: Option<u64>,
}

/// A published, unpinned bundle whose journals satisfy the binding at every po2 of the host's set.
#[derive(Debug, Clone)]
pub struct Simulated {
    pub bundle: BundleRef,
    /// The record as published.
    pub record: BundleV1,
    /// The journal (identical at every po2).
    pub journal: Vec<u8>,
    pub per_po2: Vec<ExecutedPo2>,
    pub w_len: u64,
    pub w_sha256: B256,
    /// `sha256(prefix ‖ W)`.
    pub input_sha256: B256,
    pub prefix: bool,
    /// The effective (clamped) limits the job ran under.
    pub limits: Limits,
    pub builder: BuilderStats,
    pub timings: Timings,
    /// The execute worker's build ([`risc0_build_id`], or [`sp1_build_id`] for an SP1 job), which
    /// the bundle records with the prove workers'.
    pub execute_build: String,
}

/// `abi.encode(descriptor)`: what a bundle records as `descriptor_hex`.
pub fn descriptor_abi(d: &JobDescriptor) -> Vec<u8> {
    d.abi_encode()
}

/// The descriptor hash of `abi.encode(descriptor)` bytes, `None` unless they are the canonical
/// encoding of a descriptor: the store's `descriptor_hash_fn` for witness bundles.
pub fn descriptor_hash_of_abi(bytes: &[u8]) -> Option<B256> {
    let d = JobDescriptor::abi_decode(bytes).ok()?;
    (d.abi_encode() == bytes).then(|| compute_descriptor_hash(&d))
}

/// The `sys_rand` rule this build seeds risc0 guests by, as a bundle records it
/// ([`BundleV1::sys_rand_rule`]) and revalidation compares it.
pub fn sys_rand_rule() -> B256 {
    B256::from(sys_rand::rule_id())
}

static JOB_SEQ: AtomicU64 = AtomicU64::new(0);

/// The broker job key and sandbox name of one attempt: unique per attempt, so a broker that still
/// holds an earlier attempt's registration never refuses this one.
fn attempt_key(job: &JobInput<'_>) -> B256 {
    let mut b = Vec::with_capacity(26 + 32 + 32 + 20 + 8 + 4);
    b.extend_from_slice(b"zkminer/witness/attempt/v1");
    b.extend_from_slice(job.job_id.as_slice());
    b.extend_from_slice(job.descriptor_hash.as_slice());
    b.extend_from_slice(job.prover.as_slice());
    b.extend_from_slice(&JOB_SEQ.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    b.extend_from_slice(&std::process::id().to_be_bytes());
    keccak256(&b)
}

/// The last (at most) `n` bytes of `s`, cut at a character boundary.
fn tail(s: &str, n: usize) -> &str {
    let mut at = s.len().saturating_sub(n);
    while !s.is_char_boundary(at) {
        at += 1;
    }
    &s[at..]
}

fn short(b: B256) -> String {
    hex::encode(&b.0[..6])
}

/// The token's reason, or a step's `Aborted` once it fired.
fn check_abort(token: &AbortToken, step: Step) -> Result<(), Skip> {
    match token.reason() {
        Some(reason) => Err(Skip::Aborted { reason, step }),
        None => Ok(()),
    }
}

/// Races `fut` against the token; the token wins a tie.
async fn abortable<T>(
    token: &AbortToken,
    step: Step,
    fut: impl Future<Output = T>,
) -> Result<T, Skip> {
    tokio::select! {
        biased;
        reason = token.aborted() => Err(Skip::Aborted { reason, step }),
        v = fut => Ok(v),
    }
}

/// Runs `f` on a blocking thread (store I/O, hashing, the image id).
async fn blocking<T: Send + 'static>(
    step: Step,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Skip> {
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        Skip::new(
            SkipReason::HostInternal,
            step,
            format!("blocking task: {e}"),
        )
    })
}

/// A store error as a verdict: a full store is `RetentionFull`; a witness past the writer's limit is
/// the builder's; anything else is this host's.
/// The most of a descriptor's payload (`inputData`, `callbackExtraData`, `extraVerifierData`) a job
/// may carry: the inline path's cap (a fulfil re-encodes them under a fixed gas limit).
pub const MAX_DESCRIPTOR_PAYLOAD_BYTES: usize = 96 * 1024;

/// What [`MAX_DESCRIPTOR_PAYLOAD_BYTES`] bounds.
fn descriptor_payload_bytes(d: &JobDescriptor) -> usize {
    d.inputData.len() + d.callbackExtraData.len() + d.extraVerifierData.len()
}

fn store_reason(e: &StoreError) -> SkipReason {
    match e {
        StoreError::RetentionFull(_) => SkipReason::RetentionFull,
        StoreError::Rejected(Reject::WitnessTooLarge { .. }) => SkipReason::BuilderWitnessTooLarge,
        // A record over the store's cap is the job's own descriptor (the static gates bound it, so
        // this is defence in depth): the caller's, never a host fault retried eight times.
        StoreError::Rejected(Reject::Record(Defect::TooLarge)) => SkipReason::EnvelopeOutOfRange,
        _ => SkipReason::HostInternal,
    }
}

fn store_skip(e: &StoreError, step: Step) -> Skip {
    Skip::new(store_reason(e), step, format!("retention store: {e}"))
}

// ---------------------------------------------------------------------------------------------
// Step 1: static gates.

/// What the static gates established.
struct Gated {
    envelope: Envelope,
    limits: Limits,
    prefix: Option<[u8; PREFIX_BYTES]>,
    /// The host's po2 set (risc0), or `[SP1_PO2]` (SP1).
    po2s: Vec<u8>,
    /// An SP1 job's execute worker; `None` for a risc0 job.
    sp1: Option<Sp1Execute>,
    /// The proof nonce of an SP1 job under the proof-nonce marker
    /// (`getProofNonce(jobId, prover).limbs`): what it executes and is proven with.
    proof_nonce: Option<[u32; 4]>,
}

/// How an envelope error is judged: malformed bytes, or well-formed but out of range.
pub fn envelope_reason(e: &EnvelopeError) -> SkipReason {
    use EnvelopeError::*;
    match e {
        NotWitnessJob | Undecodable | BodyTooLarge | NonCanonical => SkipReason::EnvelopeMalformed,
        UnknownBuilderType
        | TooManyUris
        | UriTooLong
        | ParamsTooLong
        | SourcesCount
        | ConfigTooLong
        | UnknownClass
        | BadConfig
        | UnknownMethodSet
        | RequestBytesOutOfRange => SkipReason::EnvelopeOutOfRange,
    }
}

/// Whether this host serves the job's binding (§5.3): FULL, FIELDS and the journal-prefix marker;
/// NONE (no `expectedJournalHash`, with or without a marker) only when the job is assigned to this
/// prover; the SP1 proof-nonce marker only for an SP1 job (the seal it binds is an SP1 proof's,
/// proven with the job's nonce), never for a risc0 one.
pub fn binding_served(d: &JobDescriptor, prover: Address) -> Result<(), &'static str> {
    match marker(d.journalFields) {
        None | Some(JOURNAL_PREFIX_MARKER) => {}
        Some(PROOF_NONCE_MARKER) if is_sp1_proof_system(d.proofSystemId) => {}
        Some(PROOF_NONCE_MARKER) => {
            return Err("the SP1 proof-nonce marker on a job that is not an SP1 one")
        }
        Some(_) => return Err("an unknown journalFields marker"),
    }
    if d.expectedJournalHash == B256::ZERO && d.assignedProver != prover {
        return Err("a NONE binding not assigned to this prover");
    }
    Ok(())
}

/// Whether witness jobs of `proof_system_id` are served (§5.3): the risc0 ids, whose guest is
/// executed and proven by the risc0 workers: `risczero.groth16.v1`, the Keccak STARK id
/// `risczero.keccak-stark.v1.r2` and the hybrid `risczero.groth16+keccak-stark.v1.r2` (one image
/// id, one execution; only the proof's ending differs); and `sp1.groth16.v1`, executed and proven by
/// the SP1 workers (on a host with an SP1 execute worker, [`HostContext::sp1_execute`]).
pub fn proof_system_served(proof_system_id: B256) -> bool {
    matches!(
        ProofSystem::from_id(proof_system_id),
        Some(
            ProofSystem::Risc0Groth16
                | ProofSystem::Risc0KeccakStark
                | ProofSystem::Risc0Hybrid
                | ProofSystem::Sp1Groth16
        )
    )
}

/// The host's po2 set, sorted and unique, each a job po2 the worker accepts.
fn host_po2s(po2s: &[u8]) -> Result<Vec<u8>, String> {
    let mut v = po2s.to_vec();
    v.sort_unstable();
    v.dedup();
    if v.is_empty() {
        return Err("the host's po2 set is empty".into());
    }
    if let Some(p) = v
        .iter()
        .find(|p| !(RISC0_JOB_PO2_MIN..=RISC0_JOB_PO2_MAX).contains(p))
    {
        return Err(format!(
            "po2 {p} is outside {RISC0_JOB_PO2_MIN}..={RISC0_JOB_PO2_MAX}"
        ));
    }
    Ok(v)
}

async fn static_gates(
    ctx: &HostContext,
    job: &JobInput<'_>,
    hooks: &dyn PipelineHooks,
) -> Result<Gated, Skip> {
    const S: Step = Step::StaticGates;
    let token = hooks.abort_token();
    let skip = |r, d: &str| Skip::new(r, S, d);
    let d = job.descriptor;
    let sp1_job = is_sp1_proof_system(d.proofSystemId);
    let po2s = if sp1_job {
        vec![SP1_PO2]
    } else {
        host_po2s(&ctx.po2s).map_err(|e| skip(SkipReason::HostInternal, &e))?
    };
    if !(14..=18).contains(&ctx.keccak_po2) {
        return Err(skip(
            SkipReason::HostInternal,
            "the keccak po2 is outside 14..=18",
        ));
    }
    // The requester's own payload, re-encoded into the fulfil under a fixed gas limit and kept in
    // the bundle record (8 MiB at most): over the inline path's cap it is the job's, for good. Not
    // bounded, a record the store refused was this host's fault, retried eight times.
    let payload = descriptor_payload_bytes(d);
    if payload > MAX_DESCRIPTOR_PAYLOAD_BYTES {
        return Err(skip(
            SkipReason::EnvelopeOutOfRange,
            &format!(
                "the descriptor's payload (inputData and the extra data) is {payload} bytes, over \
                 {MAX_DESCRIPTOR_PAYLOAD_BYTES}"
            ),
        ));
    }
    if compute_descriptor_hash(d) != job.descriptor_hash {
        return Err(skip(
            SkipReason::HostInternal,
            "the descriptor does not hash to descriptorHash",
        ));
    }
    let envelope = decode(&d.inputData).map_err(|e| skip(envelope_reason(&e), &e.to_string()))?;
    if envelope.builder_type != BuilderType::Wasm {
        return Err(skip(
            SkipReason::UnsupportedBuilderType,
            "only builder type 1 (WASM) is served",
        ));
    }
    if !proof_system_served(d.proofSystemId) {
        return Err(skip(
            SkipReason::UnsupportedProofSystem,
            "only risczero.groth16.v1, risczero.keccak-stark.v1.r2, \
             risczero.groth16+keccak-stark.v1.r2 and sp1.groth16.v1 are served",
        ));
    }
    let sp1 = match (sp1_job, &ctx.sp1_execute) {
        (false, _) => None,
        (true, Some(e)) => Some(e.clone()),
        (true, None) => {
            return Err(skip(
                SkipReason::UnsupportedProofSystem,
                "sp1.groth16.v1 is not served here: this host has no SP1 execute worker",
            ))
        }
    };
    binding_served(d, job.prover).map_err(|why| skip(SkipReason::UnsupportedBinding, why))?;
    let limits = effective_limits(&envelope.job.limits, &ctx.host_maxima)
        .map_err(|e| skip(SkipReason::LimitsAboveHostMaxima, &e.to_string()))?;
    // An SP1 guest cannot run in zero cycles, and the execute worker refuses a cap of 0 as a bad
    // request (which is no one's fault, so retried): the job's own defect, judged here before any
    // builder, ELF or vkey work. (A risc0 job with the same cap ends at its execute as
    // GuestCyclesAboveLimit, also the caller's; that path is unchanged.)
    if sp1.is_some() && limits.maxGuestCycles == 0 {
        return Err(skip(
            SkipReason::EnvelopeOutOfRange,
            "maxGuestCycles is 0: no SP1 guest runs within it",
        ));
    }
    if envelope.capabilities.iter().any(|c| {
        matches!(
            c,
            CapabilityKind::EvmRpcV1 {
                method_set: MethodSet::StateTrace,
                ..
            }
        )
    }) {
        return Err(skip(
            SkipReason::CapabilityNotProvisioned,
            "state-trace is not served in this phase",
        ));
    }
    let sources: Vec<(B256, Vec<u8>)> = envelope
        .job
        .sources
        .iter()
        .map(|c| (c.class, c.config.to_vec()))
        .collect();
    let provisioned = abortable(token, S, ctx.broker.check_provisioned(sources))
        .await?
        .map_err(|e| {
            skip(
                SkipReason::HostInternal,
                &format!("broker CheckProvisioned: {e}"),
            )
        })?;
    if let Some(i) = provisioned.iter().position(|ok| !ok) {
        return Err(skip(
            SkipReason::CapabilityNotProvisioned,
            &format!("capability {i} is not provisioned"),
        ));
    }
    check_abort(token, S)?;
    abortable(token, S, hooks.claimable())
        .await?
        .map_err(|r| skip(r, "the chain gates (run.rs)"))?;
    let prefix = guest_input_prefix(d.journalFields, job.job_id, job.prover);
    // The nonce the router holds the seal's word to, on the router proxy the job is on.
    let proof_nonce = (sp1.is_some() && marker(d.journalFields) == Some(PROOF_NONCE_MARKER))
        .then(|| proof_nonce(job.chain_id, job.router, job.job_id, job.prover).1);
    Ok(Gated {
        envelope,
        limits,
        prefix,
        po2s,
        sp1,
        proof_nonce,
    })
}

// ---------------------------------------------------------------------------------------------
// Step 2: the builder artifact.

struct Artifact {
    bytes: Vec<u8>,
    cached: bool,
    origin: ArtifactOrigin,
}

/// How one source's failure counts toward the job's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceOutcome {
    /// Present and permanently bad for this job (structure, chunks, hash, another artifact).
    Bad,
    /// No manifest code (unpublished, reorged away, wrong address): transient, at most three
    /// retries per job.
    Empty,
    /// Larger than this host reads.
    TooLarge,
    /// The operator's side: endpoint errors, timeouts, a mirror that misbehaved.
    Operator,
    /// Not available here: no artifact endpoint, no mirror, the mirror does not have it.
    Absent,
}

fn source_outcome(f: ArtifactFailure, mirror: bool) -> SourceOutcome {
    use ArtifactFailure::*;
    match f {
        ManifestInvalid { .. } | ChunkInvalid { .. } | HashMismatch { .. } | IdMismatch => {
            SourceOutcome::Bad
        }
        EmptyManifest => SourceOutcome::Empty,
        // A mirror's oversize body is unverified: the operator's mirror, not the job.
        TooLarge if mirror => SourceOutcome::Operator,
        TooLarge => SourceOutcome::TooLarge,
        NotConfigured | MirrorMissing => SourceOutcome::Absent,
        Endpoint | MirrorMismatch | Budget => SourceOutcome::Operator,
    }
}

/// The job's verdict when no source yielded the artifact: an operator-side failure anywhere may
/// clear (`OperatorEndpoint`); an empty manifest or no usable source is `ArtifactUnavailable`; a
/// manifest too large for this host is the host's limit; only when every `hemi-code` source tried
/// is present and bad is it `ArtifactAllSourcesBad`.
fn artifact_reason(mirror: SourceOutcome, hemi_code: &[SourceOutcome]) -> SkipReason {
    let all = std::iter::once(mirror).chain(hemi_code.iter().copied());
    let any = |o: SourceOutcome| all.clone().any(|x| x == o);
    if any(SourceOutcome::Operator) {
        SkipReason::OperatorEndpoint
    } else if any(SourceOutcome::Empty)
        || hemi_code.is_empty()
        || hemi_code.contains(&SourceOutcome::Absent)
    {
        SkipReason::ArtifactUnavailable
    } else if any(SourceOutcome::TooLarge) {
        SkipReason::LimitsAboveHostMaxima
    } else {
        SkipReason::ArtifactAllSourcesBad
    }
}

async fn obtain_artifact(
    ctx: &HostContext,
    job: &JobInput<'_>,
    envelope: &Envelope,
    job_key: B256,
    hooks: &dyn PipelineHooks,
) -> Result<Artifact, Skip> {
    const S: Step = Step::Artifact;
    let token = hooks.abort_token();
    let builder_id = envelope.job.builderId;
    let builder_type = BuilderType::Wasm.as_u8();
    let request = |source| ArtifactRequest {
        job_key,
        caller: job.caller,
        source,
        builder_type,
        expected_sha256: Some(builder_id),
        max_bytes: ctx.max_artifact_bytes,
        held_lock: false,
    };
    let control = |e| {
        Skip::new(
            SkipReason::HostInternal,
            S,
            format!("broker FetchArtifact: {e}"),
        )
    };

    // The operator mirror (the broker answers from its cache first).
    let mirror = abortable(
        token,
        S,
        ctx.broker.fetch_artifact(
            request(ArtifactSource::Mirror {
                builder_type,
                builder_id,
            }),
            |_| async { true },
        ),
    )
    .await?
    .map_err(control)?;
    let mirror = match mirror {
        Ok(a) => return verify_artifact(ctx, a, builder_id, ArtifactOrigin::Mirror),
        Err(f) => {
            tracing::debug!(job = %job.job_id, failure = ?f, "builder artifact: not from the mirror");
            source_outcome(f, true)
        }
    };

    // `hemi-code`, in envelope order; at most one locator is read past its manifest.
    let (usable, ignored) = usable_builder_sources(&envelope.job, job.chain_id);
    if !ignored.is_empty() {
        tracing::debug!(job = %job.job_id, ?ignored, "builder artifact: ignored builderURIs");
    }
    let mut outcomes = Vec::new();
    for BuilderSource::HemiCode(loc) in usable {
        let mut charged = false;
        let fetched = abortable(
            token,
            S,
            ctx.broker.fetch_artifact(
                request(ArtifactSource::HemiCode {
                    chain_id: loc.chain_id,
                    manifest: loc.manifest,
                }),
                |c| {
                    charged = true;
                    hooks.admit_artifact_charge(c)
                },
            ),
        )
        .await?
        .map_err(control)?;
        match fetched {
            Ok(a) => {
                return verify_artifact(
                    ctx,
                    a,
                    builder_id,
                    ArtifactOrigin::HemiCode {
                        manifest: loc.manifest,
                    },
                )
            }
            // Only the charge hook refuses with `Budget`.
            Err(ArtifactFailure::Budget) if charged => {
                return Err(Skip::new(
                    SkipReason::NotAdmitted,
                    S,
                    "the artifact read was not admitted",
                ));
            }
            Err(f) => {
                tracing::info!(job = %job.job_id, manifest = %loc.manifest, failure = ?f, "builder artifact: hemi-code source failed");
                outcomes.push(source_outcome(f, false));
                if charged {
                    break;
                }
            }
        }
    }
    let reason = artifact_reason(mirror, &outcomes);
    Err(Skip::new(
        reason,
        S,
        format!("no source yielded the artifact (mirror {mirror:?}, hemi-code {outcomes:?})"),
    ))
}

/// The caller's artifact ([`JobInput::artifact`]), held to what [`verify_artifact`] holds a fetched
/// one to: within the host's cap, and hashing to `builderId`. A wrong one is the job's, as a manifest
/// for another artifact is.
fn local_artifact(ctx: &HostContext, bytes: &[u8], builder_id: B256) -> Result<Artifact, Skip> {
    const S: Step = Step::Artifact;
    if bytes.len() as u64 > ctx.max_artifact_bytes {
        return Err(Skip::new(
            SkipReason::LimitsAboveHostMaxima,
            S,
            format!(
                "the builder artifact is {} bytes, above the {}-byte cap",
                bytes.len(),
                ctx.max_artifact_bytes
            ),
        ));
    }
    let sha = B256::from(<[u8; 32]>::from(Sha256::digest(bytes)));
    if sha != builder_id {
        return Err(Skip::new(
            SkipReason::ArtifactAllSourcesBad,
            S,
            format!(
                "the builder artifact's sha256 is {sha}, not the envelope's builderId {builder_id}"
            ),
        ));
    }
    Ok(Artifact {
        bytes: bytes.to_vec(),
        cached: false,
        origin: ArtifactOrigin::Local,
    })
}

/// Reads the broker's sealed memfd (Windows: the bytes the client copied) and re-hashes it: the bytes the runner gets are `builderId`'s.
fn verify_artifact(
    ctx: &HostContext,
    a: zkminer_witness_broker::client::FetchedArtifact,
    builder_id: B256,
    origin: ArtifactOrigin,
) -> Result<Artifact, Skip> {
    let bad = |d: String| Skip::new(SkipReason::HostInternal, Step::Artifact, d);
    if a.len > ctx.max_artifact_bytes {
        return Err(bad(format!(
            "the broker served {} bytes, above the {}-byte cap",
            a.len, ctx.max_artifact_bytes
        )));
    }
    let len = usize::try_from(a.len).map_err(|_| bad("artifact length".into()))?;
    #[cfg(unix)]
    let bytes = {
        let mut bytes = vec![0u8; len];
        // `pread`: a cached artifact's offset is shared with the broker.
        a.memfd
            .read_exact_at(&mut bytes, 0)
            .map_err(|e| bad(format!("reading the artifact memfd: {e}")))?;
        bytes
    };
    // Windows: the client copied the bytes out of the broker's section already.
    #[cfg(windows)]
    let bytes = {
        let bytes = a.bytes;
        if bytes.len() != len {
            return Err(bad(format!(
                "the broker served {} bytes, not the {len} it announced",
                bytes.len()
            )));
        }
        bytes
    };
    let sha = B256::from(<[u8; 32]>::from(Sha256::digest(&bytes)));
    if sha != builder_id || a.sha256 != builder_id {
        return Err(bad(
            "the broker served an artifact that does not hash to builderId".into(),
        ));
    }
    Ok(Artifact {
        bytes,
        cached: a.cached,
        origin,
    })
}

// ---------------------------------------------------------------------------------------------
// Step 3: the builder, W into the store.

/// The store's writer as the builder's W sink; keeps the typed error.
struct StoreSink {
    writer: BundleWriter,
    error: Option<StoreError>,
}

impl WitnessSink for StoreSink {
    fn write(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.writer.write_w(chunk).map_err(|e| {
            let msg = e.to_string();
            self.error = Some(e);
            msg
        })
    }
}

/// `prefix ‖ W` hashing that also hashes `W` alone.
struct Tee {
    file: File,
    w: Sha256,
}

impl Read for Tee {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.file.read(buf)?;
        self.w.update(&buf[..n]);
        Ok(n)
    }
}

// ---------------------------------------------------------------------------------------------
// Steps 4–5: execute and check.

/// Checks an execute response against the job (§5.2 steps 6–7): the image id is `programId`; every
/// po2 of the request halted with 0; no po2 drew `sys_rand` past the guest runtime's own draw; one
/// journal at every po2; cycles within `maxGuestCycles`; the journal within the 32,768-byte cap.
/// Returns the journal.
pub fn check_execution(
    resp: &WitnessExecuteResponse,
    po2s: &[u8],
    program_id: B256,
    max_guest_cycles: u64,
) -> Result<Vec<u8>, (SkipReason, String)> {
    if B256::from(resp.image_id) != program_id {
        return Err((
            SkipReason::ElfImageIdMismatch,
            format!("the ELF's image id is 0x{}", hex::encode(resp.image_id)),
        ));
    }
    for r in &resp.results {
        if r.exit_kind != GUEST_EXIT_HALTED || r.exit_code != 0 {
            return Err((
                SkipReason::GuestFailed,
                format!(
                    "po2 {}: the guest ended with exit kind {} code {}",
                    r.po2, r.exit_kind, r.exit_code
                ),
            ));
        }
    }
    let got: Vec<u8> = resp.results.iter().map(|r| r.po2).collect();
    if got != po2s {
        return Err((
            SkipReason::HostInternal,
            format!("executed po2s {got:?}, requested {po2s:?}"),
        ));
    }
    // The proof binds no seed: whatever the guest draws, a prover may choose. A journal that does not
    // follow the seed shows nothing (a randomized check of `W` passes an honest `W` under any seed),
    // so the calls themselves are refused.
    if let Some((po2, n)) = resp
        .results
        .iter()
        .find_map(|r| r.sys_rand_draws.filter(|&n| n > 0).map(|n| (r.po2, n)))
    {
        return Err((
            SkipReason::GuestUsesSysRand,
            format!(
                "po2 {po2}: the guest called sys_rand {n} time(s) past its runtime's own draw; no proof binds the seed, \
                 so a prover chooses what it draws"
            ),
        ));
    }
    let first = &resp.results[0];
    if let Some(r) = resp
        .results
        .iter()
        .find(|r| (r.journal_len, r.journal_sha256) != (first.journal_len, first.journal_sha256))
    {
        return Err((
            SkipReason::JournalsDifferAcrossPo2,
            format!(
                "po2 {} and po2 {} commit different journals",
                first.po2, r.po2
            ),
        ));
    }
    if !cycles::within_limit(resp.results.iter().map(|r| r.cycles), max_guest_cycles) {
        let max = cycles::max_over_po2s(resp.results.iter().map(|r| r.cycles)).unwrap_or(0);
        return Err((
            SkipReason::GuestCyclesAboveLimit,
            format!("{max} sized cycles, maxGuestCycles {max_guest_cycles}"),
        ));
    }
    if first.journal_len as usize > MAX_JOURNAL_BYTES {
        return Err((
            SkipReason::JournalTooLarge,
            format!("a {}-byte journal", first.journal_len),
        ));
    }
    Ok(first.journal.clone())
}

/// Checks an SP1 execute response against the job (§5.2 steps 6–7, as [`check_execution`] for risc0):
/// the guest exited with 0, cost at most `maxGuestCycles` (SP1 proving-cost units), and committed
/// public values of at most 32,768 bytes, carried in full and hashing to what the worker reported.
/// There is no image id to compare: the vkey hash is checked against `programId` when the ELF is
/// retained. Returns the journal (the public values).
pub fn check_execution_sp1(
    resp: &Sp1WitnessExecuteResponse,
    max_guest_cycles: u64,
) -> Result<Vec<u8>, (SkipReason, String)> {
    if resp.exit_code != 0 {
        return Err((
            SkipReason::GuestFailed,
            format!("the guest exited with code {}", resp.exit_code),
        ));
    }
    if !cycles::within_limit([resp.cycles], max_guest_cycles) {
        return Err((
            SkipReason::GuestCyclesAboveLimit,
            format!(
                "{} SP1 proving-cost units, maxGuestCycles {max_guest_cycles}",
                resp.cycles
            ),
        ));
    }
    if resp.public_values_len as usize > MAX_JOURNAL_BYTES {
        return Err((
            SkipReason::JournalTooLarge,
            format!("a {}-byte journal", resp.public_values_len),
        ));
    }
    if resp.public_values.len() != resp.public_values_len as usize
        || <[u8; 32]>::from(Sha256::digest(&resp.public_values)) != resp.public_values_sha256
    {
        return Err((
            SkipReason::HostInternal,
            "the SP1 execute's public values are not what it reported".to_string(),
        ));
    }
    Ok(resp.public_values.clone())
}

/// What an SP1 execute's sandbox holds beside the guest's own memory: the gas pass's trace ring
/// (SP1's default two slots of `GAS_TRACE_CHUNK_THRESHOLD` = 2^27 16-byte values, 2 GiB each, the
/// options `witness_execute_opts` fixes), the chunk being filled, and the executor and program.
pub const SP1_EXECUTE_RING_HEADROOM_BYTES: u64 = 7 << 30;

/// Whether an SP1 sandbox's cap (`memory_max`) can hold a guest up to the execute's guest-memory
/// limit ([`sp1_simulation_guest_limit`]) beside the trace ring. When it cannot (only a cap below
/// the ring plus [`SP1_MIN_SIMULATION_GUEST_LIMIT_BYTES`]), an OOM kill may be of a guest SP1's
/// limit would have let run: this host's limit, not the guest's doing.
pub fn sp1_sandbox_holds_guest_limit(memory_max: u64, guest_memory_limit: u64) -> bool {
    memory_max >= guest_memory_limit.saturating_add(SP1_EXECUTE_RING_HEADROOM_BYTES)
}

/// How an execute (of `flavour`'s worker) that produced no response is judged. `guest_memory_limit`
/// is an SP1 execute's [`Sp1Execute::guest_memory_limit`].
fn execute_reason(
    flavour: ExecFlavour,
    e: &WitnessExecError,
    guest_memory_limit: Option<u64>,
) -> SkipReason {
    use WitnessExecuteFailure as F;
    match e {
        // A risc0 guest's cycles are capped by `maxGuestCycles` and its memory by its address space
        // and segments: running out of the operator's time or memory is this host's resources,
        // not the job.
        WitnessExecError::Timeout { .. } | WitnessExecError::OomKilled { .. }
            if flavour == ExecFlavour::Risc0 =>
        {
            SkipReason::ProveResources
        }
        // An SP1 guest's are not: the executor stops it only at twice its cost cap in instructions,
        // precompile-heavy instructions cost the host far more time each, and the memory it touches
        // grows with what it runs (SP1's own limit stops it in-band first only when the sandbox's
        // cap is the larger). A guest that runs the sandbox out of time or memory within its cap
        // did so by its own workload: judged as a guest failure (retried once, then the caller's),
        // not retried as this host's resources. The pipeline gives an SP1 execute the time its cap
        // takes at a conservative rate ([`sp1_execute_timeout`]), and judges a timeout the host's
        // when that time did not fit its bound.
        // The execute's guest-memory limit is lowered to what the cap holds beside the trace ring
        // (`sp1_simulation_guest_limit`), so SP1 stops a guest in-band before the cap kills it and
        // an OOM kill is the guest's. Only a cap too small to hold even the smallest limit and the
        // ring (`[witness] sp1_execute_memory_bytes` below about 8 GiB) is this host's limit:
        // looked at again only when the host changes.
        WitnessExecError::OomKilled { memory_max, .. }
            if guest_memory_limit
                .is_some_and(|g| !sp1_sandbox_holds_guest_limit(*memory_max, g)) =>
        {
            SkipReason::LimitsAboveHostMaxima
        }
        WitnessExecError::Timeout { .. } | WitnessExecError::OomKilled { .. } => {
            SkipReason::GuestFailed
        }
        WitnessExecError::Exit {
            failure: Some(f), ..
        } => match f {
            F::InvalidElf | F::GuestFault | F::Unprovable | F::OldRisc0Guest | F::Panicked => {
                SkipReason::GuestFailed
            }
            F::CycleLimit => SkipReason::GuestCyclesAboveLimit,
            F::BadRequest | F::InputMismatch | F::Sandbox | F::Internal | F::Unsupported => {
                SkipReason::HostInternal
            }
        },
        _ => SkipReason::HostInternal,
    }
}

fn execute_detail(e: &WitnessExecError) -> String {
    let tail = e
        .log_tail()
        .map(|t| sanitize_log(t.as_bytes(), MAX_DETAIL_BYTES / 2))
        .unwrap_or_default();
    format!("{e}; log tail: {tail}")
}

/// Runs the sandboxed execute on a thread of its own (the worker's `PR_SET_PDEATHSIG` is tied to the
/// spawning thread, which stays until the worker is gone), killing its cgroup when the token fires.
/// Asks the execute worker `binary` its build ([`witness_execute_build`]) on a thread of its own (the
/// child dies with the thread that spawned it), and names it as [`risc0_build_id`] does: the
/// [`HostContext::execute_build`] of later simulations. Call it before any guest runs in the binary.
///
/// Windows: `cgroup_root` is unused (the worker gets a job object of its own).
pub async fn execute_worker_build(
    binary: &Path,
    cgroup_root: &Path,
    timeout: Duration,
) -> Result<String, String> {
    execute_worker_build_of(ExecFlavour::Risc0, binary, cgroup_root, timeout).await
}

/// [`execute_worker_build`] for the execute worker of `flavour` (the SP1 worker for
/// [`ExecFlavour::Sp1`], in its flavour's cgroup limits), named by [`execute_build_id`].
pub async fn execute_worker_build_of(
    flavour: ExecFlavour,
    binary: &Path,
    cgroup_root: &Path,
    timeout: Duration,
) -> Result<String, String> {
    let build = execute_worker_build_frame(flavour, binary, cgroup_root, timeout).await?;
    let id = execute_build_id(flavour, &build.sdk_version, &build.worker_version);
    check_execute_build_flavour(flavour, &id).map_err(|e| format!("{} {e}", binary.display()))?;
    Ok(id)
}

/// Refuses a build id ([`execute_build_id`]) whose SDK is not `flavour`'s executor (the error reads
/// after the binary's path): both workers
/// answer the same build handshake, so a binary of the other zkVM would otherwise be taken for
/// this one, and every job it is handed would be skipped with nothing naming the mix-up.
pub fn check_execute_build_flavour(flavour: ExecFlavour, id: &str) -> Result<(), String> {
    let (prefix, worker, key) = match flavour {
        ExecFlavour::Risc0 => (
            "risc0/risc0-zkvm ",
            "the risc0 execute worker",
            "[witness] execute_binary to zkminer-prove-risc0-cpu",
        ),
        ExecFlavour::Sp1 => (
            "sp1/sp1-sdk ",
            "the SP1 worker",
            "[witness] sp1_execute_binary to zkminer-prove-sp1",
        ),
    };
    if id.starts_with(prefix) {
        Ok(())
    } else {
        Err(format!(
            "is not {worker}: its execute mode names {id} (set {key})"
        ))
    }
}

/// The build handshake of `binary` (an execute worker of `flavour`) on a thread of its own: what
/// [`execute_worker_build_of`] names.
async fn execute_worker_build_frame(
    flavour: ExecFlavour,
    binary: &Path,
    cgroup_root: &Path,
    timeout: Duration,
) -> Result<zkminer_prover_protocol::WitnessExecuteBuild, String> {
    static N: AtomicU64 = AtomicU64::new(0);
    #[cfg(target_os = "linux")]
    let spec = CgroupSpec {
        name: format!(
            "wexec-build-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ),
        memory_max: EXECUTE_BUILD_MEMORY_BYTES,
        pids_max: flavour.pids_max(),
        cpu_max: None,
        cpu_weight: SIMULATION_CPU_WEIGHT,
    };
    // Windows: a job is held to one process, whatever its threads.
    #[cfg(windows)]
    let _ = flavour;
    #[cfg(windows)]
    let spec = ExecSpec {
        name: format!(
            "wexec-build-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ),
        memory_max: EXECUTE_BUILD_MEMORY_BYTES,
        cpu_weight: SIMULATION_CPU_WEIGHT_WINDOWS,
    };
    let (binary, root) = (binary.to_path_buf(), cgroup_root.to_path_buf());
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("witness-execute-build".into())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            let _ = tx.send(witness_execute_build(&binary, &root, spec, timeout));
            #[cfg(windows)]
            let _ = (root, tx.send(witness_execute_build(&binary, spec, timeout)));
        })
        .map_err(|e| format!("spawning the execute build thread: {e}"))?;
    rx.await
        .map_err(|_| "the execute build thread is gone".to_string())?
        .map_err(|e| format!("{e}"))
}

/// Why an execute produced no response: the verdict the pipeline gives it, and what the worker's
/// typed exit or the launcher said of it, for a caller that judges more finely than a verdict
/// (`zkminer simulate --adversarial`: a panic or an unprovable run is not the guest refusing `W`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecuteFailed {
    pub skip: Skip,
    /// The worker's typed failure, when it exited with one.
    pub failure: Option<WitnessExecuteFailure>,
    /// The wall clock passed and the worker's cgroup was killed.
    pub timed_out: bool,
}

impl From<Skip> for ExecuteFailed {
    fn from(skip: Skip) -> Self {
        ExecuteFailed {
            skip,
            failure: None,
            timed_out: false,
        }
    }
}

async fn execute(
    ctx: &HostContext,
    token: &AbortToken,
    req: WitnessExecuteRequest,
    w: File,
    cgroup_name: String,
    timeout: Duration,
) -> Result<WitnessExecuteResponse, ExecuteFailed> {
    let binary = ctx.execute_binary.clone();
    execute_in(
        token,
        ctx.cgroup_root.clone(),
        cgroup_name,
        ctx.execute_memory_bytes,
        ExecFlavour::Risc0,
        None,
        move |sandbox| {
            #[cfg(target_os = "linux")]
            let r = run_witness_execute(
                &binary,
                &sandbox.root,
                sandbox.spec,
                &req,
                w.as_fd(),
                timeout,
            );
            #[cfg(windows)]
            let r = run_witness_execute(
                &binary,
                sandbox.spec,
                &req,
                w.as_handle(),
                timeout,
                &sandbox.cancel,
            );
            drop(w);
            r
        },
    )
    .await
}

/// [`execute`] for an SP1 job: the SP1 worker of `sp1`, with its frames and its limits.
async fn execute_sp1(
    sp1: &Sp1Execute,
    cgroup_root: &Path,
    token: &AbortToken,
    req: Sp1WitnessExecuteRequest,
    w: File,
    cgroup_name: String,
    timeout: Duration,
) -> Result<Sp1WitnessExecuteResponse, ExecuteFailed> {
    let binary = sp1.binary.clone();
    execute_in(
        token,
        cgroup_root.to_path_buf(),
        cgroup_name,
        sp1.memory_bytes,
        ExecFlavour::Sp1,
        Some(sp1.simulation_guest_limit()),
        move |sandbox| {
            #[cfg(target_os = "linux")]
            let r = run_sp1_witness_execute(
                &binary,
                &sandbox.root,
                sandbox.spec,
                &req,
                w.as_fd(),
                timeout,
            );
            #[cfg(windows)]
            let r = run_sp1_witness_execute(
                &binary,
                sandbox.spec,
                &req,
                w.as_handle(),
                timeout,
                &sandbox.cancel,
            );
            drop(w);
            r
        },
    )
    .await
}

/// What one execute runs in: on Linux a cgroup of its own under `root`, on Windows a job object
/// whose waiter kills it once `cancel` is set.
struct ExecSandbox {
    #[cfg(target_os = "linux")]
    root: PathBuf,
    #[cfg(target_os = "linux")]
    spec: CgroupSpec,
    #[cfg(windows)]
    spec: ExecSpec,
    #[cfg(windows)]
    cancel: Arc<std::sync::atomic::AtomicBool>,
}

/// Runs one sandboxed execute (`run`, given its sandbox) on a thread of its own (the worker's
/// `PR_SET_PDEATHSIG` is tied to the spawning thread, which stays until the worker is gone), killing
/// its cgroup (Windows: its job) when the token fires.
async fn execute_in<T: Send + 'static>(
    token: &AbortToken,
    cgroup_root: PathBuf,
    cgroup_name: String,
    memory_max: u64,
    flavour: ExecFlavour,
    guest_memory_limit: Option<u64>,
    run: impl FnOnce(ExecSandbox) -> Result<T, WitnessExecError> + Send + 'static,
) -> Result<T, ExecuteFailed> {
    let pids_max = flavour.pids_max();
    const S: Step = Step::Execute;
    #[cfg(target_os = "linux")]
    let kill_path = cgroup_root.join(&cgroup_name).join("cgroup.kill");
    #[cfg(target_os = "linux")]
    let sandbox = ExecSandbox {
        root: cgroup_root,
        spec: CgroupSpec {
            name: cgroup_name,
            memory_max,
            pids_max,
            cpu_max: None,
            cpu_weight: SIMULATION_CPU_WEIGHT,
        },
    };
    // Windows: no cgroup to kill by path; the worker's waiter polls `cancel` and kills its job. A
    // job is held to one process, whatever its threads.
    #[cfg(windows)]
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    #[cfg(windows)]
    let sandbox = {
        let _ = (cgroup_root, pids_max);
        ExecSandbox {
            spec: ExecSpec {
                name: cgroup_name,
                memory_max,
                cpu_weight: SIMULATION_CPU_WEIGHT_WINDOWS,
            },
            cancel: cancel.clone(),
        }
    };
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("witness-execute".into())
        .spawn(move || {
            let r = run(sandbox);
            let _ = tx.send(r);
        })
        .map_err(|e| {
            ExecuteFailed::from(Skip::new(
                SkipReason::HostInternal,
                S,
                format!("spawning the execute thread: {e}"),
            ))
        })?;
    let mut finished = None;
    let mut aborted = None;
    tokio::select! {
        biased;
        r = &mut rx => finished = Some(r),
        reason = token.aborted() => aborted = Some(reason),
    }
    if let Some(reason) = aborted {
        // Until the worker is gone: its cgroup may not exist yet when the token fires.
        #[cfg(windows)]
        cancel.store(true, Ordering::SeqCst);
        loop {
            #[cfg(target_os = "linux")]
            let _ = std::fs::write(&kill_path, "1");
            tokio::select! {
                _ = &mut rx => break,
                _ = tokio::time::sleep(EXECUTE_KILL_RETRY) => {}
            }
        }
        return Err(Skip::Aborted { reason, step: S }.into());
    }
    let result = finished
        .expect("one branch completed")
        .map_err(|_| Skip::new(SkipReason::HostInternal, S, "the execute thread died"))?;
    result.map_err(|e| ExecuteFailed {
        skip: Skip::new(
            execute_reason(flavour, &e, guest_memory_limit),
            S,
            execute_detail(&e),
        ),
        failure: match &e {
            WitnessExecError::Exit { failure, .. } => *failure,
            _ => None,
        },
        timed_out: matches!(e, WitnessExecError::Timeout { .. }),
    })
}

/// [`CycleJudging::PerPo2`]: `req` executed at each of `po2s` on its own, under the job's cap
/// `max_cycles`, all within one `execute_timeout`. Returns the merged response of the po2s within the
/// cap, and those po2s; skips when the guest went over at a po2 of `required` or at every po2, and on
/// any other execute verdict.
#[allow(clippy::too_many_arguments)]
async fn execute_per_po2(
    ctx: &HostContext,
    hooks: &dyn PipelineHooks,
    req: &WitnessExecuteRequest,
    w: &File,
    job_key: B256,
    po2s: &[u8],
    required: &[u8],
    max_cycles: u64,
) -> Result<(WitnessExecuteResponse, Vec<u8>), Skip> {
    const E: Step = Step::Execute;
    let token = hooks.abort_token();
    let deadline = Instant::now() + ctx.execute_timeout;
    let mut merged: Option<WitnessExecuteResponse> = None;
    let (mut within, mut over) = (Vec::new(), Vec::new());
    for &po2 in po2s {
        let file = w.try_clone().map_err(|e| {
            Skip::new(
                SkipReason::HostInternal,
                E,
                format!("reopening the sealed W: {e}"),
            )
        })?;
        let one = WitnessExecuteRequest {
            po2s: vec![po2],
            ..req.clone()
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        let r = match execute(
            ctx,
            token,
            one,
            file,
            format!("wexec-{}-{po2}", short(job_key)),
            remaining,
        )
        .await
        {
            Ok(r) => r,
            Err(f) if f.skip.reason() == Some(SkipReason::GuestCyclesAboveLimit) => {
                hooks.executed_po2(po2, None);
                over.push(po2);
                continue;
            }
            Err(f) => return Err(f.skip),
        };
        let cycles = match r.results.as_slice() {
            [one] if one.po2 == po2 => one.cycles,
            _ => {
                return Err(Skip::new(
                    SkipReason::HostInternal,
                    E,
                    format!("po2 {po2}: the execute answered for other po2s"),
                ))
            }
        };
        // The worker stops at the cap, so this is the cap's own check, as `check_execution`'s.
        if !cycles::within_limit([cycles], max_cycles) {
            hooks.executed_po2(po2, None);
            over.push(po2);
            continue;
        }
        hooks.executed_po2(po2, Some(cycles));
        within.push(po2);
        match &mut merged {
            None => merged = Some(r),
            Some(m) => {
                if (m.image_id, &m.sdk_version, &m.worker_version)
                    != (r.image_id, &r.sdk_version, &r.worker_version)
                {
                    return Err(Skip::new(
                        SkipReason::HostInternal,
                        E,
                        "the execute worker's answers differ across po2s",
                    ));
                }
                m.results.extend(r.results);
            }
        }
    }
    let required_over: Vec<u8> = over
        .iter()
        .copied()
        .filter(|p| required.contains(p))
        .collect();
    match merged {
        Some(m) if required_over.is_empty() => Ok((m, within)),
        _ => Err(Skip::new(
            SkipReason::GuestCyclesAboveLimit,
            E,
            format!(
                "over maxGuestCycles {max_cycles} at po2 {}{}",
                po2_list(&over),
                if required_over.is_empty() {
                    " (every po2 executed)".to_string()
                } else {
                    format!(
                        ", which the prover's cards prove at ({})",
                        po2_list(required)
                    )
                }
            ),
        )),
    }
}

/// `16, 17, 20`.
pub fn po2_list(po2s: &[u8]) -> String {
    po2s.iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// `bytes` in a write-sealed memfd, as the execute worker takes `W` (fd 3: a read-only regular file
/// or a sealed memfd, read with `pread`).
#[cfg(unix)]
pub fn sealed_memfd(name: &str, bytes: &[u8]) -> io::Result<File> {
    use std::io::Write;
    use std::os::fd::FromRawFd;
    let cname = std::ffi::CString::new(name).map_err(|_| io::Error::other("memfd name"))?;
    // SAFETY: a plain syscall with a valid NUL-terminated name.
    let fd =
        unsafe { libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just created and is owned by nothing else.
    let mut f = unsafe { File::from_raw_fd(fd) };
    f.write_all(bytes)?;
    let seals = libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_WRITE | libc::F_SEAL_SEAL;
    // SAFETY: fcntl on an fd we own.
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

/// `bytes` as the execute worker takes `W` on Windows: a read-only handle to a delete-on-close
/// file only the miner could open by name ([`crate::winio::readonly_temp`]).
#[cfg(windows)]
pub fn sealed_memfd(name: &str, bytes: &[u8]) -> io::Result<File> {
    crate::winio::readonly_temp(name, bytes)
}

/// One execution of bytes the caller holds, outside a pipeline run: `zkminer simulate --adversarial`
/// re-executes a mutated `W`, or the same `W` under another `sys_rand` seed, po2 or keccak po2,
/// through the sandboxed worker, request and seed derivation [`simulate_witness_job`] uses.
pub struct ExecuteOnce<'a> {
    pub elf: &'a [u8],
    pub program_id: B256,
    /// The journal prefix ([`guest_input_prefix`]), when the job carries the marker.
    pub prefix: Option<[u8; PREFIX_BYTES]>,
    pub po2s: &'a [u8],
    pub keccak_po2: u8,
    /// The `sys_rand` seed: `None` for the rule's, as the miner derives it
    /// (`sys_rand::risc0_seed(image id, sha256(prefix ‖ W))`); `Some` for another, which a
    /// host-dependence check runs the guest under (the proof binds no seed, so a prover on other
    /// software can answer `sys_rand` with anything).
    pub sys_rand_seed: Option<[u8; 32]>,
    pub max_cycles: u64,
    /// A wall clock below [`HostContext::execute_timeout`] (a caller's own time bound): the worker's
    /// cgroup is killed when it passes.
    pub timeout: Option<Duration>,
}

/// Runs [`ExecuteOnce`] on `w` (sealed in a memfd) and returns the worker's response unjudged; the
/// caller applies [`check_execution`] and the binding as it needs. `Err` carries the verdict the
/// pipeline would give an execute that produced no response, and what the worker said.
pub async fn execute_once(
    ctx: &HostContext,
    token: &AbortToken,
    w: &[u8],
    spec: &ExecuteOnce<'_>,
) -> Result<WitnessExecuteResponse, ExecuteFailed> {
    static N: AtomicU64 = AtomicU64::new(0);
    const S: Step = Step::Execute;
    let (input, w_len) = input_sha256(spec.prefix.as_ref(), w)
        .map_err(|e| Skip::new(SkipReason::HostInternal, S, format!("hashing W: {e}")))?;
    let file = sealed_memfd("zkminer-w", w)
        .map_err(|e| Skip::new(SkipReason::HostInternal, S, format!("sealing W: {e}")))?;
    let req = WitnessExecuteRequest {
        elf: spec.elf.to_vec(),
        prefix: spec.prefix.map(|p| p.to_vec()).unwrap_or_default(),
        w_len,
        input_sha256: input.0,
        sys_rand_seed: spec
            .sys_rand_seed
            .unwrap_or_else(|| sys_rand::risc0_seed(&spec.program_id.0, &input.0)),
        po2s: spec.po2s.to_vec(),
        keccak_po2: spec.keccak_po2,
        max_cycles: Some(spec.max_cycles),
    };
    let name = format!(
        "wexec-once-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    );
    let timeout = spec
        .timeout
        .map_or(ctx.execute_timeout, |t| t.min(ctx.execute_timeout));
    execute(ctx, token, req, file, name, timeout).await
}

/// One SP1 execution of bytes the caller holds, outside a pipeline run, as [`ExecuteOnce`] is for
/// risc0: the request [`simulate_witness_job`] makes for an SP1 job.
pub struct ExecuteOnceSp1<'a> {
    pub elf: &'a [u8],
    /// The journal prefix ([`guest_input_prefix`]), when the job carries the prefix marker.
    pub prefix: Option<[u8; PREFIX_BYTES]>,
    /// The proof nonce (`getProofNonce(jobId, prover).limbs`), when it carries the nonce marker.
    pub proof_nonce: Option<[u32; 4]>,
    /// In SP1 proving-cost units.
    pub max_cycles: u64,
    /// The wall clock; past it the worker's cgroup (Windows: its job) is killed.
    pub timeout: Duration,
}

/// Runs [`ExecuteOnceSp1`] on `w` (sealed as the execute worker takes it) in the SP1 execute worker
/// `sp1`, and returns its response unjudged: the caller applies [`check_execution_sp1`] and the
/// binding. Windows: `cgroup_root` is unused.
pub async fn execute_once_sp1(
    sp1: &Sp1Execute,
    cgroup_root: &Path,
    token: &AbortToken,
    w: &[u8],
    spec: &ExecuteOnceSp1<'_>,
) -> Result<Sp1WitnessExecuteResponse, ExecuteFailed> {
    static N: AtomicU64 = AtomicU64::new(0);
    const S: Step = Step::Execute;
    let (input, w_len) = input_sha256(spec.prefix.as_ref(), w)
        .map_err(|e| Skip::new(SkipReason::HostInternal, S, format!("hashing W: {e}")))?;
    let file = sealed_memfd("zkminer-w", w)
        .map_err(|e| Skip::new(SkipReason::HostInternal, S, format!("sealing W: {e}")))?;
    let req = Sp1WitnessExecuteRequest {
        elf: spec.elf.to_vec(),
        prefix: spec.prefix.map(|p| p.to_vec()).unwrap_or_default(),
        w_len,
        input_sha256: input.0,
        proof_nonce: spec.proof_nonce,
        max_cycles: Some(spec.max_cycles),
        memory_limit: sp1.simulation_guest_limit(),
    };
    let name = format!(
        "wexec-sp1-once-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    );
    execute_sp1(sp1, cgroup_root, token, req, file, name, spec.timeout).await
}

// ---------------------------------------------------------------------------------------------
// The pipeline.

/// Simulates one witness job before any lock (§5.2 steps 1–8): see the module docs. On success the
/// bundle is published (unpinned: run.rs pins it at lock time); on any failure nothing is.
pub async fn simulate_witness_job(
    ctx: &HostContext,
    job: &JobInput<'_>,
    hooks: &dyn PipelineHooks,
) -> Result<Simulated, Skip> {
    let started = Instant::now();
    let token = hooks.abort_token();
    let mut timings = Timings::default();
    let d = job.descriptor;
    let program_id = d.programId;

    // 1. Static gates.
    check_abort(token, Step::StaticGates)?;
    let Gated {
        envelope,
        limits,
        prefix,
        po2s,
        sp1,
        proof_nonce,
    } = static_gates(ctx, job, hooks).await?;
    let fetched_elf;
    let elf: &[u8] = match job.elf {
        Some(e) => e,
        None => {
            fetched_elf = abortable(token, Step::StaticGates, hooks.guest_elf())
                .await?
                .map_err(|(r, d)| Skip::new(r, Step::StaticGates, format!("the guest ELF: {d}")))?;
            &fetched_elf
        }
    };
    timings.static_gates = started.elapsed();
    let job_key = attempt_key(job);
    tracing::info!(job = %job.job_id, attempt = %short(job_key), ?po2s, prefix = prefix.is_some(), sp1 = sp1.is_some(), nonce = proof_nonce.is_some(), "witness job: static gates passed");

    // 2. The builder artifact.
    // Each step's time is the time the machine was awake (`AwakeMark`): the execute's is recorded in
    // the bundle and sizes the claim, and a sleep of the PC counted in it had the job dropped as
    // needing hours more than it does.
    check_abort(token, Step::Artifact)?;
    let t = zkminer_prover::slept::AwakeMark::now();
    let artifact = match job.artifact {
        Some(bytes) => local_artifact(ctx, bytes, envelope.job.builderId)?,
        None => obtain_artifact(ctx, job, &envelope, job_key, hooks).await?,
    };
    timings.artifact = t.elapsed();

    // 3. The builder, W into a new bundle version.
    const B: Step = Step::Builder;
    check_abort(token, B)?;
    let t = zkminer_prover::slept::AwakeMark::now();
    let fields = DescriptorFields {
        program_id,
        proof_system_id: d.proofSystemId,
        expected_journal_hash: d.expectedJournalHash,
        journal_fields: d.journalFields,
    };
    let context = encode_context(&build_context(
        job.chain_id,
        job.router,
        &fields,
        &envelope.job,
    ));
    let writer = {
        let (store, value) = (ctx.store.clone(), ctx.eviction_value.clone());
        let (caller, job_id, descriptor_hash, prover, max) = (
            job.caller,
            job.job_id,
            job.descriptor_hash,
            job.prover,
            limits.maxWitnessBytes,
        );
        // Within the caller's share: its own cached versions make room first, never another's.
        blocking(B, move || {
            store.begin_caller_bundle(caller, job_id, descriptor_hash, prover, max, &*value)
        })
        .await?
        .map_err(|e| store_skip(&e, B))?
    };
    let registration = JobRegistration {
        job_key,
        caller: job.caller,
        sources: envelope
            .job
            .sources
            .iter()
            .map(|c| (c.class, c.config.to_vec()))
            .collect(),
        budget: JobBudget {
            max_fetches: limits.maxFetches,
            max_fetch_bytes: limits.maxFetchBytes,
            max_request_bytes: limits.maxRequestBytes,
            max_response_bytes: limits.maxResponseBytes,
        },
        held_lock: false,
    };
    let run = BuilderRun {
        binary: &ctx.builder_binary,
        cgroup_root: &ctx.cgroup_root,
        job_key,
        module: &artifact.bytes,
        context: &context,
        limits: &limits,
    };
    let (result, sink) = run_builder_abortable(
        &ctx.spawner,
        &ctx.broker,
        &run,
        registration,
        StoreSink {
            writer,
            error: None,
        },
        token,
    )
    .await
    .map_err(|e| Skip::new(SkipReason::HostInternal, B, format!("builder run: {e:#}")))?;
    let StoreSink { writer, error } = sink;
    if result.aborted {
        return Err(Skip::Aborted {
            reason: if result.slept {
                AbortReason::Slept
            } else {
                token.reason().unwrap_or(AbortReason::Shutdown)
            },
            step: B,
        });
    }
    if let Some(e) = error {
        return Err(store_skip(&e, B));
    }
    if let Some(reason) = result.verdict {
        let detail = format!(
            "outcome {:?}; log: {}",
            result.outcome,
            tail(&result.log, MAX_DETAIL_BYTES / 2)
        );
        return Err(Skip::new(reason, B, detail));
    }
    if result.w_bytes != writer.written() {
        return Err(Skip::new(
            SkipReason::HostInternal,
            B,
            "W read and W stored differ in length",
        ));
    }
    let summary = result.summary;
    let builder_stats = BuilderStats {
        artifact_origin: artifact.origin,
        artifact_bytes: artifact.bytes.len() as u64,
        artifact_cached: artifact.cached,
        fetches: result.stats.map(|s| s.fetches).unwrap_or(0),
        fetch_bytes: result.stats.map(|s| s.fetch_bytes).unwrap_or(0),
        fuel_used: summary
            .map(|s| s.fuel_used)
            .filter(|&f| f != zkminer_witness::ipc::FUEL_USED_UNKNOWN),
        compile_ms: summary.map(|s| s.compile_ms),
        run_ms: summary.map(|s| s.run_ms),
        wall: result.elapsed,
        memory_peak: result.memory_peak,
    };
    drop(artifact);
    timings.builder = t.elapsed();
    tracing::info!(job = %job.job_id, w_len = writer.written(), fetches = builder_stats.fetches, "witness job: builder done");

    // 4. Seal W, hash prefix ‖ W from the sealed file, execute at every po2.
    const E: Step = Step::Execute;
    check_abort(token, E)?;
    let t = zkminer_prover::slept::AwakeMark::now();
    let (writer, w_file, input, w_sha256, w_len) = blocking(E, move || {
        let mut writer = writer;
        let file = writer.seal_w().map_err(|e| store_skip(&e, E))?;
        let mut tee = Tee {
            file,
            w: Sha256::new(),
        };
        let (input, len) = input_sha256(prefix.as_ref(), &mut tee).map_err(|e| {
            Skip::new(
                SkipReason::HostInternal,
                E,
                format!("hashing the sealed W: {e}"),
            )
        })?;
        let w_sha = B256::from(<[u8; 32]>::from(tee.w.finalize()));
        Ok::<_, Skip>((writer, tee.file, input, w_sha, len))
    })
    .await??;
    if w_len != writer.written() {
        return Err(Skip::new(
            SkipReason::HostInternal,
            E,
            "the sealed W is not what was written",
        ));
    }
    // (each run's facts, its journal's sha256) per po2 executed, the journal, the execute's build.
    let (runs, journal, execute_build): (Vec<(ExecutedPo2, B256)>, Vec<u8>, String) = match &sp1 {
        None => {
            let seed = sys_rand::risc0_seed(&program_id.0, &input.0);
            let req = WitnessExecuteRequest {
                elf: elf.to_vec(),
                prefix: prefix.map(|p| p.to_vec()).unwrap_or_default(),
                w_len,
                input_sha256: input.0,
                sys_rand_seed: seed,
                po2s: po2s.clone(),
                keccak_po2: ctx.keccak_po2,
                max_cycles: Some(limits.maxGuestCycles),
            };
            let (resp, po2s) = match &ctx.cycle_judging {
                CycleJudging::EveryPo2 => {
                    let resp = execute(
                        ctx,
                        token,
                        req,
                        w_file,
                        format!("wexec-{}", short(job_key)),
                        ctx.execute_timeout,
                    )
                    .await
                    .map_err(|f| f.skip)?;
                    (resp, po2s)
                }
                CycleJudging::PerPo2 { required } => {
                    execute_per_po2(
                        ctx,
                        hooks,
                        &req,
                        &w_file,
                        job_key,
                        &po2s,
                        required,
                        limits.maxGuestCycles,
                    )
                    .await?
                }
            };
            let journal = check_execution(&resp, &po2s, program_id, limits.maxGuestCycles)
                .map_err(|(r, d)| Skip::new(r, E, d))?;
            // The build recorded is the handshake's, never what the process that ran the guest says
            // of itself.
            if risc0_build_id(&resp.sdk_version, &resp.worker_version) != ctx.execute_build {
                return Err(Skip::new(
                    SkipReason::HostInternal,
                    E,
                    "the execute worker named a build other than its handshake's (was its binary replaced?)",
                ));
            }
            let runs = resp
                .results
                .iter()
                .map(|r| {
                    (
                        ExecutedPo2 {
                            po2: u32::from(r.po2),
                            cycles: r.cycles,
                            segment_bytes: r.segment_bytes,
                            peak_host_bytes: r.peak_host_bytes,
                            sys_rand_draws: r.sys_rand_draws,
                        },
                        B256::from(r.journal_sha256),
                    )
                })
                .collect();
            (runs, journal, ctx.execute_build.clone())
        }
        Some(sp1) => {
            let req = Sp1WitnessExecuteRequest {
                elf: elf.to_vec(),
                prefix: prefix.map(|p| p.to_vec()).unwrap_or_default(),
                w_len,
                input_sha256: input.0,
                proof_nonce,
                max_cycles: Some(limits.maxGuestCycles),
                memory_limit: sp1.simulation_guest_limit(),
            };
            // Held for the execute alone: not across the ELF's vkey derivation or the builder,
            // which need host RAM of their own.
            let charge = hooks
                .sp1_execute_charge()
                .map_err(|(r, d)| Skip::new(r, E, d))?;
            let (timeout, covers_cap) =
                sp1_execute_timeout(limits.maxGuestCycles, ctx.execute_timeout);
            let resp = execute_sp1(
                sp1,
                &ctx.cgroup_root,
                token,
                req,
                w_file,
                format!("wexec-{}", short(job_key)),
                timeout,
            )
            .await;
            drop(charge);
            let resp = match resp {
                Ok(r) => r,
                // Out of time before a guest within its cap could have finished at the assumed
                // rate: this host's resources, never the caller's.
                Err(f) if f.timed_out && !covers_cap => {
                    return Err(Skip::new(
                        SkipReason::ProveResources,
                        E,
                        format!(
                            "the SP1 execute ran out of its {} s before a guest within its cap of \
                             {} could finish here",
                            timeout.as_secs(),
                            limits.maxGuestCycles
                        ),
                    ));
                }
                Err(f) => {
                    if matches!(ctx.cycle_judging, CycleJudging::PerPo2 { .. })
                        && f.skip.reason() == Some(SkipReason::GuestCyclesAboveLimit)
                    {
                        hooks.executed_po2(SP1_PO2, None);
                    }
                    return Err(f.skip);
                }
            };
            let journal = check_execution_sp1(&resp, limits.maxGuestCycles).map_err(|(r, d)| {
                if r == SkipReason::GuestCyclesAboveLimit
                    && matches!(ctx.cycle_judging, CycleJudging::PerPo2 { .. })
                {
                    hooks.executed_po2(SP1_PO2, None);
                }
                Skip::new(r, E, d)
            })?;
            if matches!(ctx.cycle_judging, CycleJudging::PerPo2 { .. }) {
                hooks.executed_po2(SP1_PO2, Some(resp.cycles));
            }
            if sp1_build_id(&resp.sdk_version, &resp.worker_version) != sp1.build {
                return Err(Skip::new(
                    SkipReason::HostInternal,
                    E,
                    "the SP1 execute worker named a build other than its handshake's (was its binary replaced?)",
                ));
            }
            let run = ExecutedPo2 {
                po2: u32::from(SP1_PO2),
                cycles: resp.cycles,
                // SP1 writes no segments: its prove executes again in memory.
                segment_bytes: 0,
                peak_host_bytes: sp1_execute_peak(resp.peak_host_bytes, sp1.memory_bytes),
                sys_rand_draws: None,
            };
            (
                vec![(run, B256::from(resp.public_values_sha256))],
                journal,
                sp1.build.clone(),
            )
        }
    };
    timings.execute = t.elapsed();
    let mut worker_builds: Vec<String> = ctx
        .worker_builds
        .iter()
        .cloned()
        .chain([execute_build.clone()])
        .collect();
    worker_builds.sort();
    worker_builds.dedup();
    let execute_ms_per_po2 =
        (timings.execute.as_millis() as u64).div_ceil(runs.len().max(1) as u64);

    // 5. The binding at every po2, as the router judges it, with the real prover. An SP1 job: the
    //    journal's part of it (its seal's nonce word, under the nonce marker, is checked before its
    //    fulfil).
    const BI: Step = Step::Binding;
    for (r, _) in &runs {
        let bound = if sp1.is_some() {
            check_statement_binding(d, &journal, job.job_id, job.prover)
        } else {
            check_journal_binding(d, &journal, job.job_id, job.prover)
        };
        bound.map_err(|m| {
            Skip::new(
                SkipReason::BindingMismatch,
                BI,
                format!("po2 {}: {m}", r.po2),
            )
        })?;
    }

    // 6. Publish: the ELF, then the bundle.
    const P: Step = Step::Publish;
    check_abort(token, P)?;
    let t = zkminer_prover::slept::AwakeMark::now();
    let hold = {
        let (store, program_id_fn, elf, ps) = (
            ctx.store.clone(),
            ctx.program_id_fn.clone(),
            elf.to_vec(),
            d.proofSystemId,
        );
        blocking(P, move || {
            store.put_elf(program_id, &elf, &program_id_for(&program_id_fn, ps))
        })
        .await?
        .map_err(|e| match e {
            StoreError::Rejected(Reject::Record(_)) => Skip::new(
                SkipReason::HostInternal,
                P,
                format!("the program-id function refused the verified ELF: {e}"),
            ),
            e => store_skip(&e, P),
        })?
    };
    let per_po2: Vec<ExecutedPo2> = runs.iter().map(|(r, _)| *r).collect();
    let journal_hex = hex::encode(&journal);
    let record = BundleV1 {
        format_version: BUNDLE_FORMAT_VERSION,
        job_id: job.job_id,
        descriptor_hash: job.descriptor_hash,
        prover: job.prover,
        version: writer.version(),
        descriptor_hex: hex::encode(descriptor_abi(d)),
        submit_tx_hash: job.submit_tx_hash,
        prefix: prefix.is_some(),
        image_id: program_id,
        po2_results: runs
            .iter()
            .map(|(r, journal_sha256)| Po2Result {
                po2: r.po2,
                journal_hex: journal_hex.clone(),
                journal_sha256: *journal_sha256,
                cycles: r.cycles,
                exit: GuestExit::Halted(0),
                segment_bytes: r.segment_bytes,
            })
            .collect(),
        input_sha256: input,
        w_sha256,
        w_len,
        sys_rand_rule: sys_rand_rule(),
        keccak_po2: u32::from(ctx.keccak_po2),
        worker_builds,
        created_at_block: job.current_block,
        builder_id: envelope.job.builderId,
        caller: job.caller,
        execute_ms_per_po2: Some(execute_ms_per_po2),
        elf_sha256: Some(hold.sha256()),
        proof_system_id: d.proofSystemId,
        proof_nonce,
        // The cap the prove's execution runs under, and the peak it is charged by (SP1 only: a
        // risc0 record is written as before).
        max_guest_cycles: sp1.is_some().then_some(limits.maxGuestCycles),
        execute_peak_bytes: sp1.is_some().then(|| {
            runs.iter()
                .map(|(r, _)| r.peak_host_bytes)
                .max()
                .unwrap_or(0)
        }),
        guest_memory_limit: sp1.as_ref().map(Sp1Execute::simulation_guest_limit),
    };
    let bundle = {
        let record = record.clone();
        blocking(P, move || writer.finish(&record, &descriptor_hash_of_abi))
            .await?
            .map_err(|e| store_skip(&e, P))?
    };
    // The published version now references the ELF.
    drop(hold);
    timings.publish = t.elapsed();
    timings.total = started.elapsed();
    tracing::info!(
        job = %job.job_id,
        version = bundle.version,
        w_len,
        journal_len = journal.len(),
        total_ms = timings.total.as_millis() as u64,
        "witness job: bundle published"
    );
    Ok(Simulated {
        bundle,
        record,
        journal,
        per_po2,
        w_len,
        w_sha256,
        input_sha256: input,
        prefix: prefix.is_some(),
        limits,
        builder: builder_stats,
        timings,
        execute_build,
    })
}

#[cfg(test)]
mod tests {
    /// A descriptor over the payload cap is the job's (refused at the static gates, never stored);
    /// a record the store refuses as too large is the caller's too.
    #[test]
    fn an_oversized_descriptor_is_the_callers() {
        let mut d = descriptor(B256::ZERO, B256::ZERO, Address::ZERO);
        d.inputData = vec![0u8; MAX_DESCRIPTOR_PAYLOAD_BYTES - 10].into();
        d.callbackExtraData = vec![0u8; 10].into();
        d.extraVerifierData = Default::default();
        assert_eq!(descriptor_payload_bytes(&d), MAX_DESCRIPTOR_PAYLOAD_BYTES);
        d.extraVerifierData = vec![0u8; 1].into();
        assert!(descriptor_payload_bytes(&d) > MAX_DESCRIPTOR_PAYLOAD_BYTES);
        let r = store_reason(&StoreError::Rejected(Reject::Record(Defect::TooLarge)));
        assert_eq!(r, SkipReason::EnvelopeOutOfRange);
        assert!(r.verdict().blames_caller);
        let src = include_str!("pipeline.rs");
        let gates = &src[src.find("async fn static_gates(").unwrap()..];
        let gates = &gates[..gates.find("\n}\n").unwrap()];
        assert!(gates.contains("if payload > MAX_DESCRIPTOR_PAYLOAD_BYTES {"));
    }

    /// Every step's recorded time counts awake time only: a sleep of the PC during the execute
    /// was recorded in the bundle and judged the job too slow for its window.
    #[test]
    fn step_times_are_awake_times() {
        let src = include_str!("pipeline.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        assert_eq!(
            code.matches("let t = zkminer_prover::slept::AwakeMark::now();")
                .count(),
            4
        );
        assert!(!code.contains("    let t = Instant::now();"));
    }

    use super::*;

    /// Both execute workers answer the same build handshake: each flavour takes only its own
    /// worker's build id, so a binary of the other zkVM is refused when serving starts.
    #[test]
    fn an_execute_build_of_the_other_zkvm_is_refused() {
        let risc0 = risc0_build_id("risc0-zkvm 3.0.3", "0.1.0");
        let sp1 = sp1_build_id("sp1-sdk v6.0.0", "0.1.0");
        assert_eq!(
            check_execute_build_flavour(ExecFlavour::Risc0, &risc0),
            Ok(())
        );
        assert_eq!(check_execute_build_flavour(ExecFlavour::Sp1, &sp1), Ok(()));
        let e = check_execute_build_flavour(
            ExecFlavour::Risc0,
            &risc0_build_id("sp1-sdk v6.0.0", "0.1.0"),
        )
        .unwrap_err();
        assert!(e.contains("is not the risc0 execute worker"), "{e}");
        assert!(e.contains("zkminer-prove-risc0-cpu"), "{e}");
        let e = check_execute_build_flavour(
            ExecFlavour::Sp1,
            &sp1_build_id("risc0-zkvm 3.0.3", "0.1.0"),
        )
        .unwrap_err();
        assert!(e.contains("is not the SP1 worker"), "{e}");
    }
    use zkminer_chain::auction::risc_zero_groth16_v1_id;
    use zkminer_prover_protocol::WitnessExecutePo2;

    /// An SP1 execute is charged what was measured, or its sandbox's cap when nothing was: never
    /// 0, which the claim gate reads as 'do not gate'.
    #[test]
    fn an_sp1_execute_that_measured_nothing_is_charged_its_cap() {
        assert_eq!(sp1_execute_peak(3 << 30, 16 << 30), 3 << 30);
        assert_eq!(sp1_execute_peak(0, 16 << 30), 16 << 30);
        // Nor more than the cap it ran under, whatever reached here.
        assert_eq!(sp1_execute_peak(60 << 30, 16 << 30), 16 << 30);
    }

    fn descriptor(expected: B256, fields: B256, assigned: Address) -> JobDescriptor {
        JobDescriptor {
            programId: B256::repeat_byte(1),
            proofSystemId: risc_zero_groth16_v1_id(),
            callbackContract: Address::ZERO,
            assignedProver: assigned,
            tag: B256::ZERO,
            inputData: vec![1, 2, 3].into(),
            callbackExtraData: Default::default(),
            extraVerifierData: vec![9].into(),
            expectedJournalHash: expected,
            journalFields: fields,
        }
    }

    fn slot0(v: u32) -> B256 {
        let mut w = B256::ZERO;
        w.0[..4].copy_from_slice(&v.to_be_bytes());
        w
    }

    /// The risc0 ids are served (one execution, three endings) and `sp1.groth16.v1`; SP1 PLONK,
    /// OpenVM, retired and unknown ids are not.
    #[test]
    fn served_proof_systems() {
        for p in ProofSystem::ALL {
            assert_eq!(
                proof_system_served(p.id()),
                p.backend() == "risc0" || p == ProofSystem::Sp1Groth16,
                "{}",
                p.label()
            );
            assert_eq!(
                is_sp1_proof_system(p.id()),
                p == ProofSystem::Sp1Groth16,
                "{}",
                p.label()
            );
        }
        assert!(proof_system_served(risc_zero_groth16_v1_id()));
        assert!(!proof_system_served(keccak256("risczero.v1")));
        assert!(!proof_system_served(B256::ZERO));
    }

    #[test]
    fn served_bindings() {
        let me = Address::repeat_byte(7);
        let h = B256::repeat_byte(3);
        assert!(
            binding_served(&descriptor(h, B256::ZERO, Address::ZERO), me).is_ok(),
            "FULL"
        );
        assert!(
            binding_served(&descriptor(h, slot0(32), Address::ZERO), me).is_ok(),
            "FIELDS"
        );
        assert!(
            binding_served(
                &descriptor(h, slot0(JOURNAL_PREFIX_MARKER), Address::ZERO),
                me
            )
            .is_ok(),
            "prefix"
        );
        assert!(
            binding_served(&descriptor(h, slot0(PROOF_NONCE_MARKER), me), me).is_err(),
            "the SP1 nonce marker on a risc0 job"
        );
        assert!(
            binding_served(&descriptor(B256::ZERO, B256::ZERO, Address::ZERO), me).is_err(),
            "open NONE"
        );
        assert!(binding_served(
            &descriptor(B256::ZERO, B256::ZERO, Address::repeat_byte(8)),
            me
        )
        .is_err());
        assert!(
            binding_served(&descriptor(B256::ZERO, B256::ZERO, me), me).is_ok(),
            "NONE assigned to us"
        );
        assert!(binding_served(
            &descriptor(B256::ZERO, slot0(JOURNAL_PREFIX_MARKER), Address::ZERO),
            me
        )
        .is_err());
    }

    /// An SP1 job's bindings (owner decision 2): the prefix marker, the nonce marker (FULL or FIELDS
    /// over the whole journal), FULL, FIELDS, and NONE only when assigned here, with or without a
    /// marker.
    #[test]
    fn served_sp1_bindings() {
        let me = Address::repeat_byte(7);
        let h = B256::repeat_byte(3);
        let sp1 = |expected, fields, assigned| JobDescriptor {
            proofSystemId: zkminer_chain::auction::sp1_groth16_v1_id(),
            ..descriptor(expected, fields, assigned)
        };
        let mut nonce_fields = slot0(PROOF_NONCE_MARKER);
        nonce_fields.0[4..8].copy_from_slice(&[0, 0, 0, 8]);
        for (d, what) in [
            (sp1(h, B256::ZERO, Address::ZERO), "FULL"),
            (sp1(h, slot0(32), Address::ZERO), "FIELDS"),
            (
                sp1(h, slot0(JOURNAL_PREFIX_MARKER), Address::ZERO),
                "prefix",
            ),
            (
                sp1(h, slot0(PROOF_NONCE_MARKER), Address::ZERO),
                "nonce + FULL",
            ),
            (sp1(h, nonce_fields, Address::ZERO), "nonce + FIELDS"),
            (sp1(B256::ZERO, B256::ZERO, me), "NONE assigned to us"),
            (
                sp1(B256::ZERO, slot0(PROOF_NONCE_MARKER), me),
                "nonce, NONE assigned to us",
            ),
        ] {
            assert!(binding_served(&d, me).is_ok(), "{what}");
        }
        for (d, what) in [
            (sp1(B256::ZERO, B256::ZERO, Address::ZERO), "open NONE"),
            (
                sp1(B256::ZERO, slot0(PROOF_NONCE_MARKER), Address::ZERO),
                "open NONE, nonce",
            ),
            (
                sp1(
                    B256::ZERO,
                    slot0(PROOF_NONCE_MARKER),
                    Address::repeat_byte(8),
                ),
                "another's",
            ),
        ] {
            assert!(binding_served(&d, me).is_err(), "{what}");
        }
        // SP1 PLONK is not SP1 Groth16: its nonce-marker jobs are not served either.
        let plonk = JobDescriptor {
            proofSystemId: zkminer_chain::auction::sp1_plonk_v1_id(),
            ..descriptor(h, slot0(PROOF_NONCE_MARKER), Address::ZERO)
        };
        assert!(binding_served(&plonk, me).is_err());
    }

    fn sp1_resp(public_values: &[u8], cycles: u64) -> Sp1WitnessExecuteResponse {
        Sp1WitnessExecuteResponse {
            public_values: public_values.to_vec(),
            public_values_len: public_values.len() as u32,
            public_values_sha256: Sha256::digest(public_values).into(),
            exit_code: 0,
            cycles,
            peak_host_bytes: 1,
            sdk_version: "sp1-sdk 6.1.0".into(),
            worker_version: "0.1.0".into(),
        }
    }

    /// An SP1 execution is judged as a risc0 one is: exit 0, the cap in proving-cost units, the
    /// journal cap, and public values that are what the worker said they are.
    #[test]
    fn sp1_execution_checks() {
        let ok = sp1_resp(b"pv", 1_000);
        assert_eq!(check_execution_sp1(&ok, 1_000).unwrap(), b"pv");
        assert_eq!(
            check_execution_sp1(&ok, 999).unwrap_err().0,
            SkipReason::GuestCyclesAboveLimit
        );
        let mut failed = ok.clone();
        failed.exit_code = 1;
        assert_eq!(
            check_execution_sp1(&failed, 1 << 30).unwrap_err().0,
            SkipReason::GuestFailed
        );
        let mut big = sp1_resp(b"", 1);
        big.public_values_len = MAX_JOURNAL_BYTES as u32 + 1;
        assert_eq!(
            check_execution_sp1(&big, 1 << 30).unwrap_err().0,
            SkipReason::JournalTooLarge
        );
        let mut at_cap = sp1_resp(&vec![7; MAX_JOURNAL_BYTES], 1);
        assert_eq!(
            check_execution_sp1(&at_cap, 1 << 30).unwrap().len(),
            MAX_JOURNAL_BYTES
        );
        at_cap.public_values_sha256 = [0; 32];
        assert_eq!(
            check_execution_sp1(&at_cap, 1 << 30).unwrap_err().0,
            SkipReason::HostInternal
        );
        let mut short = sp1_resp(b"pv", 1);
        short.public_values_len = 3;
        assert_eq!(
            check_execution_sp1(&short, 1 << 30).unwrap_err().0,
            SkipReason::HostInternal
        );
        // 4 GiB or more of public values, which the worker reports at `u32::MAX`: the guest's
        // journal over its limit, or its failed run, never this host's.
        let mut huge = sp1_resp(b"", 1);
        huge.public_values_len = u32::MAX;
        assert_eq!(
            check_execution_sp1(&huge, 1 << 30).unwrap_err().0,
            SkipReason::JournalTooLarge
        );
        huge.exit_code = 1;
        assert_eq!(
            check_execution_sp1(&huge, 1 << 30).unwrap_err().0,
            SkipReason::GuestFailed
        );
    }

    #[test]
    fn descriptor_bytes_round_trip_to_the_hash() {
        let d = descriptor(B256::repeat_byte(3), slot0(8), Address::ZERO);
        let bytes = descriptor_abi(&d);
        assert_eq!(
            descriptor_hash_of_abi(&bytes),
            Some(compute_descriptor_hash(&d))
        );
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(descriptor_hash_of_abi(&longer), None);
        assert_eq!(descriptor_hash_of_abi(&bytes[..bytes.len() - 1]), None);
    }

    #[test]
    fn artifact_verdicts() {
        use SourceOutcome::*;
        assert_eq!(
            artifact_reason(Absent, &[Bad]),
            SkipReason::ArtifactAllSourcesBad
        );
        assert_eq!(
            artifact_reason(Absent, &[Bad, Bad]),
            SkipReason::ArtifactAllSourcesBad
        );
        assert_eq!(
            artifact_reason(Absent, &[Bad, Empty]),
            SkipReason::ArtifactUnavailable
        );
        assert_eq!(
            artifact_reason(Absent, &[]),
            SkipReason::ArtifactUnavailable,
            "no usable source"
        );
        assert_eq!(
            artifact_reason(Absent, &[Absent]),
            SkipReason::ArtifactUnavailable,
            "no artifact endpoint"
        );
        assert_eq!(
            artifact_reason(Operator, &[Bad]),
            SkipReason::OperatorEndpoint
        );
        assert_eq!(
            artifact_reason(Absent, &[Bad, Operator]),
            SkipReason::OperatorEndpoint
        );
        assert_eq!(
            artifact_reason(Absent, &[TooLarge]),
            SkipReason::LimitsAboveHostMaxima
        );
        assert_eq!(source_outcome(ArtifactFailure::IdMismatch, false), Bad);
        assert_eq!(
            source_outcome(
                ArtifactFailure::HashMismatch {
                    at_or_below_safe: false
                },
                false
            ),
            Bad
        );
        assert_eq!(source_outcome(ArtifactFailure::TooLarge, true), Operator);
        assert_eq!(source_outcome(ArtifactFailure::MirrorMissing, true), Absent);
    }

    fn po2(p: u8, journal: &[u8], cycles: u64) -> WitnessExecutePo2 {
        WitnessExecutePo2 {
            po2: p,
            cycles,
            journal: journal.to_vec(),
            journal_len: journal.len() as u32,
            journal_sha256: Sha256::digest(journal).into(),
            exit_kind: GUEST_EXIT_HALTED,
            exit_code: 0,
            segment_bytes: 1,
            peak_host_bytes: 1,
            sys_rand_draws: Some(0),
        }
    }

    #[test]
    fn execution_checks() {
        let id = B256::repeat_byte(5);
        let resp = |results| WitnessExecuteResponse {
            image_id: id.0,
            results,
            sdk_version: "risc0-zkvm 3.2.0".into(),
            worker_version: "0.1.0".into(),
        };
        let ok = resp(vec![po2(16, b"j", 100), po2(18, b"j", 120)]);
        assert_eq!(check_execution(&ok, &[16, 18], id, 120).unwrap(), b"j");
        assert_eq!(
            check_execution(&ok, &[16, 18], id, 119).unwrap_err().0,
            SkipReason::GuestCyclesAboveLimit
        );
        assert_eq!(
            check_execution(&ok, &[16, 18], B256::ZERO, 1 << 30)
                .unwrap_err()
                .0,
            SkipReason::ElfImageIdMismatch
        );
        let differ = resp(vec![po2(16, b"a", 1), po2(18, b"b", 1)]);
        assert_eq!(
            check_execution(&differ, &[16, 18], id, 10).unwrap_err().0,
            SkipReason::JournalsDifferAcrossPo2
        );
        let mut failed = po2(16, b"", 1);
        failed.exit_code = 1;
        assert_eq!(
            check_execution(&resp(vec![failed]), &[16, 18], id, 10)
                .unwrap_err()
                .0,
            SkipReason::GuestFailed
        );
        let mut big = po2(16, b"", 1);
        big.journal_len = MAX_JOURNAL_BYTES as u32 + 1;
        assert_eq!(
            check_execution(&resp(vec![big]), &[16], id, 10)
                .unwrap_err()
                .0,
            SkipReason::JournalTooLarge
        );
        // A guest that draws from sys_rand at any po2, past its runtime's own draw, is refused,
        // whatever its journals: the same journal under every seed shows nothing (a spot check of
        // W at a drawn index passes an honest W under any seed, and a forged one under the seed a
        // prover picks). No draw seen at all is not a draw.
        let mut draws = po2(18, b"j", 120);
        draws.sys_rand_draws = Some(1);
        let (reason, detail) = check_execution(
            &resp(vec![po2(16, b"j", 100), draws]),
            &[16, 18],
            id,
            1 << 30,
        )
        .unwrap_err();
        assert_eq!(reason, SkipReason::GuestUsesSysRand);
        assert!(
            detail.starts_with("po2 18: the guest called sys_rand 1 time(s)"),
            "{detail}"
        );
        assert!(
            reason.verdict().blames_caller
                && reason.verdict().retry == zkminer_witness::verdict::Retry::Never
        );
        let mut unseen = po2(18, b"j", 120);
        unseen.sys_rand_draws = None;
        assert_eq!(
            check_execution(
                &resp(vec![po2(16, b"j", 100), unseen]),
                &[16, 18],
                id,
                1 << 30
            )
            .unwrap(),
            b"j"
        );
    }

    #[test]
    fn execute_failures_are_judged_by_kind() {
        let exit = |f: WitnessExecuteFailure| WitnessExecError::Exit {
            code: f.code(),
            failure: Some(f),
            log_tail: String::new(),
        };
        assert_eq!(
            execute_reason(
                ExecFlavour::Risc0,
                &exit(WitnessExecuteFailure::GuestFault),
                None
            ),
            SkipReason::GuestFailed
        );
        assert_eq!(
            execute_reason(
                ExecFlavour::Risc0,
                &exit(WitnessExecuteFailure::CycleLimit),
                None
            ),
            SkipReason::GuestCyclesAboveLimit
        );
        assert_eq!(
            execute_reason(
                ExecFlavour::Risc0,
                &exit(WitnessExecuteFailure::InputMismatch),
                None
            ),
            SkipReason::HostInternal
        );
        // A guest built with risc0-zkvm 3.0 or 3.1 is the job's to fix, and the detail says how, in
        // the host's words (the log tail, which the guest can write, comes after).
        let old = exit(WitnessExecuteFailure::OldRisc0Guest);
        assert_eq!(
            execute_reason(ExecFlavour::Risc0, &old, None),
            SkipReason::GuestFailed
        );
        let detail = execute_detail(&old);
        assert!(
            detail.starts_with("the witness execute worker exited with code 90: the guest was built with risc0-zkvm older than 3.2")
                && detail.contains("Rebuild the guest with risc0-zkvm 3.2.0"),
            "{detail}"
        );
        // Out of time or memory: this host's resources for a risc0 guest (bounded by its cycles and
        // segments), the guest's own doing for an SP1 one (retried once, then the caller's).
        let oom = WitnessExecError::OomKilled {
            memory_max: 1,
            log_tail: String::new(),
        };
        let timeout = WitnessExecError::Timeout {
            after: Duration::from_secs(600),
            log_tail: String::new(),
        };
        for e in [&oom, &timeout] {
            assert_eq!(
                execute_reason(ExecFlavour::Risc0, e, None),
                SkipReason::ProveResources
            );
            // No guest limit known (or a cap that holds it and the ring): the guest's own doing.
            assert_eq!(
                execute_reason(ExecFlavour::Sp1, e, None),
                SkipReason::GuestFailed
            );
        }
        // The default cap (16 GiB) under the prove workers' 24 GiB limit: the execute runs under
        // 9 GiB, which the cap holds beside the ring, so an OOM kill is the guest's, as a timeout is.
        let oom16 = WitnessExecError::OomKilled {
            memory_max: 16 << 30,
            log_tail: String::new(),
        };
        let limit = sp1_simulation_guest_limit(16 << 30, 24 << 30);
        assert_eq!(limit, 9 << 30);
        assert_eq!(
            execute_reason(ExecFlavour::Sp1, &oom16, Some(limit)),
            SkipReason::GuestFailed
        );
        // Only a cap too small for the smallest limit and the ring is this host's limit.
        let oom4 = WitnessExecError::OomKilled {
            memory_max: 4 << 30,
            log_tail: String::new(),
        };
        let r = execute_reason(
            ExecFlavour::Sp1,
            &oom4,
            Some(sp1_simulation_guest_limit(4 << 30, 24 << 30)),
        );
        assert_eq!(r, SkipReason::LimitsAboveHostMaxima);
        assert!(!r.verdict().blames_caller);
        assert_eq!(
            execute_reason(ExecFlavour::Sp1, &timeout, Some(24 << 30)),
            SkipReason::GuestFailed
        );
        assert!(sp1_sandbox_holds_guest_limit(31 << 30, 24 << 30));
        assert!(!sp1_sandbox_holds_guest_limit(30 << 30, 24 << 30));
        // The simulation's limit: the prove workers' when the cap holds it and the ring, else
        // what the cap holds, never below 1 GiB (or the prove workers' own, when smaller).
        assert_eq!(sp1_simulation_guest_limit(32 << 30, 24 << 30), 24 << 30);
        assert_eq!(sp1_simulation_guest_limit(20 << 30, 24 << 30), 13 << 30);
        assert_eq!(sp1_simulation_guest_limit(6 << 30, 24 << 30), 1 << 30);
        assert_eq!(sp1_simulation_guest_limit(6 << 30, 1 << 20), 1 << 20);
        for (cap, prove) in [
            (16u64 << 30, 24u64 << 30),
            (8 << 30, 24 << 30),
            (32 << 30, 8 << 30),
        ] {
            let g = sp1_simulation_guest_limit(cap, prove);
            assert!(
                g <= prove && sp1_sandbox_holds_guest_limit(cap, g),
                "{cap} {prove}"
            );
        }
        let v = SkipReason::GuestFailed.verdict();
        assert!(v.blames_caller);
        assert_eq!(
            execute_reason(
                ExecFlavour::Sp1,
                &exit(WitnessExecuteFailure::InputMismatch),
                None
            ),
            SkipReason::HostInternal
        );
        assert_eq!(
            execute_reason(
                ExecFlavour::Risc0,
                &WitnessExecError::Signaled {
                    signal: 31,
                    log_tail: String::new()
                },
                None
            ),
            SkipReason::HostInternal
        );
    }

    /// An SP1 execute's wall clock follows its cap at the conservative rate, from the base up to
    /// the bound; every cap up to the hard ceiling is covered, so its timeout is the guest's.
    #[test]
    fn an_sp1_execute_timeout_follows_its_cap() {
        let base = Duration::from_secs(600);
        let rate = SP1_CONSERVATIVE_EXECUTE_UNITS_PER_SEC;
        assert_eq!(sp1_execute_timeout(1, base), (base, true));
        assert_eq!(sp1_execute_timeout(600 * rate, base), (base, true));
        assert_eq!(
            sp1_execute_timeout(1200 * rate, base),
            (Duration::from_secs(1200), true)
        );
        assert!(
            sp1_execute_timeout(MAX_HOST_GUEST_CYCLES, base).1,
            "the hard ceiling is covered"
        );
        assert_eq!(
            sp1_execute_timeout(u64::MAX, base),
            (SP1_MAX_EXECUTE_TIMEOUT, false)
        );
        // A caller's own longer base is kept.
        let long = Duration::from_secs(7200);
        assert_eq!(sp1_execute_timeout(1, long), (long, true));
    }

    #[test]
    fn host_po2_sets() {
        assert_eq!(host_po2s(&[20, 16, 20]).unwrap(), vec![16, 20]);
        assert!(host_po2s(&[]).is_err());
        assert!(host_po2s(&[15]).is_err());
        assert!(host_po2s(&[23]).is_err());
    }
}
