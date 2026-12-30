use serde::{Deserialize, Serialize};

/// Protocol version for the worker IPC wire format.
///
/// 4: `BenchmarkEntry` gained `wrap_secs`. The codec is bincode, which is POSITIONAL — an extra field
/// cannot be defaulted, so a v3 worker's entries do not decode as v4 and would fail mid-benchmark.
/// Bumping the version makes `handshake` reject a stale worker at spawn with a clear message instead.
/// 6: `ExecuteResult` gained `peak_host_bytes` (and, retroactively, relies on `journal_len`). Same
/// bincode-positional reason: a trailing field a v5 worker omits makes a v6 reader underrun the frame,
/// so `#[serde(default)]` does NOT give cross-version back-compat on the wire — it only lets a
/// SAME-version co-built binary that happens not to set the field decode as 0. The bump makes the
/// handshake reject a mismatched (old) worker at spawn rather than fail cryptically at first Execute.
/// 7: `ExecuteResult` gained `journal`, the bytes the host checks a job's journal binding against
/// before claiming it.
/// 8: no new field, a new meaning: risc0 `ExecuteResult.cycles` is the padded proving total (plus
/// the keccak proofs), the `sys_rand` seed hashes the image id and the key comes from the miner. A
/// v7 risc0 worker would measure in other units and seed guests differently from a v8 one proving
/// the same job, so the handshake refuses it.
/// 9: no new field, a new meaning: a risc0 worker measures and proves a job at `RISC0_SEGMENT_PO2`,
/// refuses a job proof at any other, and executes with risc0's refusals of guests no proof of which
/// can verify. A v8 worker would measure such a guest clean, and a v9 one refuses the po2 a v8 host
/// may send.
/// 10: `Execute` gained `po2`: the host measures a risc0 job at the segment size of each card that
/// may prove it, and a job proof runs at its card's size, within [`RISC0_JOB_PO2_MIN`]..=
/// [`RISC0_JOB_PO2_MAX`]. A v9 worker would measure every job at 20 whatever the host asked.
/// 11: `ProgramId` / `ProgramIdResult`: the program id a chain binds a proof of an ELF to (the risc0
/// image id, the SP1 verifying-key hash), derived without executing it. A v10 worker cannot decode the
/// command, so the handshake refuses it. And `ExecuteResult` gained `host_entropy_reads`, whether the
/// guest read host-supplied nondeterministic input (both in the same unreleased version).
/// 12 and 13 were taken twice, by two lines of development (GitHub main and the macOS beta):
/// - GitHub main:
///   12: `Benchmark` carries the programs to run (`BenchmarkProgramSpec`): the suite is the host's, and
///   the zkOP/s scoring proofs are requests of their own. A v11 worker ran its own list. And
///   `SetupProgress`, what a `Warmup` is doing (both in the same unreleased version).
///   13: no new field, a new meaning: the risc0 `sys_rand` seed is the public rule of `sys_rand.rs`, no key.
///   A v12 worker would seed guests by its host's key, unlike a v13 one proving the same job. And
///   `ExecuteResult` gained `user_cycles` and `keccak_cycles`, which `zkminer simulate` compares across
///   segment sizes (both in the same unreleased version).
/// - the macOS beta (metal-3.1):
///   12: `BenchmarkEntry` gained `power_state`, the Mac's power state while that program was measured
///   (Low Power Mode, battery, thermal state), so the host can mark a benchmark taken throttled
///   (W7-M11). Last field, bincode-positional as for v4: a v11 entry is one field short, so the
///   handshake refuses a v11 worker instead of the decoder failing mid-benchmark.
///   13: risc0 3.1 (P31-19). The wire is unchanged, but the host prefixes every risc0 Groth16 proof
///   with the seal selector of the risc0 IT links (0xe71e6620 for 3.1, 0x73c457ba for 3.0), and a proof
///   verifies only under the selector of the risc0 the worker proved with. A v12 worker (risc0 3.0)
///   under a v13 host, or a v13 worker under a v12 host, would have every fulfil revert after the
///   collateral-locking claim, so the handshake refuses both. [`risc0_sdk_mismatch`] guards the same
///   skew within one protocol version.
///   14 (W10-INT, never on main): the union of both lines, `power_state` and risc0 3.1 with main's
///   12 and 13. Main's own 14 (below) is a different wire; this beta number was retired at 17.
///
/// 14: witness-construction jobs (plan §15.3). `Prove` gained `witness` ([`WitnessProve`]): the input
/// is `prefix ‖ W`, read by the worker from a file and checked against the bundle's length and
/// `sha256(prefix ‖ W)` (a mismatch is the new [`ErrorKind::InputMismatch`]), executed once with its
/// segments under `segment_dir`, and proven only if its journal hashes to the bundle's; otherwise the
/// worker answers with the new `WorkerResponse::JournalDiverged`. A v13 worker cannot decode the
/// field, so the handshake refuses it. The one-shot sandboxed execute
/// ([`WitnessExecuteRequest`] / [`WitnessExecuteResponse`]) is not part of the IPC stream, but ships
/// in the same version; so does its response's `sdk_version` / `worker_version` (in the same
/// unreleased version: no handshake covers the one-shot execute, and a response from a binary built
/// without them fails to decode rather than pass for one).
/// 15: no new field, new meanings, all of the SP1 worker's: it refuses at measurement a guest that
/// halts with a non-zero exit code or commits its public values under a digest other than SHA-256,
/// binds a proof's `programId` in the canonical byte order only, and reports cycles (measured,
/// proven and benchmarked) as SP1's gas, which weights precompiles by what they cost to prove, not
/// as its instruction count (`zkop-mix`'s scoring rows excepted). A v14 SP1 worker would measure such
/// guests clean and size a host's jobs in other units, and `~/.zkminer/provers` is searched before
/// the workers shipped beside the miner, so the handshake refuses it.
/// 16: [`WitnessExecutePo2`] gained `sys_rand_draws`, the guest's `sys_rand` calls past its runtime's
/// own, which the miner's witness gate and `zkminer simulate --adversarial` refuse: no proof binds
/// the seed, so a prover picks what the guest draws. The one-shot execute is not part of the IPC
/// stream, but ships with the workers: a v15 binary's response lacks the field and fails to decode
/// rather than pass for one that drew nothing.
/// 17: the macOS beta's additions on top of 16 (W11-ON37: main's line took 14-16 first, so the
/// beta's 12-14 are renumbered here): `BenchmarkEntry.power_state` ([`BenchPowerState`], the beta's
/// 12), still the entry's last field, and the risc0 3.1 seal-selector rule (the beta's 13): the host
/// refuses a risc0 worker whose `HelloAck.sdk_version` is not risc0-zkvm
/// [`RISC0_ZKVM_MAJOR_MINOR`] ([`risc0_sdk_mismatch`]), since a proof verifies only under the
/// selector of the risc0 it was proven with. Bincode is positional: a v16 worker's entry is one
/// field short, and a beta worker of its v14 lacks every 14-16 field, so the handshake refuses both
/// instead of a decoder failing mid-benchmark or mid-job.
/// 18: the two 17s together (the macOS beta merged with max/usability). The macOS beta's 17 is
/// above. max/usability's 17: `Benchmark` gained `po2`, the segment size a risc0 worker proves the
/// suite at: the card's own job size, so its rate describes the jobs it proves (a 12 GB card benchmarked at 20 spills
/// into shared memory and records a rate several times too low). An SP1 worker applies the card's
/// shard-size cap (`SP1_ELEMENT_THRESHOLD_CAP_ENV`) and reports sp1-gpu's own out-of-memory wordings
/// as `ResourceExhausted`. And `WorkerResponse::ProveStage`, appended last: what part of a proof a
/// worker is in, with its counts, from which the host works out how far the proof is (`Progress`
/// still marks the start). A v16 worker would prove the suite at 20, run larger than the dispatcher
/// plans for, and report no stages. Either 17 is a different wire from 18: the beta's lacks
/// `Benchmark.po2` and `ProveStage`, max/usability's lacks `BenchmarkEntry.power_state`.
/// 19: `Prove` gained `measured`, appended last ([`MeasuredRun`]): what this host's measurement of
/// the job found, from which an SP1 worker proves without executing the guest again. A v18 frame is
/// one field short.
/// 20: the RISC Zero Keccak STARK final stage (plan risc0-full §7.2, App. E.1, simplified): `Prove`
/// gained `output` ([`OutputKind`]), appended last, and `ProofResult` gained `succinct`, appended
/// last (the Poseidon2 succinct receipt a Keccak output is re-proven from). New, appended after
/// every earlier variant: the CPU unit's `PqParams` / `PqParamsResult` and `Rewrap` /
/// `RewrapResult`, a CUDA worker's `Grind` / `GrindResult` (the query proof of work on a card), and
/// the unit's `GrindNeeded` / `GrindNonce` with the host during a `Rewrap`. A v19 worker would prove a Groth16 receipt for a Keccak job and return no
/// succinct receipt, so the handshake refuses it.
/// 21: risc0 3.2 (GHSA-2hwm-f3w3-mqh4). The wire is unchanged, but 3.2 changed the recursion control
/// root, the Groth16 verifier parameters (seal selector 0x2f34b762, the 2026-12-01.1 setup) and the
/// Keccak identity stage's control ID and root, so no receipt a risc0 3.1 worker makes verifies under
/// the 3.2 verifiers (and the reverse). A v20 worker under a v21 host would have every fulfil revert
/// after the collateral-locking claim, so the handshake refuses it; [`risc0_sdk_mismatch`] guards the
/// same skew within one protocol version.
/// 22: SP1 witness jobs. [`WitnessProve`] gained `proof_nonce`, appended last: the nonce an SP1 job
/// under the proof-nonce marker executes and is proven with (`with_proof_nonce`), whose word its
/// seal must carry. An SP1 worker now proves a witness `Prove` (it refused every one), and the
/// sandboxed SP1 execute frames ([`Sp1WitnessExecuteRequest`]) ship with it. A v21 worker's
/// `WitnessProve` is one field short, and a v21 SP1 worker refuses the job outright, so the
/// handshake refuses both. The proof's ending is `Prove::output`, as for an inline proof (an SP1
/// worker proves Groth16 and refuses any other).
/// 23: what a confined Linux worker reads. The wire is unchanged. From this version a worker
/// reads, of the directory its binary is in, only what a release ships beside a worker (never
/// the directory, which beside the miner holds the key file), and a library directory that is
/// or holds the miner's own directory entry by entry, wherever `~/.zkminer` leads. The miner's
/// start-up check of its secrets (`PAGE: SECRETS-IN-WORKER-REACH`) counts on exactly those
/// rules, so the handshake must refuse a worker that reads more: a v22 worker may read all of
/// its own directory. As with every version, each worker binary must be from the miner's
/// release.
/// 24: which card a worker is on. `WorkerCommand::Devices` / `WorkerResponse::Devices`, appended
/// last: right after the handshake the miner asks a worker pinned to a card which GPUs its runtime
/// shows it, and refuses one that does not see its slot's card alone ([`GPU_PCI_BUS_ID_ENV`]).
/// `HelloAck` is unchanged, so a v23 worker is still refused by version at its handshake, before it
/// could be asked a command it cannot read.
/// 25: SP1's pre-claim provability check and typed proof failures. `WorkerCommand::Execute` gains
/// `sp1_check` (the check's depth, which the host's gating policy chose) and
/// `WorkerResponse::ExecuteResult` gains `sp1_check` (what it found); [`ErrorKind`] gains
/// `JobUnprovable` and `CardFault`, appended last: an SP1 worker whose server names a failure's
/// cause ([`crate::sp1_check::FAILURE_CAUSE_CAPABILITY`]) reports a guest-deterministic one as
/// `JobUnprovable` and one its server puts on the device as `CardFault`. A v24 host can read none of
/// these, so the handshake refuses it.
/// 26: SP1's check in two phases. `Execute::sp1_check` ([`crate::sp1_check::Sp1CheckRequest`]) now
/// asks only for the measurement's layers, whose memory is small and fixed, and its summary prices
/// the deeper ones (`Sp1CheckSummary::deep`); the precompile check and the full check run only in
/// [`WorkerCommand::Sp1DeepCheck`], appended last and answered with `ExecuteResult`, under a
/// reservation the host sized from that price. A v25 worker runs the precompile layer inside every
/// measurement, beyond what the host now charges one, and cannot read the deep check, so the
/// handshake refuses it.
pub const PROTOCOL_VERSION: u32 = 26;

/// What a risc0 job proof must end in (`WorkerCommand::Prove::output`, protocol 20).
///
/// - `Groth16`: today's route, the Groth16 seal (`risczero.groth16.v1`).
/// - `KeccakStark`: the Poseidon2 succinct receipt only (`ProofResult::succinct`); the CPU unit
///   re-proves it with the Keccak identity stage (`risczero.keccak-stark.v1.r2`). No Groth16 wrap.
/// - `Hybrid`: both: the Groth16 seal from the same succinct receipt, and the succinct receipt
///   (`risczero.groth16+keccak-stark.v1.r2`).
///
/// Other backends ignore it and prove as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum OutputKind {
    #[default]
    Groth16,
    KeccakStark,
    Hybrid,
}

impl OutputKind {
    /// Whether the proof must return its succinct receipt.
    pub fn wants_succinct(self) -> bool {
        matches!(self, OutputKind::KeccakStark | OutputKind::Hybrid)
    }

    /// Whether the proof must end in a Groth16 seal.
    pub fn wants_groth16(self) -> bool {
        matches!(self, OutputKind::Groth16 | OutputKind::Hybrid)
    }
}

/// The bytes the CPU unit and the host agree on before any Keccak stage proof (`PqParamsResult`):
/// SHA-256 over this tag, then the parameters the caller passes (the Keccak identity stage's
/// verifier-parameters digest, control ID, control root and seal length, as each side's linked
/// risc0 computes them). A unit built against another risc0 answers another value and is refused.
pub const PQ_PARAMS_TAG: &[u8] = b"zkminer.pq-params.v1";

/// SHA-256 over [`PQ_PARAMS_TAG`] and `parts` in order, each prefixed with its length (big-endian
/// u32): the `PqParamsResult` value. The unit and the host each call it with what their linked
/// risc0 computes.
pub fn pq_params_digest(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(PQ_PARAMS_TAG);
    for p in parts {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

/// The risc0-zkvm `major.minor` a risc0 worker must report (`HelloAck.sdk_version`, "risc0-zkvm
/// X.Y.Z") for this host: the risc0 whose Groth16 verifier parameters give the host's seal selector.
/// The risc0 worker and the CLI each test that their linked risc0-zkvm has this `major.minor`.
pub const RISC0_ZKVM_MAJOR_MINOR: &str = "3.2";

/// Why a worker's handshake `sdk_version` cannot serve this host's risc0 seals, if it cannot: a
/// "risc0-zkvm X.Y.Z" whose `X.Y` is not [`RISC0_ZKVM_MAJOR_MINOR`]. Other SDK strings (SP1, OpenVM,
/// the test mock) are not risc0 proofs and pass.
pub fn risc0_sdk_mismatch(sdk_version: &str) -> Option<String> {
    let v = sdk_version.strip_prefix("risc0-zkvm ")?;
    let mut parts = v.trim().split('.');
    let major_minor = match (parts.next(), parts.next()) {
        (Some(a), Some(b)) => format!("{a}.{b}"),
        _ => String::new(),
    };
    (major_minor != RISC0_ZKVM_MAJOR_MINOR).then(|| {
        format!(
            "worker proves with {sdk_version}, but this host prefixes risc0-zkvm \
             {RISC0_ZKVM_MAJOR_MINOR}'s Groth16 seal selector: every fulfil would revert. Install the \
             worker built with this zkminer"
        )
    })
}

/// The segment size (po2) a risc0 worker executes or proves a job at when the host names none.
///
/// A guest can tell the size it runs at: every split leaves the pc it suspended at in memory the guest
/// can read (its own kernel, or a copy through the sha ecall). So a measurement at one size says
/// nothing about a proof at another, where one that measured clean could exit, or commit, otherwise.
/// The host therefore measures a job at the size of every card that may prove it, and a card proves it
/// at its own size; neither side leaves the size to the SDK (which picks 21 on a 32 GB card).
pub const RISC0_DEFAULT_JOB_PO2: u8 = 20;

/// The smallest segment size a risc0 job is measured or proven at. Below 16 the executor's segments
/// hold little but their own overhead: at 15 a segment must split 25,000 cycles early to leave room
/// for the longest instruction (a bigint2 ecall), leaving ~11% of it for the guest, and at 14 an
/// instruction over 2,000 cycles past ~14,400 fails the execution outright. A job measured there would
/// size every job far heavier than its other cards prove it, or refuse honest ones.
pub const RISC0_JOB_PO2_MIN: u8 = 16;

/// The largest segment size a risc0 job is measured or proven at: risc0's `DEFAULT_MAX_PO2`. The
/// Groth16 prover refuses a larger segment ("segment po2 exceeds max on ProverOpts") although the
/// executor runs it, so a job measured above it would fail every proof after its claim.
pub const RISC0_JOB_PO2_MAX: u8 = 22;

/// The longest journal an `ExecuteResult` carries. The router refuses a longer one on every fulfil
/// path (`MAX_JOURNAL_BYTES`, `JournalTooLarge`), so a longer journal is reported by its length alone.
pub const EXECUTE_JOURNAL_MAX_BYTES: usize = 32 * 1024;

/// Maximum frame size: 256 MB (accommodates large risc0 composite receipts).
pub const MAX_FRAME_SIZE: u32 = 256 * 1024 * 1024;

// Canonical backend names — workers MUST use these exact strings.
pub const BACKEND_RISC0: &str = "risc0";
pub const BACKEND_SP1: &str = "sp1";
pub const BACKEND_OPENVM: &str = "openvm";

// Benchmark program names. The suite itself is `crate::suite::BENCHMARK_PROGRAMS`.
pub const BENCH_SHA256_CHAIN: &str = "sha256-chain";
pub const BENCH_ECDSA_VERIFY: &str = "ecdsa-verify";
pub const BENCH_BIGINT_MUL: &str = "bigint-mul";
pub const BENCH_MEMORY_MERKLE: &str = "memory-merkle";
pub const BENCH_CHACHA_MIX: &str = "chacha-mix";
/// The discarded proof each card runs before the suite (see `crate::suite::warmup_spec`). Not one
/// of the suite's programs, and never reported.
pub const BENCH_WARMUP: &str = "fibonacci";
/// The program behind zkOP/s: one source file, built for every zkVM, so proofs on any of them do
/// the same work. Mixed arithmetic, bit mixing, multiplication, branching and memory access, with
/// no precompiles.
pub const BENCH_ZKOP_MIX: &str = "zkop-mix";

/// `zkop-mix` input for one scored proof.
pub const ZKOP_MIX_ITERATIONS: u32 = 3202;
/// What [`ZKOP_MIX_ITERATIONS`] costs in SP1 cycles. This is the numerator of zkOP/s on every zkVM.
pub const ZKOP_MIX_SP1_CYCLES: u64 = 50_007_139;
/// Input for the discarded proof before scoring. Small, so a slow card does not pay for a full one.
const ZKOP_MIX_WARMUP_ITERATIONS: u32 = 200;
/// At most this many scored proofs.
const ZKOP_MIX_MAX_RUNS: usize = 3;
/// No further scored proof starts once this much proving time has been spent.
const ZKOP_MIX_BUDGET_SECS: f64 = 60.0;

/// zkOP/s for a `zkop-mix` proof that took `stark_secs`: SP1 cycles of that program per second of
/// STARK proving. One zkOP is one SP1 cycle of it, so the zkVMs share a unit even though their own
/// cycle counts cannot be compared. 0 for a time that is not a measurement.
pub fn zkops_from_stark_secs(stark_secs: f64) -> f64 {
    if stark_secs.is_finite() && stark_secs > 0.0 {
        ZKOP_MIX_SP1_CYCLES as f64 / stark_secs
    } else {
        0.0
    }
}

/// A typical GPU's SP1 zkOP/s over its RISC Zero zkOP/s, across a blend of hardware: the geometric
/// mean of five cards measured in November 2026 (RTX 5090 2.91, RTX 4090 3.35, Arc Pro B70 3.82,
/// RX 9060 XT 4.05, Arc A770 4.63). It puts a RISC Zero measurement in SP1 terms. Provisional: it
/// may be set again from more hardware before the first public release.
pub const ZKOP_SP1_PER_RISC0: f64 = 3.71;

/// A GPU's score: the geometric mean, weighted equally, of its SP1 zkOP/s and its RISC Zero zkOP/s
/// in SP1 terms (`ZKOP_SP1_PER_RISC0` times), over whichever of the two it measured. A card exactly
/// as much slower at RISC Zero as a typical one scores its SP1 figure; one weaker at RISC Zero
/// scores below it, one stronger above. `None` when it measured neither.
pub fn blended_zkops(sp1: Option<f64>, risc0: Option<f64>) -> Option<f64> {
    let parts: Vec<f64> = [sp1, risc0.map(|r| r * ZKOP_SP1_PER_RISC0)]
        .into_iter()
        .flatten()
        .filter(|v| v.is_finite() && *v > 0.0)
        .collect();
    // A single zkVM scores exactly its own figure: `x.powf(1.0)` is `x`.
    (!parts.is_empty()).then(|| parts.iter().product::<f64>().powf(1.0 / parts.len() as f64))
}

/// Runs the scoring measurement, given a closure that proves `zkop-mix` at some iteration count:
/// one discarded warm-up, then up to three scored proofs inside the time budget, reporting the
/// median. Other work on the GPU shows up as slow runs, which a median ignores; a slow card stops
/// after one proof. `None` if any proof failed.
pub fn measure_zkop_mix(
    mut prove: impl FnMut(u32) -> Option<BenchmarkEntry>,
) -> Option<BenchmarkEntry> {
    prove(ZKOP_MIX_WARMUP_ITERATIONS)?;
    let mut runs: Vec<BenchmarkEntry> = Vec::new();
    let mut spent = 0.0;
    while runs.len() < ZKOP_MIX_MAX_RUNS && (runs.is_empty() || spent < ZKOP_MIX_BUDGET_SECS) {
        let run = prove(ZKOP_MIX_ITERATIONS)?;
        spent += run.duration_secs;
        runs.push(run);
    }
    runs.sort_by(|a, b| a.duration_secs.total_cmp(&b.duration_secs));
    let mid = runs.len() / 2;
    let median = if runs.len() % 2 == 1 {
        runs[mid].duration_secs
    } else {
        (runs[mid - 1].duration_secs + runs[mid].duration_secs) / 2.0
    };
    let mut entry = runs.swap_remove(mid);
    entry.duration_secs = median;
    entry.throughput = entry.cycles as f64 / median;
    entry.wrap_secs = None;
    Some(entry)
}

/// Commands sent from host to worker via stdin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WorkerCommand {
    /// Initial handshake. Worker must respond with HelloAck.
    Hello { protocol_version: u32 },
    /// Request worker capabilities.
    Capabilities,
    /// Prove each of `programs`, in order, sending a `BenchmarkProgress` after each and then one
    /// `BenchmarkResult` with a row per program that proved. A program this worker has no guest for
    /// is skipped with a warning.
    Benchmark {
        programs: Vec<BenchmarkProgramSpec>,
        /// The segment size (po2) to prove at: risc0 only, other backends ignore it. `None` =
        /// [`RISC0_DEFAULT_JOB_PO2`]. Within [`RISC0_JOB_PO2_MIN`]..=[`RISC0_JOB_PO2_MAX`].
        #[serde(default)]
        po2: Option<u8>,
    },
    /// Generate a proof for the given ELF and input data.
    Prove {
        request_id: u64,
        elf: Vec<u8>,
        input_data: Vec<u8>,
        /// Segment limit as log2 of rows. None = [`RISC0_DEFAULT_JOB_PO2`].
        /// Only meaningful for risc0; other backends accept but ignore.
        po2: Option<u8>,
        /// The job's on-chain `programId` (32 bytes), if the host knows it. For risc0 this is the
        /// guest image id, so the worker refuses to prove an ELF whose computed image id does not
        /// match (a submitter who serves bytes unrelated to the registered program can otherwise
        /// burn a full Groth16 proof + fulfill gas on a proof the on-chain verifier will reject).
        /// SP1/OpenVM ignore it (for SP1 `programId` is a vkey, not the ELF image). `None` keeps
        /// the pre-existing behaviour (benchmark/calibration paths, mock worker).
        #[serde(default)]
        program_id: Option<[u8; 32]>,
        /// A witness-construction job's input, by path (protocol v14): `None` for every other
        /// proof. When set, `input_data` must be empty: the worker reads `prefix ‖ W` itself, refuses
        /// it on a length or hash mismatch ([`ErrorKind::InputMismatch`]), and proves only if the
        /// execution's journal hashes to `expect_journal_sha256` (else `JournalDiverged`). risc0 and
        /// (protocol 22) SP1; the other workers refuse it. Appended last, as bincode is positional.
        #[serde(default)]
        witness: Option<Box<WitnessProve>>,
        /// What this host's pre-claim measurement of the job found (protocol v19), when it measured
        /// the job with its journal: `None` on every other path (a job recovered after a restart, the
        /// benchmark and calibration paths). An SP1 worker then proves without executing the guest
        /// again: the measurement ran the same ELF on the same input, capped and checked as that
        /// execution would be, and the proof must commit its journal. The other workers ignore it.
        /// Appended last, as bincode is positional.
        #[serde(default)]
        measured: Option<MeasuredRun>,
        /// What the proof must end in (protocol 20): a Groth16 seal, the succinct receipt for the
        /// Keccak STARK stage, or both. risc0 only; the other workers ignore it, except that an SP1
        /// worker refuses a witness proof that asks for anything but Groth16. Appended last.
        #[serde(default)]
        output: OutputKind,
    },
    /// EXECUTE the guest without proving, to measure its true cycle count.
    ///
    /// Every scheduling decision in the miner — deadline feasibility, the look-ahead queue,
    /// the proving timeout — is sized from `expectedCycles` on the job descriptor, which is
    /// SUBMITTER-DECLARED and, on the observed market, always zero (298/298 jobs), leaving a
    /// hardcoded 34e6 fallback that is ~8x too small against a 123s median. Executing is the
    /// only way to learn the real number before committing collateral, and it costs execution
    /// time rather than proving time — orders of magnitude cheaper than the proof it sizes.
    Execute {
        request_id: u64,
        elf: Vec<u8>,
        input_data: Vec<u8>,
        /// The job's on-chain `programId` (32 bytes), if known. Same meaning as on `Prove`: the
        /// risc0 worker refuses to EXECUTE (size) an ELF whose image id does not match, so a
        /// submitter cannot drive the zero-cost pre-claim measurement path with an ELF unrelated
        /// to the program they registered. `None` preserves the prior behaviour.
        #[serde(default)]
        program_id: Option<[u8; 32]>,
        /// The segment size to execute at (risc0; other backends ignore it), which must be the size
        /// the proof will run at. `None` = [`RISC0_DEFAULT_JOB_PO2`].
        #[serde(default)]
        po2: Option<u8>,
        /// SP1 (v25; other backends ignore it): the depth of the pre-claim provability check the
        /// host's gating policy chose for this job. `None`: the standard depth.
        #[serde(default)]
        sp1_check: Option<crate::sp1_check::Sp1CheckRequest>,
    },
    /// Cancel an in-flight proof. Worker should abort and send Cancelled or Error.
    Cancel { request_id: u64 },
    /// Graceful shutdown. Worker should exit after sending no further responses.
    Shutdown,
    /// Run a po2 calibration proof. The worker uses its built-in calibration
    /// program (chacha-mix with small input) at the specified segment limit
    /// and reports segment count + timing.
    CalibrateSegmentLimit { request_id: u64, po2: u8 },
    /// Do the one-time setup a backend needs before its first proof, outside any proof's
    /// watchdog: for SP1, installing the Groth16 circuit artifacts (~8 GB downloaded) and, where
    /// its `sp1-gpu-server` supports it, building the stripped circuit its Groth16 helper reads.
    /// Answered with `WarmupDone`, or `Error`. A backend with nothing to set up answers at once.
    Warmup { request_id: u64 },
    /// Derive the program id the chain binds a proof of `elf` to, without executing it: the risc0
    /// image id (`compute_image_id`, milliseconds), or the SP1 verifying-key hash (`vk.bytes32()`,
    /// SP1's `setup` on the CPU, minutes). For a caller that must know a served ELF IS a job's program
    /// before it trusts a measurement of it: SP1's `Execute` does not check that (see its `program_id`).
    /// Answered with `ProgramIdResult`, or `Error` (`InvalidInput` for an ELF the SDK refuses).
    /// Appended last, so every earlier variant keeps its bincode index.
    ProgramId { request_id: u64, elf: Vec<u8> },
    /// The CPU unit only (protocol 20): the hash of its Keccak identity stage parameters
    /// ([`PQ_PARAMS_TAG`]), answered with `PqParamsResult`. A GPU worker answers `Error`.
    PqParams { request_id: u64 },
    /// The CPU unit only (protocol 20): re-prove `succinct` (a bincode `SuccinctReceipt<ReceiptClaim>`
    /// of the default control root, from a GPU worker's `ProofResult::succinct`) with the Keccak
    /// identity stage, its query proof of work searched from nonce `pow_start`, verify the result
    /// under the Keccak verifier context, and answer `RewrapResult`. A GPU worker refuses it (its
    /// risc0 refuses the `"keccak-256"` suite).
    Rewrap {
        request_id: u64,
        succinct: Vec<u8>,
        pow_start: u64,
    },
    /// A CUDA risc0 worker only (protocol 20): search the Keccak query proof of work on the card —
    /// the smallest nonce at or after `start` (in nonce order, both words below P) whose
    /// `keccak256(0x04 ‖ state ‖ BE64(nonce))` begins with `bits` zero bits, giving up after
    /// `max_nonces` — and answer `GrindResult`. Other workers answer `Error`.
    Grind {
        request_id: u64,
        state: [u8; 32],
        bits: u32,
        start: u64,
        max_nonces: u64,
    },
    /// To the CPU unit during a `Rewrap` (protocol 20): the answer to its `GrindNeeded` of
    /// `request_id` (the `Rewrap`'s): a nonce a card found (the unit checks it), or `None`, when the
    /// unit grinds on its own CPU. Outside a `Rewrap` it is dropped.
    GrindNonce { request_id: u64, nonce: Option<u64> },
    /// Which GPUs the worker's runtime shows it, under the miner's pin (protocol 24): answered with
    /// `WorkerResponse::Devices`. The miner asks a worker pinned to a card
    /// ([`GPU_PCI_BUS_ID_ENV`]) right after its handshake, before anything else is sent, and
    /// refuses one that does not see its slot's card alone. Appended last.
    Devices,
    /// An SP1 measure worker only (protocol 26): execute `elf` on `input_data` again, as `Execute`
    /// does, with the deeper layers of the pre-claim provability check that `request` asks for
    /// (the precompile check, the full check) beside the measurement's, and answer `ExecuteResult`
    /// with what they found (`sp1_check`), or `Error` as `Execute` does (a refusal is a refusal of
    /// the job). The host sends it only for a job its gating policy routes to these layers, after
    /// a clean `Execute`, with a reservation sized from that measurement's prediction
    /// (`Sp1CheckSummary::deep`). Other workers answer `Error`. Appended last.
    Sp1DeepCheck {
        request_id: u64,
        elf: Vec<u8>,
        input_data: Vec<u8>,
        request: crate::sp1_check::Sp1DeepCheckRequest,
    },
}

/// The most of an error message a worker sends, or the miner keeps of one it is sent, in bytes
/// ([`bounded_error_message`]). An honest error says what it has to in far less. A guest can put
/// text of its own in one (a risc0 guest names any syscall it likes, and the executor quotes the
/// name whole, six bytes for each of the guest's), and the frame would carry it whole up to the
/// frame limit, held again at each copy on its way to the log.
pub const MAX_ERROR_MESSAGE_BYTES: usize = 4096;

/// `message` as it is sent and kept: whole when it fits [`MAX_ERROR_MESSAGE_BYTES`], else its start
/// and its end (an error chain's outermost context and its root cause), cut on character
/// boundaries, with how much was left out between them. Formats through a bounded buffer, so a long
/// message is never held whole here.
pub fn bounded_error_message(message: impl std::fmt::Display) -> String {
    cut_error_message(message).0
}

/// [`bounded_error_message`], and whether it had to cut: a message that long holds text no error of
/// a worker's own does (a guest's), so a worker that sorts errors by their text treats it as the
/// guest's, as the cut may have taken the words that say so.
pub fn cut_error_message(message: impl std::fmt::Display) -> (String, bool) {
    use std::fmt::Write as _;
    const MAX: usize = MAX_ERROR_MESSAGE_BYTES;
    // What is kept of each end of a message that is cut, leaving room for the note between.
    const KEEP: usize = (MAX - 64) / 2;
    /// The last `n` bytes of `s` or fewer, from a character boundary.
    fn last(s: &str, n: usize) -> &str {
        let mut from = s.len().saturating_sub(n);
        while !s.is_char_boundary(from) {
            from += 1;
        }
        &s[from..]
    }
    /// The first `KEEP` bytes, and a window of the last `MAX` bytes after them (at most twice
    /// that held): all of a message that fits, and both ends of one that does not.
    #[derive(Default)]
    struct Bounded {
        head: String,
        head_done: bool,
        tail: String,
        total: usize,
    }
    impl std::fmt::Write for Bounded {
        fn write_str(&mut self, mut s: &str) -> std::fmt::Result {
            self.total = self.total.saturating_add(s.len());
            if !self.head_done {
                let mut take = (KEEP - self.head.len()).min(s.len());
                while !s.is_char_boundary(take) {
                    take -= 1;
                }
                self.head.push_str(&s[..take]);
                s = &s[take..];
                self.head_done = !s.is_empty();
            }
            if s.len() >= MAX {
                self.tail.clear();
                self.tail.push_str(last(s, MAX));
            } else {
                self.tail.push_str(s);
                if self.tail.len() > 2 * MAX {
                    let keep = last(&self.tail, MAX).len();
                    self.tail.drain(..self.tail.len() - keep);
                }
            }
            Ok(())
        }
    }
    let mut out = Bounded::default();
    // A `Display` that fails leaves what it wrote.
    let _ = write!(out, "{message}");
    if out.total <= MAX {
        // Nothing was let go of: the window holds all that is not in the head.
        out.head.push_str(&out.tail);
        return (out.head, false);
    }
    let tail = last(&out.tail, KEEP);
    let cut = out.total - out.head.len() - tail.len();
    (format!("{} …[{cut} bytes cut]… {tail}", out.head), true)
}

fn serialize_bounded_message<S: serde::Serializer>(
    message: &str,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if message.len() <= MAX_ERROR_MESSAGE_BYTES {
        serializer.serialize_str(message)
    } else {
        serializer.serialize_str(&bounded_error_message(message))
    }
}

/// Read as a borrowed string where the decoder can lend one (a frame decoded from its bytes), so
/// a long message is cut without being copied whole first.
fn deserialize_bounded_message<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    struct Bounded;
    impl serde::de::Visitor<'_> for Bounded {
        type Value = String;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an error message")
        }
        fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<String, E> {
            Ok(if s.len() <= MAX_ERROR_MESSAGE_BYTES {
                s.to_string()
            } else {
                bounded_error_message(s)
            })
        }
        fn visit_string<E: serde::de::Error>(self, s: String) -> Result<String, E> {
            Ok(if s.len() <= MAX_ERROR_MESSAGE_BYTES {
                s
            } else {
                bounded_error_message(&s)
            })
        }
    }
    deserializer.deserialize_str(Bounded)
}

/// Responses sent from worker to host via stdout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WorkerResponse {
    /// Response to Hello.
    HelloAck {
        protocol_version: u32,
        backend: String,
        /// SDK version string, e.g. "risc0-zkvm 3.0.5"
        sdk_version: String,
        /// Worker binary version from Cargo.toml
        worker_version: String,
    },
    /// Response to Capabilities.
    CapabilitiesReport {
        backend: String,
        version: String,
        supported_benchmarks: Vec<String>,
        gpu_available: bool,
        gpu_name: Option<String>,
    },
    /// Response to Benchmark.
    BenchmarkResult { results: Vec<BenchmarkEntry> },
    /// Progressive benchmark result: sent after each program completes.
    /// Worker sends one of these per program, then a final BenchmarkResult.
    BenchmarkProgress {
        entry: BenchmarkEntry,
        /// 1-based index of this program in the suite.
        program_index: u32,
        /// Total number of programs in the suite.
        total_programs: u32,
    },
    /// Successful proof result.
    ProofResult {
        request_id: u64,
        journal: Vec<u8>,
        seal: Vec<u8>,
        /// Proving duration in seconds (f64 to avoid Duration serialization issues).
        duration_secs: f64,
        cycles: u64,
        /// For a risc0 `Prove` whose `output` wants it (protocol 20): the bincode
        /// `SuccinctReceipt<ReceiptClaim>` the proof went through, verified by the worker. `seal` is
        /// then empty for `OutputKind::KeccakStark`. `None` on every other proof. Appended last.
        #[serde(default)]
        succinct: Option<Vec<u8>>,
    },
    /// Result of an `Execute`: the guest's true cycle count, with no proof produced.
    ExecuteResult {
        request_id: u64,
        /// Total cycles reported by the executor — the same quantity `ProofResult.cycles`
        /// carries, obtained without proving (risc0: each segment padded to its power of two, not
        /// the guest's user cycles).
        cycles: u64,
        /// How long the execution itself took, so the caller can bound future ones.
        duration_secs: f64,
        /// Length in bytes of the guest journal (risc0) / public values (SP1) this
        /// execution produced. The guest commits it deterministically from (ELF, input) — the same
        /// bytes the later proof would carry as `ProofResult.journal` — so the host can pre-screen a
        /// program whose journal alone would OOG-revert fulfillJob and refuse to CLAIM it, instead of
        /// discovering it only after wasting a full proof. `#[serde(default)]` keeps an older worker
        /// (which omits the field) interoperable: it decodes as 0, i.e. "unknown, do not screen".
        #[serde(default)]
        journal_len: u64,
        /// Peak RESIDENT host memory (bytes) this measurement's executor child reached — anon plus the
        /// /dev/shm-mapped guest image. The measure worker is server-less, so this is the execute
        /// phase's footprint IN ISOLATION; the host reserves it PLUS the warm `sp1-gpu-server`'s
        /// resident when deciding whether a claimed job is provable-without-OOM (the prove-time
        /// execute stacks on the resident server). A v6 worker always sets it: the measured peak on
        /// native x86-64 Linux, else 0 ("unknown" — the portable executor has no such child), and the
        /// host treats 0 as do-not-gate. `#[serde(default)]` is only a same-version safety net; it does
        /// NOT give wire back-compat to a v5 worker (bincode is positional) — the `PROTOCOL_VERSION`
        /// bump to 6 rejects a mismatched worker at the handshake instead.
        #[serde(default)]
        peak_host_bytes: u64,
        /// The journal itself (the same bytes as `journal_len` counts), so the host can check the
        /// job's `expectedJournalHash` / `journalFields` binding before claiming. `None` when the
        /// journal is longer than [`EXECUTE_JOURNAL_MAX_BYTES`] (no fulfil could carry it) or the
        /// worker cannot vouch that a proof would commit the same bytes; the host then claims no
        /// journal-bound job on this measurement. `Some(vec![])` is a guest that committed nothing.
        #[serde(default)]
        journal: Option<Vec<u8>>,
        /// How many times the guest read host-supplied nondeterministic input during this execution,
        /// beyond what every guest's runtime reads by itself. A guest that branched on such input may
        /// have run another path, and committed another journal, when its prover ran it, so a
        /// measurement with any is no evidence of the proven run.
        ///
        /// risc0: the guest's `sys_rand` calls (the one syscall not answered from the job's input or
        /// the run itself; the public seed answers it), less the one 4-word draw risc0's guest
        /// runtime makes before `main` for its memory-image entropy. A guest that reads that draw's
        /// bytes cannot be told from one that does not. `None` when the run drew nothing at all: a
        /// guest without risc0's runtime, or a count that does not work in this build.
        /// SP1: always `Some(0)`: its guests' `sys_rand` is an in-guest PRNG with a fixed seed, and
        /// its executor answers every syscall from the input (hints), the run, or a deterministic hook.
        /// `None` from any other worker: not counted.
        #[serde(default)]
        host_entropy_reads: Option<u64>,
        /// The cycles the guest itself executed: no paging, no padding, so the same at every segment
        /// size unless the guest steers on the size. `None` from a worker that has no such figure.
        #[serde(default)]
        user_cycles: Option<u64>,
        /// The part of `cycles` that is keccak proof charges. `None` as for `user_cycles`.
        #[serde(default)]
        keccak_cycles: Option<u64>,
        /// SP1 (v25): what the measurement's provability check found beside its verdict: whether
        /// the full check ran, the shape plan at each checked tier, its cost. `None` from another
        /// backend's worker.
        #[serde(default)]
        sp1_check: Option<crate::sp1_check::Sp1CheckSummary>,
    },
    /// Progress update during proving.
    Progress {
        request_id: u64,
        /// Fraction complete (0.0 to 1.0).
        fraction: f64,
        elapsed_secs: f64,
        /// (completed_segments, total_segments) if known.
        segments: Option<(u32, u32)>,
    },
    /// Acknowledgement of a Cancel command.
    Cancelled { request_id: u64 },
    /// Error during proving or other operation.
    Error {
        request_id: u64,
        kind: ErrorKind,
        /// At most [`MAX_ERROR_MESSAGE_BYTES`] of it is written and read
        /// ([`bounded_error_message`]), whatever was put in.
        #[serde(
            serialize_with = "serialize_bounded_message",
            deserialize_with = "deserialize_bounded_message"
        )]
        message: String,
    },
    /// Result of a CalibrateSegmentLimit run.
    CalibrationResult {
        request_id: u64,
        po2: u8,
        segment_count: u32,
        total_cycles: u64,
        prove_duration_secs: f64,
    },
    /// Response to Warmup.
    WarmupDone {
        request_id: u64,
        /// What was done, for the log.
        summary: String,
        /// Whether this worker's Groth16 runs in a helper process outside the worker's own
        /// (`sp1-gpu-server --sp1-groth16-cpu-helper`), whose memory a peak read from the live
        /// processes alone would miss once it has exited.
        groth16_helper: bool,
    },
    /// Response to `ProgramId`.
    ProgramIdResult {
        request_id: u64,
        /// risc0: the image id (`Digest::as_bytes`, the order the deployed adapter verifies against).
        /// SP1: the verifying-key hash as `vk.bytes32()` writes it, the big-endian order the
        /// on-chain verifier reads `programId` in. A caller compares it in that order only, as the
        /// SP1 worker's prove-path gate does.
        program_id: [u8; 32],
        /// How long the derivation took.
        duration_secs: f64,
    },
    /// What a `Warmup` is doing now, sent before each long step: a first run can spend many minutes
    /// downloading or compiling. Any number of these come before its `WarmupDone` or `Error`.
    /// Appended last, so every earlier variant keeps its bincode index.
    SetupProgress {
        request_id: u64,
        /// The step, for the operator, e.g. "Downloading the Groth16 circuit (first run)".
        status: String,
        /// Bytes of a download or an unpack done so far, for a step that has them.
        done_bytes: Option<u64>,
        /// What `done_bytes` is heading for, where it is known.
        total_bytes: Option<u64>,
    },
    /// Answer to a witness `Prove` ([`WitnessProve`]) whose execution did not reproduce the bundle:
    /// it did not halt with exit code 0, or its journal does not hash to `expect_journal_sha256`.
    /// Nothing was proven. Typed so the host never classifies a divergence from text: it re-runs the
    /// binding and the claim-gate limits on this journal and either re-dispatches a new bundle
    /// version, hands the job back, or releases it (plan §15.3). Appended last (v14), so every
    /// earlier variant keeps its bincode index.
    JournalDiverged {
        request_id: u64,
        /// The journal this execution committed: empty when it is longer than
        /// [`EXECUTE_JOURNAL_MAX_BYTES`] (no fulfil could carry it) or the guest committed none.
        journal: Vec<u8>,
        /// Its length in bytes, whether or not `journal` carries it.
        journal_len: u32,
        /// `sha256(journal)` over the full journal (of no bytes when there was none).
        journal_sha256: [u8; 32],
        /// How the guest ended: one of the `GUEST_EXIT_*` constants.
        exit_kind: u8,
        /// The guest's exit code for [`GUEST_EXIT_HALTED`] and [`GUEST_EXIT_PAUSED`], else 0.
        exit_code: u32,
        /// Sized cycles, in the unit of `ExecuteResult.cycles` (every segment padded to its power
        /// of two, plus each keccak request).
        cycles: u64,
    },
    /// What part of a proof the worker is in, sent as it moves (protocol 16). Raw facts, not a
    /// fraction: the host weighs each stage by what it knows of the job and the card (the job's
    /// measured cycles over the card's benchmarked STARK rate, the card's measured wrap time).
    /// Appended last (v17), after `JournalDiverged`, so every earlier variant keeps its bincode
    /// index.
    ProveStage {
        request_id: u64,
        report: StageReport,
    },
    /// Answer to `PqParams` (protocol 20): SHA-256 over [`PQ_PARAMS_TAG`] and the unit's Keccak
    /// identity stage parameters. Appended last.
    PqParamsResult {
        request_id: u64,
        pq_params: [u8; 32],
    },
    /// Answer to `Rewrap` (protocol 20): the bincode Keccak identity stage receipt
    /// (`SuccinctReceipt<ReceiptClaim>`, hash function `"keccak-256"`), which the unit verified
    /// under the Keccak verifier context. The host deserializes and verifies it again; it never
    /// trusts the unit's word. Appended last.
    RewrapResult {
        request_id: u64,
        stark_receipt: Vec<u8>,
        /// The stage's wall-clock seconds, the grind included.
        stage_secs: f64,
        /// Seconds of that spent searching the 32-bit query proof of work.
        grind_secs: f64,
        /// Whether a card's nonce (`GrindNonce`) was used, rather than the unit's CPU grinder.
        grind_on_gpu: bool,
    },
    /// Answer to `Grind` (protocol 20): the nonce found, or `None` after `max_nonces`, with the
    /// nonces searched and the search's seconds.
    GrindResult {
        request_id: u64,
        nonce: Option<u64>,
        attempts: u64,
        secs: f64,
    },
    /// From the CPU unit during a `Rewrap` (protocol 20): its query proof of work to search, which
    /// the host may hand to a card (`Grind`) and answer with `GrindNonce`.
    GrindNeeded {
        request_id: u64,
        state: [u8; 32],
        bits: u32,
        start: u64,
    },
    /// Answer to `Devices` (protocol 24): the PCI address of each GPU the worker's runtime shows
    /// it with the miner's pin applied (`zkminer_prover_protocol::gpu_devices`), in the runtime's
    /// spelling; for an SP1 worker, of the card its server will open. `Ok` and empty for a worker
    /// that drives no GPU, or whose pin names no card. `Err` with why where the runtime could not
    /// be asked, or does not put its devices on PCI (an Apple GPU): no answer, which the miner
    /// lets through. Appended last.
    Devices { seen: Result<Vec<String>, String> },
}

impl WorkerResponse {
    /// The variant's name.
    pub fn variant_name(&self) -> &'static str {
        match self {
            Self::HelloAck { .. } => "HelloAck",
            Self::CapabilitiesReport { .. } => "CapabilitiesReport",
            Self::BenchmarkResult { .. } => "BenchmarkResult",
            Self::BenchmarkProgress { .. } => "BenchmarkProgress",
            Self::ProofResult { .. } => "ProofResult",
            Self::ExecuteResult { .. } => "ExecuteResult",
            Self::Progress { .. } => "Progress",
            Self::Cancelled { .. } => "Cancelled",
            Self::Error { .. } => "Error",
            Self::CalibrationResult { .. } => "CalibrationResult",
            Self::WarmupDone { .. } => "WarmupDone",
            Self::ProgramIdResult { .. } => "ProgramIdResult",
            Self::SetupProgress { .. } => "SetupProgress",
            Self::JournalDiverged { .. } => "JournalDiverged",
            Self::ProveStage { .. } => "ProveStage",
            Self::PqParamsResult { .. } => "PqParamsResult",
            Self::RewrapResult { .. } => "RewrapResult",
            Self::GrindResult { .. } => "GrindResult",
            Self::GrindNeeded { .. } => "GrindNeeded",
            Self::Devices { .. } => "Devices",
        }
    }

    /// What a log line or an error says of a frame the miner did not expect: the variant's name
    /// and its encoded size, e.g. `RewrapResult (67108901 bytes)`. Never the frame itself
    /// (`{:?}`): every field is the worker's own word, a worker that ran a guest may be the
    /// guest's, and one frame may be [`MAX_FRAME_SIZE`], which `{:?}` writes out five times over.
    pub fn describe(&self) -> String {
        match bincode::serialized_size(self) {
            Ok(bytes) => format!("{} ({bytes} bytes)", self.variant_name()),
            Err(_) => self.variant_name().to_string(),
        }
    }
}

/// A stage of a proof, in the order a proof goes through them (`WorkerResponse::ProveStage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ProveStage {
    /// SP1: starting the server's proof (the proving key for a new program, the first shards).
    Setup,
    /// risc0: executing the guest before proving it.
    Execute,
    /// The STARK: risc0 segments, SP1 core shards. Counted.
    Prove,
    /// After the STARK: risc0's lift/join and keccak proofs then the Groth16 wrap; SP1's shrink and
    /// Groth16 wrap. Reports nothing until it ends.
    Finish,
}

/// Where a proof is (`WorkerResponse::ProveStage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageReport {
    pub stage: ProveStage,
    /// Units of the stage done (segments, shards); 0 for a stage that is not counted.
    pub done: u32,
    /// Units the stage has so far; 0 for a stage that is not counted.
    pub total: u32,
    /// Whether `total` is final. SP1 learns its shard count only once execution ends.
    pub total_final: bool,
}

/// What a proof's progress callback receives from the dispatcher: that an attempt started on a
/// card, and each stage report after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProveEvent {
    /// An attempt started. A retry sends this again: its progress starts over.
    Started,
    /// The attempt's worker reported where it is.
    Stage(StageReport),
}

/// What a pre-claim measurement found for a job's ELF and input (`WorkerCommand::Prove::measured`,
/// protocol v19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasuredRun {
    /// The public values the guest committed: the journal its proof must carry.
    pub journal: Vec<u8>,
    /// Its cycle count, the quantity `ProofResult.cycles` reports.
    pub cycles: u64,
}

/// The input of a witness-construction job's proof (`WorkerCommand::Prove::witness`, protocol v14).
///
/// The prove workers are trusted processes of the miner's own uid, so the input travels as a path:
/// host RAM is not charged for a copy in the frame, and the worker hashes what it actually reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessProve {
    /// `W` in the retention store (`w.bin` of the bundle). The worker opens it once and reads it
    /// through that one descriptor.
    pub input_path: String,
    /// The guest input's prefix, prepended to `W`: `abi.encode(jobId, prover)` (64 bytes) for a
    /// job with the journal-prefix marker, else empty. Any other length is refused.
    pub prefix: Vec<u8>,
    /// `sha256(prefix ‖ W)`, from the bundle.
    pub input_sha256: [u8; 32],
    /// `|W|`, from the bundle.
    pub w_len: u64,
    /// `sha256` of the journal the bundle recorded at this po2: the proof runs only if the execution
    /// commits exactly it.
    pub expect_journal_sha256: [u8; 32],
    /// Names the directory the execution's segments are written to: an absolute path below the
    /// miner's segment directory (an operator-configured, non-tmpfs filesystem). The worker writes
    /// them to a directory of that name (the path's last component) inside its own segment directory
    /// there, the only place its confinement lets it write segments; created if missing, and
    /// everything in it is deleted before the execution and after the proof. risc0 only: SP1 writes
    /// no segments (its worker ignores it).
    pub segment_dir: String,
    /// The proof nonce of an SP1 job under the proof-nonce marker (protocol 22):
    /// `getProofNonce(jobId, prover).limbs`, which the execution and the proof carry
    /// (`with_proof_nonce`), so the seal's nonce word is the one the router checks. Set only with an
    /// empty `prefix` (the two markers never bind one job); `None` for every other job, for which
    /// the SP1 default (zero) applies. A risc0 worker refuses a witness proof that sets it.
    /// Appended last, as bincode is positional.
    #[serde(default)]
    pub proof_nonce: Option<[u32; 4]>,
    /// The cap the job was simulated under, in SP1 proving-cost units: its `maxGuestCycles`, which
    /// the sandboxed execute was given ([`Sp1WitnessExecuteRequest::max_cycles`]). An SP1 worker's
    /// execution before the proof stops where that one did ([`sp1_witness_instruction_cap`]) and
    /// judges the cost against it, never under its own `ZKMINER_SP1_EXECUTE_MAX_CYCLES`: the proof
    /// accepts exactly what the simulation accepted. Required for an SP1 witness proof; `None` for a
    /// risc0 one (its worker ignores it). Part of protocol 22, after `proof_nonce`.
    #[serde(default)]
    pub max_cycles: Option<u64>,
}

/// The instruction cap an SP1 witness execution stops at, for a cap of `max_cycles` in proving-cost
/// units: the sandboxed simulation's and the prove worker's re-execution's, one function so the two
/// never differ. SP1 counts its own `max_cycles` in instructions, and gas is at least ~0.89 of the
/// instruction count on code without precompiles (more with them), so an execution within the cost
/// cap never reaches twice it in instructions: the executor stops a runaway guest there, and the cost
/// cap itself is judged on the report.
pub const fn sp1_witness_instruction_cap(max_cycles: u64) -> u64 {
    max_cycles.saturating_mul(2)
}

/// `JournalDiverged.exit_kind` / [`WitnessExecutePo2`]`.exit_kind`: how a risc0 guest ended
/// (`risc0_zkvm::ExitCode`). Only `Halted(0)` is provable for a job.
pub const GUEST_EXIT_HALTED: u8 = 0;
/// `ExitCode::Paused(code)`.
pub const GUEST_EXIT_PAUSED: u8 = 1;
/// `ExitCode::SystemSplit`.
pub const GUEST_EXIT_SYSTEM_SPLIT: u8 = 2;
/// `ExitCode::SessionLimit`.
pub const GUEST_EXIT_SESSION_LIMIT: u8 = 3;
/// An `ExitCode` this protocol version does not know (risc0's enum is `#[non_exhaustive]`).
pub const GUEST_EXIT_UNKNOWN: u8 = 255;

/// The argument that runs the risc0 CPU worker as a one-shot sandboxed witness execute (plan §10.1):
/// it restricts itself before anything else, reads one [`WitnessExecuteRequest`] frame from fd 0 and
/// `W` from fd 3, writes one [`WitnessExecuteResponse`] frame to fd 1, logs to fd 2, and exits with
/// 0 or a [`WitnessExecuteFailure`] code.
pub const WITNESS_EXECUTE_ARG: &str = "--witness-execute";

/// The fd a witness execute reads `W` from: a read-only regular file or a write-sealed memfd.
pub const WITNESS_EXECUTE_W_FD: i32 = 3;

/// The most threads the pre-claim provability check of an SP1 witness execute runs on (its replays
/// and its rayon pool each): the sandbox's thread bound leaves room for twice this beside the
/// execution's own (`ExecFlavour::pids_max`, the Windows execute role's `max_threads`).
pub const WITNESS_SP1_CHECK_THREADS_MAX: usize = 8;

/// After [`WITNESS_EXECUTE_ARG`]: answer one [`WitnessExecuteBuild`] frame on fd 1 and exit 0, under
/// the same self-restriction, reading no request, no `W` and running no guest. The miner asks before
/// any requester's guest runs in that binary: a witness bundle records this as the build its
/// journals came from, never what a process that ran a guest says of itself.
pub const WITNESS_EXECUTE_BUILD_ARG: &str = "--build";

/// Windows: the channels of a witness execute are inherited handles, not fixed fds (as for the
/// builder runner's `--handles`). After [`WITNESS_EXECUTE_ARG`] (and [`WITNESS_EXECUTE_BUILD_ARG`],
/// when given), this flag and one comma-separated list of decimal handle values:
/// `REQUEST,RESPONSE,W` for an execute (fds 0, 1 and [`WITNESS_EXECUTE_W_FD`] on Linux), `RESPONSE`
/// alone for the build handshake. Logs go to the standard error handle; standard input and output
/// are none.
pub const WITNESS_EXECUTE_HANDLES_ARG: &str = "--handles";

/// The execute worker's build, as [`WitnessExecuteResponse`] and the binary's `HelloAck` name it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessExecuteBuild {
    pub sdk_version: String,
    pub worker_version: String,
}

/// What a sandboxed witness execute runs: the guest on `prefix ‖ W` at each po2, with the given seed.
///
/// One length-prefixed bincode frame on fd 0 (see [`crate::codec`]). `W` itself is not in the frame:
/// it is read from fd [`WITNESS_EXECUTE_W_FD`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessExecuteRequest {
    /// The guest ELF.
    pub elf: Vec<u8>,
    /// Prepended to `W`: 0 or 64 bytes (see [`WitnessProve::prefix`]).
    pub prefix: Vec<u8>,
    /// `|W|`: fd 3's size must be exactly this.
    pub w_len: u64,
    /// `sha256(prefix ‖ W)`: the worker refuses any other input ([`WitnessExecuteFailure::InputMismatch`]).
    pub input_sha256: [u8; 32],
    /// The guest's `sys_rand` seed: the public rule's, as the miner derives it
    /// (`crate::sys_rand::risc0_seed`), or another that a host-dependence check runs the guest
    /// under. The worker derives no seed in this mode.
    pub sys_rand_seed: [u8; 32],
    /// The segment sizes to execute at, in order, each within
    /// [`RISC0_JOB_PO2_MIN`]..=[`RISC0_JOB_PO2_MAX`], without repeats.
    pub po2s: Vec<u8>,
    /// The keccak po2 (`RISC0_KECCAK_PO2`, 14..=18), which a guest can observe. The worker sets the
    /// variable from this field before it starts any thread; the launcher passes no environment.
    pub keccak_po2: u8,
    /// A cap in sized cycles (segments padded to their power of two plus keccak requests) per po2;
    /// `None` = no cap beyond the launcher's timeout and the cgroup's limits.
    pub max_cycles: Option<u64>,
}

/// One po2 of a [`WitnessExecuteResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessExecutePo2 {
    pub po2: u8,
    /// Sized cycles, in the unit of `ExecuteResult.cycles`.
    pub cycles: u64,
    /// The journal: empty when it is longer than [`EXECUTE_JOURNAL_MAX_BYTES`] or there is none.
    pub journal: Vec<u8>,
    pub journal_len: u32,
    /// `sha256` of the full journal (of no bytes when there is none).
    pub journal_sha256: [u8; 32],
    /// One of the `GUEST_EXIT_*` constants.
    pub exit_kind: u8,
    /// The code of `Halted` / `Paused`, else 0.
    pub exit_code: u32,
    /// What the execution's segments serialize to (`bincode`, as risc0 writes them to a
    /// `segment_path`): the disk a proof at this po2 needs.
    pub segment_bytes: u64,
    /// The worker's peak resident set (`getrusage` `ru_maxrss`) after this po2 ran: a high-water mark
    /// of the whole process, so it never decreases across the po2s of one response.
    pub peak_host_bytes: u64,
    /// The guest's `sys_rand` calls at this po2 past the one its runtime makes before `main` (four
    /// words of memory-image entropy): `Some(0)` for a guest that drew nothing of its own, `None`
    /// when no call was seen at all (a guest without risc0's runtime, or a fork whose handler stopped
    /// logging the call the worker counts). The proof binds no seed, so whatever a guest draws a
    /// prover may choose; the miner skips a job whose guest draws (`GuestUsesSysRand`). A count of
    /// calls, not a proof of independence: a guest can read its runtime's own draw from memory.
    pub sys_rand_draws: Option<u64>,
}

/// The answer to a [`WitnessExecuteRequest`]: one frame on fd 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessExecuteResponse {
    /// The ELF's image id (`Digest::as_bytes`), as the seed and the bundle must name it.
    pub image_id: [u8; 32],
    /// One per requested po2, in the request's order. Execution stops after the first po2 whose
    /// guest did not halt with code 0 (no later po2 can make the job claimable), so that result is
    /// then the last one and there are fewer results than po2s.
    pub results: Vec<WitnessExecutePo2>,
    /// The executor's build, as the binary's `Hello` names it to a pool (`WorkerResponse::Hello`):
    /// a witness bundle records the build of every executor its journals came from (plan §15.1).
    pub sdk_version: String,
    pub worker_version: String,
}

/// What a sandboxed SP1 witness execute runs: the guest once, on `prefix ‖ W` (the journal-prefix
/// marker) or on `W` with the job's proof nonce (the proof-nonce marker), as one stdin element.
///
/// The SP1 worker's `--witness-execute` mode reads it on fd 0 (Windows: the request handle), with
/// the same channels, build handshake and [`WitnessExecuteFailure`] exit codes as the risc0 CPU
/// worker's ([`WITNESS_EXECUTE_ARG`]); `W` is read from fd [`WITNESS_EXECUTE_W_FD`]. A frame of its
/// own, not a [`WitnessExecuteRequest`]: SP1 has no segment size, keccak po2 or `sys_rand` seed, and
/// a risc0 worker handed this frame fails to decode it rather than run it as something else. Like
/// the risc0 frames it is not part of the IPC stream, and ships with the workers (protocol 22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sp1WitnessExecuteRequest {
    /// The guest ELF.
    pub elf: Vec<u8>,
    /// Prepended to `W`: 0 or 64 bytes (see [`WitnessProve::prefix`]). Empty when `proof_nonce` is
    /// set: the two markers bind the job in different ways, never both.
    pub prefix: Vec<u8>,
    /// `|W|`: fd 3's size must be exactly this.
    pub w_len: u64,
    /// `sha256(prefix ‖ W)`: the worker refuses any other input ([`WitnessExecuteFailure::InputMismatch`]).
    pub input_sha256: [u8; 32],
    /// The proof nonce the job is proven with under the proof-nonce marker
    /// (`getProofNonce(jobId, job.prover)` as SP1's four words), which the execution carries as a
    /// proof does; `None`: SP1's default (zero), for a job without that marker.
    pub proof_nonce: Option<[u32; 4]>,
    /// A cap in SP1 proving-cost units (SP1's gas, as the measure path and every SP1 cycle figure
    /// count; [`Sp1WitnessExecuteResponse::cycles`]); `None` = no cap beyond the launcher's timeout
    /// and the sandbox's limits.
    pub max_cycles: Option<u64>,
    /// SP1's guest-memory limit (`SP1CoreOpts::memory_limit`, what SP1 reads from `MEMORY_LIMIT`)
    /// the execution runs under: at most the SP1 prove workers' (the dispatcher's
    /// `sp1_prove_worker_memory_limit`), lowered so the sandbox holds it beside the trace ring;
    /// their execution before a witness proof runs under their own, so every guest the simulation
    /// accepts, that execution accepts too. Never 0.
    pub memory_limit: u64,
}

/// The answer to an [`Sp1WitnessExecuteRequest`]: one frame on fd 1 (Windows: the response handle).
/// A guest that halted with a non-zero exit code is answered (with its code), as a risc0 guest
/// that did not halt with 0 is; one whose public values are committed under another digest than
/// SHA-256 (which the on-chain verifier refuses) is [`WitnessExecuteFailure::Unprovable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sp1WitnessExecuteResponse {
    /// The public values (the job's journal): empty when longer than [`EXECUTE_JOURNAL_MAX_BYTES`].
    pub public_values: Vec<u8>,
    pub public_values_len: u32,
    /// `sha256` of the full public values.
    pub public_values_sha256: [u8; 32],
    /// The guest's exit code: only 0 is provable.
    pub exit_code: u64,
    /// What the execution costs to prove: SP1's gas (the measure path's `sp1_proving_cost`), or its
    /// instruction count where no gas was computed.
    pub cycles: u64,
    /// The worker's peak resident set (Windows: peak working set) after the execution, in bytes.
    /// SP1's portable executor runs the guest in the worker, so this is the execution's footprint.
    pub peak_host_bytes: u64,
    /// The executor's build, as the binary's `Hello` and its build handshake name it.
    pub sdk_version: String,
    pub worker_version: String,
}

/// How a sandboxed witness execute failed, as its exit code: never parsed from text (its stderr can
/// carry guest-controlled bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessExecuteFailure {
    /// The request frame or one of its fields is malformed, or fd 3 is not a read-only file.
    BadRequest,
    /// `W`'s length or `sha256(prefix ‖ W)` differs from the request.
    InputMismatch,
    /// risc0 (or, for an [`Sp1WitnessExecuteRequest`], SP1) refused the ELF.
    InvalidElf,
    /// The execution failed: a guest panic or trap, an execution the pinned risc0 refuses because no
    /// proof of it could verify, or a keccak request that does not match its input. SP1: the
    /// executor stopped with an error.
    GuestFault,
    /// The guest halted with code 0, but no proof of the run can verify: no output, or an
    /// assumption other than its keccak root. SP1: its public values are committed under a digest
    /// other than SHA-256.
    Unprovable,
    /// [`Self::Unprovable`] for a known cause: an assumption under the control root of an older
    /// risc0-circuit-recursion (4.0 or 4.1), which a guest built with risc0-zkvm older than 3.2 names
    /// for two or more keccak batches and the 3.2 prover cannot resolve. Its requester rebuilds the
    /// guest with 3.2.0.
    OldRisc0Guest,
    /// `max_cycles` was exceeded.
    CycleLimit,
    /// The sandbox could not be applied; nothing was read.
    Sandbox,
    /// The executor panicked (a malformed or hostile ELF, as on the measure path).
    Panicked,
    /// Anything else: writing the response, an allocation the cgroup refused.
    Internal,
    /// This binary has no witness execute mode.
    Unsupported,
}

impl WitnessExecuteFailure {
    const ALL: [WitnessExecuteFailure; 11] = [
        Self::BadRequest,
        Self::InputMismatch,
        Self::InvalidElf,
        Self::GuestFault,
        Self::Unprovable,
        Self::OldRisc0Guest,
        Self::CycleLimit,
        Self::Sandbox,
        Self::Panicked,
        Self::Internal,
        Self::Unsupported,
    ];

    /// The process exit code: 80..=90, clear of 1 (a generic failure), 2 (usage), 101 (an uncaught
    /// Rust panic), 126/127 (exec failures) and [`WORKER_EXIT_SERVER_LOST`].
    pub const fn code(self) -> i32 {
        match self {
            Self::BadRequest => 80,
            Self::InputMismatch => 81,
            Self::InvalidElf => 82,
            Self::GuestFault => 83,
            Self::Unprovable => 84,
            Self::CycleLimit => 85,
            Self::Sandbox => 86,
            Self::Panicked => 87,
            Self::Internal => 88,
            Self::Unsupported => 89,
            Self::OldRisc0Guest => 90,
        }
    }

    /// What the failure means, in the host's words: a requester reads it in simulate's report and an
    /// operator in the miner's log, never the worker's stderr (which a guest can write to).
    pub const fn describe(self) -> &'static str {
        match self {
            Self::BadRequest => "the request or W's descriptor is malformed",
            Self::InputMismatch => "W's length or sha256(prefix ‖ W) is not the request's",
            Self::InvalidElf => "the zkVM (risc0 or SP1) refused the ELF",
            Self::GuestFault => {
                "the execution failed: a guest panic or trap, an execution no proof of which could \
                 verify, or a keccak request that does not match its input"
            }
            Self::Unprovable => {
                "the guest halted with code 0, but no proof of the run can verify: it has no output, \
                 or assumes a claim no proof here resolves"
            }
            Self::OldRisc0Guest => {
                "the guest was built with risc0-zkvm older than 3.2: it assumes a claim under an \
                 older risc0-circuit-recursion's control root (4.0's or 4.1's: what a 3.0 or 3.1 \
                 guest's keccak batcher names for two or more batches), which this risc0-zkvm 3.2 \
                 prover cannot resolve, so no proof of it can verify. Rebuild the guest with \
                 risc0-zkvm 3.2.0 (its image id changes)"
            }
            Self::CycleLimit => "the execution went over its cycle cap",
            Self::Sandbox => "the execute worker could not apply its sandbox",
            Self::Panicked => "the executor panicked (a malformed or hostile ELF)",
            Self::Internal => "the execute worker failed internally",
            Self::Unsupported => "this worker binary has no witness execute mode",
        }
    }

    /// The failure an exit code stands for, if it is one.
    pub fn from_code(code: i32) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.code() == code)
    }
}

/// What a worker's one-time setup is doing (`WorkerResponse::SetupProgress`), for display.
#[derive(Debug, Clone, PartialEq)]
pub struct SetupStep {
    pub status: String,
    pub done_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
}

impl SetupStep {
    /// How far through the step, 0 to 1, where both byte counts are known.
    pub fn fraction(&self) -> Option<f64> {
        let total = self.total_bytes.filter(|&t| t > 0)?;
        Some((self.done_bytes? as f64 / total as f64).clamp(0.0, 1.0))
    }

    /// The bytes so far, "2.6 of 6.2 GB" or "2.6 GB so far", for a step that counts them.
    pub fn amount(&self) -> Option<String> {
        let done = self.done_bytes? as f64 / 1e9;
        Some(match self.total_bytes.filter(|&t| t > 0) {
            Some(total) => format!("{done:.1} of {:.1} GB", total as f64 / 1e9),
            None => format!("{done:.1} GB so far"),
        })
    }

    /// One line: the step, then its bytes and how far through.
    pub fn describe(&self) -> String {
        match (self.amount(), self.fraction()) {
            (Some(amount), Some(f)) => format!("{}: {amount} ({:.0}%)", self.status, f * 100.0),
            (Some(amount), None) => format!("{}: {amount}", self.status),
            _ => self.status.clone(),
        }
    }
}

/// Classification of worker errors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ErrorKind {
    /// Proof generation failed (e.g. guest panicked).
    ProofFailed,
    /// Invalid input data or ELF.
    InvalidInput,
    /// The served ELF's verifying key / image id cannot match the job's on-chain `programId`, so NO
    /// job for this program can ever produce an accepted proof. Distinct from `InvalidInput` (which is
    /// per-job) because it is PERMANENT per program: the host negative-caches the program on it so it
    /// stops claiming every future job the program submits, capping the loss to the one claim wave
    /// already in flight when its first prove faults instead of one release penalty per job. SP1 cannot
    /// check this before claiming (deriving the vkey needs the
    /// minutes-long `setup`), so it is only proven on the prove path and reported with this kind.
    ProgramMismatch,
    /// Ran out of memory or other system resources.
    ResourceExhausted,
    /// Protocol violation (unexpected message, version mismatch).
    ProtocolError,
    /// Catch-all for internal errors.
    Internal,
    /// A witness `Prove`'s input, read in full, does not have the bundle's length or
    /// `sha256(prefix ‖ W)`: the retained `W` is corrupt (plan §15.2), not the job or the worker. An
    /// input the worker could not open or read is `Internal` instead (the store may be unavailable).
    /// Appended last (v14).
    InputMismatch,
    /// SP1 (v25): the server's typed cause says the proof failed for a reason that is a function of
    /// (program, input) alone (`job/*`: the completeness, memory-boundary or splice check over the
    /// executor's own data, or a shard self-check over CPU-generated traces), so every card fails
    /// it alike. The host releases after this one attempt, marks the submitter, blocks the tuple,
    /// and holds nothing against the card. Only the worker's typed mapping makes it
    /// (`sp1_check::error_kind_for`), never text.
    JobUnprovable,
    /// SP1 (v25): the server's typed cause puts the failure on the device (`hardware/*`). Not yet a
    /// verdict on the card: a guest can reach a fault that only one vendor's device code has, which
    /// fails the same way every time. The host proves the job again on the same card; only a
    /// failure that does not repeat, or a known-good proof that then fails there, counts against
    /// the card. Only the worker's typed mapping makes it, never text.
    CardFault,
}
/// The exit code of a worker whose proving server is gone, or whose connection to it is unusable.
///
/// The SP1 SDK keeps one connection to the `sp1-gpu-server` it starts and never reconnects, so a
/// worker that loses it can prove nothing more, and it exits for the dispatcher to replace it. Its
/// server may have been killed by the host running out of memory, which the worker cannot tell, so
/// the dispatcher reads this code as it reads a worker's own SIGKILL (see
/// `WorkerHandle::died_of_host_oom`). 75 is `EX_TEMPFAIL`: another worker may well succeed.
pub const WORKER_EXIT_SERVER_LOST: i32 = 75;

/// The exit code of a worker that found, after its handshake, that it cannot run its backend on this
/// host: an SP1 worker whose executor could not run its own small guest once confined (it cannot
/// share memory with its runner process there, say). It answers nothing and exits; the dispatcher
/// then declines the slot as it does a worker that declines its handshake (`WORKER_DECLINED`) and
/// reports [`WorkerDeclined`]. An exit code, not a message, because no guest's text can produce it.
/// A worker that declines the handshake itself exits with it too, after its answer (the answer is
/// what the dispatcher acts on there), so that no decline exits as a clean shutdown's 0.
/// A guest that took its worker over can produce the exit code, though, so the dispatcher believes
/// it only from a worker it has sent no guest: the check runs on a command of the miner's own (an
/// SP1 measure worker's set-up, a benchmark). 78 is `EX_CONFIG`.
pub const WORKER_EXIT_DECLINED: i32 = 78;

/// A worker's slot is declined: it exited [`WORKER_EXIT_DECLINED`] before any guest was sent to it
/// (its backend cannot run on this host), and the slot is out of use until a fresh worker is tried
/// after a backoff. Nothing about the job or program that was waiting for it is known. Only the
/// dispatcher constructs it, from the exit code of a worker it has sent no guest, or for a declined
/// slot it will not respawn before then.
#[derive(Debug, Clone)]
pub struct WorkerDeclined {
    /// The declined slot, e.g. `sp1:cuda:0` or `sp1:measure:1`.
    pub slot_key: String,
    /// Every card the job could be proved on (after its own filters: the cards it was admitted
    /// on, the sizes it was measured at) has a declined worker: no card can take this job now,
    /// though another card of the backend may be healthy.
    pub every_candidate: bool,
}

impl std::fmt::Display for WorkerDeclined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{WORKER_DECLINED}: worker {} found it cannot run its backend here (an environment \
             fault, not the job's; see the worker's log) and is declined",
            self.slot_key
        )
    }
}

impl std::error::Error for WorkerDeclined {}

/// A proof refused because the slot it would run on is set aside: its workers failed to start, or
/// died or stopped answering, in three proofs in a row, and it is not used until its cooldown has
/// passed and a fresh worker has started there. Nothing of the job ran: an environment fault, not
/// the job's. Only the dispatcher constructs it.
#[derive(Debug, Clone)]
pub struct SlotSetAside {
    /// The slot, e.g. `risc0:cuda:0`.
    pub slot_key: String,
    /// How many failures in a row set it aside.
    pub failures: u32,
    /// Every card the job could be proved on is set aside (or declined), as
    /// [`WorkerDeclined::every_candidate`]: no card can take this job now, though another card of
    /// the backend may be healthy.
    pub every_candidate: bool,
}

impl std::fmt::Display for SlotSetAside {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "worker {} permanently failed after {} consecutive failures: its card is set aside \
             until its cooldown has passed and a fresh worker starts there (not the job's fault)",
            self.slot_key, self.failures
        )
    }
}

impl std::error::Error for SlotSetAside {}

/// Bytes of HOST memory a worker is allowed to use, as the dispatcher sees it.
///
/// A worker cannot work this out for itself: the ceiling is the host's RAM minus the slice reserved
/// for everything else, and only the dispatcher knows the latter. Passed so a backend that can scale
/// its own memory appetite has something to scale against. See `CUDA_VRAM_BYTES_ENV` and
/// `CUDA_VRAM_AVAILABLE_BYTES_ENV` for the device side of the same idea.
pub const HOST_MEM_BUDGET_ENV: &str = "ZKMINER_HOST_MEM_BUDGET_BYTES";

/// Total VRAM of the card a worker has been assigned, in bytes.
///
/// Also not something the worker can discover reliably: `nvidia-smi` ignores `CUDA_VISIBLE_DEVICES`,
/// so a worker querying "my card" would get every card's figure. The dispatcher already holds the
/// per-slot number it uses for VRAM-based routing, so it is the authority.
pub const CUDA_VRAM_BYTES_ENV: &str = "ZKMINER_CUDA_VRAM_BYTES";

/// VRAM on this worker's card that was FREE TO US when the worker was spawned, in bytes.
///
/// Separate from [`CUDA_VRAM_BYTES_ENV`], which carries the card's capacity, because a backend that
/// sizes itself from capacity on a card it does not have to itself will commit to more memory than
/// exists. SP1 does exactly that — its `local_gpu_opts` reads `cuda_memory_info().1`, the total,
/// discarding the free figure returned alongside it — so the dispatcher measures what is free and
/// hands it over, and the worker sizes against this instead.
///
/// Absent means "unknown"; a worker must then fall back to the capacity figure, which is the
/// behaviour that predates this variable.
pub const CUDA_VRAM_AVAILABLE_BYTES_ENV: &str = "ZKMINER_CUDA_VRAM_AVAILABLE_BYTES";

/// MiB, as `nvidia-smi` reports it.
const MIB: u64 = 1024 * 1024;

/// Which vendor's build of `sp1-gpu-server` proves for an SP1 worker: CUDA's (`sp1-gpu-server`, the
/// SDK's default), ROCm's (`sp1-gpu-server-hip`) or Intel's (`sp1-gpu-server-sycl`). The same
/// configuration asks different amounts of their cards — ROCm's device-memory arena takes the card's
/// free memory less 2 GiB up front and grows from there, Intel's caching allocator holds what it has
/// touched, CUDA's allocates as it goes — so each has its own measured tables
/// ([`sp1_measured_configs`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sp1Gpu {
    Cuda,
    Rocm,
    Intel,
}

impl Sp1Gpu {
    /// From a slot's GPU tag (`"cuda"`, `"rocm"`, `"intel"`); anything else runs CUDA's server.
    pub fn from_gpu_tag(tag: &str) -> Self {
        match tag {
            "rocm" => Self::Rocm,
            "intel" => Self::Intel,
            _ => Self::Cuda,
        }
    }

    /// From `SP1_GPU_SERVER_NAME` as a worker inherits it: the dispatcher names the AMD and Intel
    /// builds, and CUDA's is the SDK's default, with the variable unset.
    pub fn from_server_name(name: Option<&str>) -> Self {
        match name {
            Some(n) if n.ends_with("-hip") => Self::Rocm,
            Some(n) if n.ends_with("-sycl") => Self::Intel,
            _ => Self::Cuda,
        }
    }
}

/// SP1's two device-memory savers, both read by `sp1-gpu-server` (`local_gpu_opts`): drop each
/// shard's LDEs after the trace commit and re-encode them later (~6 GiB at a full shard), and recompute
/// the first GKR layer rather than keep it (~2.8 GiB). `1`/`true` on, `0`/`false` off; unset, the
/// server decides from the card's total ([`sp1_fork_lean_for_total_vram`]).
pub const SP1_DROP_LDES_ENV: &str = "SP1_GPU_DROP_LDES";
/// See [`SP1_DROP_LDES_ENV`].
pub const SP1_RECOMPUTE_FIRST_LAYER_ENV: &str = "SP1_GPU_RECOMPUTE_FIRST_LAYER";

/// One configuration of SP1's GPU prover, as far as its device memory goes: the shard element
/// threshold (`SP1_GPU_ELEMENT_THRESHOLD`), and whether the server runs LEAN — both savers of
/// [`SP1_DROP_LDES_ENV`] on.
///
/// The server turns the savers on by itself only on cards of 16 GiB or less, so a 24 GB-class card
/// runs without them, and needs far more than the same threshold does on a 16 GB card: at 268M on an
/// RTX 4090, 12.6 GiB free proved lean and 17.6 did not prove full (2026-11-24). Lean costs time — a
/// little on CUDA, a third or more on ROCm (see the tables) — so a worker runs full where the card
/// has room and steps down where it has not, rather than running lean always.
///
/// Ordered by what it asks of the card: a larger threshold above a smaller one, and at one threshold
/// full above lean. A configuration that orders below another needs less VRAM in every measured table
/// (`sp1_measured_configs`), and is slower or no faster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sp1Config {
    pub threshold: u64,
    pub lean: bool,
}

impl Sp1Config {
    pub const fn full(threshold: u64) -> Self {
        Self {
            threshold,
            lean: false,
        }
    }

    pub const fn lean(threshold: u64) -> Self {
        Self {
            threshold,
            lean: true,
        }
    }
}

impl Ord for Sp1Config {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.threshold, !self.lean).cmp(&(other.threshold, !other.lean))
    }
}

impl PartialOrd for Sp1Config {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for Sp1Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.lean {
            write!(f, "{} lean", self.threshold)
        } else {
            write!(f, "{}", self.threshold)
        }
    }
}

const SP1_402M: u64 = 402_653_184;
const SP1_285M: u64 = 285_212_672;
const SP1_268M: u64 = 268_435_456;
const SP1_134M: u64 = 134_217_728;
const SP1_67M: u64 = 67_108_864;

/// One card class's measured configurations, largest first, each with the VRAM it needs free (less
/// [`SP1_VRAM_MARGIN`]), and whether the worker sets the savers for the configuration it picks
/// (`sets_savers`). Where it does not, the server runs them as it decides from the card's total, and
/// the figures are bounds for either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sp1Table {
    pub configs: &'static [(Sp1Config, u64)],
    pub sets_savers: bool,
}

/// A CUDA card of 11 GB (more than 10 GiB, at most 11: `ceil(GiB) + 4 = 15`), which the server
/// takes at 134,217,728 elements a shard, lean, since hemilabs/sp1 #26.
///
/// Measured 2026-11-26 on an 11,264 MiB RTX 2080 Ti under Windows, driving no display, with the SP1
/// benchmark suite through to a Groth16 seal (every program verified, Groth16 on the CPU): 8,971 MiB
/// at peak under `zkminer benchmark` (8,555 run by the worker alone), nothing moved off the card,
/// 3.3M cycles/s. 268M took 11,377 MiB on a 12 GB card, more than such a card has.
const SP1_CUDA_11GB: Sp1Table = Sp1Table {
    configs: &[(Sp1Config::lean(SP1_134M), 8_971 * MIB)],
    sets_savers: true,
};

/// A CUDA card of 12-16 GiB, where the server runs lean by itself.
///
/// Measured 2026-11-16 on a 12,282 MiB RTX 4070 under Windows, driving no display, with the SP1
/// benchmark suite through to Groth16 seals (`nvidia-smi`'s figure, every program verified):
/// 11,377 MiB at 268M (5.8M cycles/s), and 8,655 MiB at 134M (4.6M cycles/s), where the peak is the
/// wrap's and the core STARK's was 8,399. The Groth16 proof itself ran on the CPU there; a 15-16 GiB
/// CUDA card runs it on the GPU only when its own check finds the memory free beside the prover.
///
/// 268M fills a 12 GB card, and it needs to: with 1.5 GiB of the card taken by a test allocation
/// first (standing in for a display), the same suite spilled into system memory and `sha256-chain`
/// took 101 s instead of 33. So the figure is what the configuration needs, not what an allocator
/// took because it was there.
const SP1_CUDA_16GB: Sp1Table = Sp1Table {
    configs: &[
        (Sp1Config::lean(SP1_268M), 11_377 * MIB),
        (Sp1Config::lean(SP1_134M), 8_655 * MIB),
    ],
    sets_savers: true,
};

/// A CUDA card of 17-26 GiB (`ceil(GiB) + 4 <= 30`: the 24 GB class), where the server runs without
/// the savers by itself, and keeps no wrap or shrink proving key between proofs.
///
/// "Needed free" is what the card had free to the worker when the proof started, at the lowest figure
/// a proof was seen to complete (the next step down, 1 GiB lower, failed where one is given), on
/// hemilabs/sp1 d20bbb6 (v6.8.1, circuit v6.1.0) under Linux with a VRAM ballast beside it
/// (2026-11-24). The proof is fibonacci(4,000,000), 13.4M cycles: it asked more of the card than a
/// 1.7e9-cycle `sha256-chain` did, so the working set is the shard's, not the job's. `free` and not a
/// peak, because a server's allocator takes what is free (ROCm's arena, Intel's cache) and a sampled
/// peak then measures the card, not the need.
///
/// RTX 4090: 268M full proved at 19,048 MiB free (twice; and the 1.7e9-cycle proof at 20,072) and not
/// at 18,024; 268M lean at 12,904 and not at 11,880; 134M full at 11,880; 134M lean at 9,832. In that
/// order each needs less and is slower: a 425M-cycle proof took 76.1-85.1 s full at 268M, 82.8-84.1
/// lean, 91.5 at 134M full.
const SP1_CUDA_24GB: Sp1Table = Sp1Table {
    configs: &[
        (Sp1Config::full(SP1_268M), 19_048 * MIB),
        (Sp1Config::lean(SP1_268M), 12_904 * MIB),
        (Sp1Config::full(SP1_134M), 11_880 * MIB),
        (Sp1Config::lean(SP1_134M), 9_832 * MIB),
    ],
    sets_savers: true,
};

/// A CUDA card of 27 GiB or more (`ceil(GiB) + 4 > 30`), whose server also keeps a separate recursion
/// stream, and the wrap and shrink keys between proofs.
///
/// Measured 2026-11-17 on a 32,607 MiB RTX 5090 under Windows with the pinned server (circuit
/// v6.1.0) and the SP1 benchmark suite through to Groth16 seals, every program verified:
/// 22,944 MiB at 268M and 17,041 MiB at 134M (`nvidia-smi`'s figure less the 1.7 GiB the card
/// held before the worker started). The server reaches that level on the first large proof and
/// holds it in its memory pool for the rest of the process, so it is also what nothing else on the
/// card can use. Nothing has measured such a card lean.
const SP1_CUDA_32GB: Sp1Table = Sp1Table {
    configs: &[
        (Sp1Config::full(SP1_268M), 22_944 * MIB),
        (Sp1Config::full(SP1_134M), 17_041 * MIB),
    ],
    sets_savers: true,
};

/// As [`SP1_CUDA_24GB`], on an RX 7900 XTX (ROCm 7.1, the arena on): 285M full (the server's own tier
/// for the class) proved at 19,185 MiB free and not at 18,673; 268M full at 18,161 and not at 17,137
/// (the arena, 15,136 MiB plus what it could grow, full); 134M full at 12,017 (growing its arena three
/// times); 134M lean at 9,969. 285M is the faster on this card: a 1.7e9-cycle sha256-chain proof took
/// 246 and 260 s there against 257 and 264 s at 268M, and the SP1 benchmark ran 4.7% faster at it. (On
/// the 4090 285M was the slower, 186-192 s against 181-182, needing as much as 268M: not in its table.)
///
/// 268M lean is left out: there it proved at 14,065 and not at 13,041 — MORE than 134M full needs — and
/// slower too. The savers cost ROCm far more than CUDA: the 425M-cycle proof took 110-121 s at 268M
/// full, 136 s at 134M full and 160-173 s at 268M lean.
const SP1_ROCM_24GB: Sp1Table = Sp1Table {
    configs: &[
        (Sp1Config::full(SP1_285M), 19_185 * MIB),
        (Sp1Config::full(SP1_268M), 18_161 * MIB),
        (Sp1Config::full(SP1_134M), 12_017 * MIB),
        (Sp1Config::lean(SP1_134M), 9_969 * MIB),
    ],
    sets_savers: true,
};

/// As [`SP1_CUDA_24GB`], on a 32 GB Arc Pro B70 (Level Zero; an Intel server keeps no separate
/// recursion stream). Each configuration proved at every free figure tried, down to 7,832 MiB, the
/// lowest (2026-11-26: 402M full and 268M full at 7,832, 8,856, 9,880 MiB and more; the 425M-cycle job
/// below at 402M with 9,880 free; 134M lean at 7,832): the server works in what it is given, so no
/// figure separates them. Each is listed at a figure it proved at, larger configurations higher, as
/// the table's order needs; a figure only matters with another program holding 20 GB of the card.
/// (134M full proved at 9,880 too, and is left out.)
///
/// 402M, the server's own tier on a card above 30 GiB, is the faster: a 425M-cycle sha256-chain proof
/// took 104.5-105.8 s there (four runs) against 113.6-114.8 s at 268M, alternating (2026-11-26), 8.9%
/// more throughput. It costs ~2 GiB more host memory a proof, which the worker's measured host peak
/// carries.
const SP1_INTEL_32GB: Sp1Table = Sp1Table {
    configs: &[
        (Sp1Config::full(SP1_402M), 11_928 * MIB),
        (Sp1Config::full(SP1_268M), 9_880 * MIB),
        (Sp1Config::lean(SP1_134M), 7_832 * MIB),
    ],
    sets_savers: true,
};

/// A 16 GB AMD card under Windows (`ceil(GiB) + 4 <= 20`), where the server runs its savers by itself
/// and its device allocator refuses a block past the process's video memory budget (hemilabs/sp1
/// d88e277a1c) rather than letting Windows place it in shared system memory. "Free" is as the miner
/// reads such a card (`read_windows_card_occupancy`): its dedicated memory as the driver gives it
/// (15,977 MiB on an RX 9070 XT) less what the adapter has in use. Measured on a 9070 XT driving no
/// display, with a VRAM ballast beside it (2026-11-27): 134M lean proved at 15,491 MiB free and 15,684,
/// and was refused at 15,235 (a proof at 14,978 ran out part-way); 67M lean proved at 14,209 and
/// 14,722, and was refused at 13,696. With nothing else on the card 134M is the faster, sha256-chain
/// 3.64-3.77M cycles/s against 2.17-2.23M at 67M.
///
/// 134M is listed at 15,361 MiB, inside that and 100 MiB under what an idle card (15,973 MiB free)
/// leaves beside [`SP1_VRAM_MARGIN`], so an idle card starts at 134M; one another program holds more
/// than a little of starts at 67M (and keeps the shared-card growth margin), and one it holds more
/// than about 1.2 GiB of gets no SP1. Where the card cannot be read the worker takes its total (HIP's
/// 16,304 MiB) as free, and starts at 134M too. A 134M proof that runs out is retried at 67M, and the
/// card goes back up once it has room again (`WorkerPool::regrow_sp1_slots`).
///
/// Before that allocator change a squeezed card did not run out: with 2-4 GiB held by another
/// program a 134M proof ran 1.3-2.7x slower, nothing reported.
const SP1_ROCM_WINDOWS_16GB: Sp1Table = Sp1Table {
    configs: &[
        (Sp1Config::lean(SP1_134M), 15_361 * MIB),
        (Sp1Config::lean(SP1_67M), 14_209 * MIB),
    ],
    sets_savers: true,
};

/// Any other card — an AMD card outside the 24 GB class, an Intel one under 27 GiB, a card whose total
/// is not given — and a CUDA card whose savers the operator set where its own table has none of their
/// kind. The worker leaves the savers to the server there, and these bounds hold for either.
///
/// These are the CUDA figures of the v6.0.0 server (17,766 MiB of a 4090 at 268M, 15,092 MiB of a
/// 5080 at 134M), kept as they were: nothing has measured the pinned server on these cards. A HIP
/// server picks a smaller tier on a 16 GB card when Windows grants it too little, and a SYCL server's
/// caching allocator fills the card whatever the tier, so neither peaks where a CUDA one does. Held to
/// a 24 GB card's figures they would lose SP1 on every 16 GB card (an RX 9070 XT, an Arc A770), which
/// prove it here.
const SP1_OTHER_SERVER: Sp1Table = Sp1Table {
    configs: &[
        (Sp1Config::full(SP1_268M), 17_766 * MIB),
        (Sp1Config::full(SP1_134M), 15_092 * MIB),
    ],
    sets_savers: false,
};

/// The largest card total `sp1-gpu-server` refuses: it panics at start-up ("Unsupported GPU memory")
/// when `ceil(total GiB) + 4 < 15`, so on any card of 10 GiB or less (hemilabs/sp1 #26 took 11 GB
/// cards in).
const SP1_UNSUPPORTED_CARD_MAX_TOTAL: u64 = 10 * 1024 * MIB;

/// `gpu`'s measured configurations on a card of `total` bytes, largest first: none for a card the
/// server refuses, [`SP1_OTHER_SERVER`] for a class nothing has measured or a card whose total is not
/// given, and that too when the operator set the savers (`lean`) and the class's table has none of
/// that kind. Card classes are the server's own (`local_gpu_opts`, `ceil(total GiB) + 4`): 20 or less,
/// 30 or less, above.
pub fn sp1_measured_configs(gpu: Sp1Gpu, total: Option<u64>, lean: Option<bool>) -> Sp1Table {
    let Some(total) = total else {
        return SP1_OTHER_SERVER;
    };
    if total <= SP1_UNSUPPORTED_CARD_MAX_TOTAL {
        return Sp1Table {
            configs: &[],
            sets_savers: false,
        };
    }
    let table = match (gpu, sp1_fork_gpu_memory_gb(total)) {
        (Sp1Gpu::Cuda, ..=15) => SP1_CUDA_11GB,
        (Sp1Gpu::Cuda, ..=20) => SP1_CUDA_16GB,
        (Sp1Gpu::Cuda, ..=30) => SP1_CUDA_24GB,
        (Sp1Gpu::Cuda, _) => SP1_CUDA_32GB,
        (Sp1Gpu::Rocm, 16..=20) if cfg!(windows) => SP1_ROCM_WINDOWS_16GB,
        (Sp1Gpu::Rocm, 21..=30) => SP1_ROCM_24GB,
        (Sp1Gpu::Intel, 31..) => SP1_INTEL_32GB,
        _ => SP1_OTHER_SERVER,
    };
    match lean {
        Some(l) if !table.configs.iter().any(|(c, _)| c.lean == l) => SP1_OTHER_SERVER,
        _ => table,
    }
}

/// Whether the environment `get` reads switches off a memory saver `sp1-gpu-server` runs on a card
/// of 16 GiB or less: dropping the LDEs (`SP1_GPU_DROP_LDES`, ~6 GiB at a 100K shard) or recomputing
/// the first GKR layer (`SP1_GPU_RECOMPUTE_FIRST_LAYER`, ~2.8 GiB). The server reads both from the
/// environment it inherits, and turns a saver off on "0" or "false".
pub fn sp1_small_card_savers_off(get: impl Fn(&str) -> Option<String>) -> bool {
    [SP1_DROP_LDES_ENV, SP1_RECOMPUTE_FIRST_LAYER_ENV]
        .iter()
        .any(|var| matches!(get(var).as_deref(), Some("0" | "false")))
}

/// Whether `sp1-gpu-server` runs its small-card memory savers by default on a card of `total` bytes:
/// on one it accepts of 16 GiB or less (`ceil(GiB) + 4 <= 20`). Larger cards run without them.
pub fn sp1_savers_are_the_default(total: u64) -> bool {
    total > SP1_UNSUPPORTED_CARD_MAX_TOTAL && sp1_fork_gpu_memory_gb(total) <= 20
}

/// The operator's own setting of SP1's savers, from the environment a worker gets (`var` reads it),
/// for `gpu`'s server on a card of `total` bytes: `None` when neither is set and the worker chooses;
/// otherwise whether the server then runs lean, both savers on. Read as `local_gpu_opts` reads them:
/// "1"/"true" on, "0"/"false" off, any other value as unset; a saver left unset runs as the server's
/// default for the card (on a card of 16 GiB or less; Intel drops its LDEs only at 12 GiB or less),
/// so `SP1_GPU_DROP_LDES=1` alone leaves a 16 GB card fully lean. Half lean, which no table measures,
/// counts as full: the larger need. An unknown `total` takes an unset saver as off, for the same
/// reason.
pub fn sp1_operator_lean(
    var: impl Fn(&str) -> Option<String>,
    gpu: Sp1Gpu,
    total: Option<u64>,
) -> Option<bool> {
    let set = |name: &str| match var(name)?.as_str() {
        "1" | "true" => Some(true),
        "0" | "false" => Some(false),
        _ => None,
    };
    let (drop_ldes, recompute) = (set(SP1_DROP_LDES_ENV), set(SP1_RECOMPUTE_FIRST_LAYER_ENV));
    if drop_ldes.is_none() && recompute.is_none() {
        return None;
    }
    let gpu_memory_gb = total.map(sp1_fork_gpu_memory_gb);
    let drop_by_default = gpu_memory_gb.is_some_and(|gb| match gpu {
        Sp1Gpu::Cuda | Sp1Gpu::Rocm => gb <= 20,
        Sp1Gpu::Intel => gb <= 16,
    });
    let recompute_by_default = gpu_memory_gb.is_some_and(|gb| gb <= 20);
    Some(drop_ldes.unwrap_or(drop_by_default) && recompute.unwrap_or(recompute_by_default))
}

/// Whether `sp1-gpu-server` runs lean (both savers on) by itself on a card of `total` bytes, as
/// `local_gpu_opts` decides when neither saver is set: on CUDA and ROCm cards of 16 GiB or less; on
/// Intel, where it keeps the LDEs of a 16 GB card, only on cards of 12 GiB or less.
pub fn sp1_fork_lean_for_total_vram(gpu: Sp1Gpu, total: u64) -> bool {
    let gpu_memory_gb = sp1_fork_gpu_memory_gb(total);
    match gpu {
        Sp1Gpu::Cuda | Sp1Gpu::Rocm => gpu_memory_gb <= 20,
        Sp1Gpu::Intel => gpu_memory_gb <= 16,
    }
}

fn sp1_fork_gpu_memory_gb(total: u64) -> u64 {
    const GIB: u64 = 1024 * 1024 * 1024;
    total.div_ceil(GIB) + 4
}

/// Headroom required on top of a measured figure before that configuration is considered to fit.
///
/// A CUDA context alone costs ~400 MiB here (measured: a process allocating 2,048 MiB showed as 2,444
/// MiB), and the figures above come from one program on one card each — another workload of the same
/// shard shape can sit a little above them.
const SP1_VRAM_MARGIN: u64 = 512 * MIB;

/// The configuration an SP1 worker on `gpu`'s server runs with `available` bytes of VRAM free to it on
/// a card of `total` bytes, or `None` when that is below what even the smallest measured
/// configuration needs there (or the server refuses the card): the largest measured one that fits
/// with margin, among those at or below `threshold_cap` (the host's own cap,
/// `sp1_element_threshold_for_host_scale`, the card's recorded cap and the server's own tier, the
/// smallest: see [`sp1_worker_sizing`]) and, when the operator fixed the savers (`lean`), of that
/// kind. Where the worker leaves the savers to the server (`Sp1Table::sets_savers`), as the server
/// decides them.
///
/// Why not SP1's own tier arithmetic, which is what this first did: `local_gpu_opts` computes
/// `gpu_memory_gb = ceil(total / 1 GiB) + 4` from the card's TOTAL, and a card it shares with a
/// display or another prover then commits to a tier that does not fit and fails (or spills) part-way
/// through a claimed job. So: pick the largest configuration MEASURED to fit what is free. The
/// threshold is only ever used to LOWER the server's, via `SP1_GPU_ELEMENT_THRESHOLD`, which the fork
/// treats as a cap on its own tier choice. That direction matters for soundness as well as memory: the
/// shape allow-list is enumerated against the compile-time `PADDED_ELEMENT_THRESHOLD`, so a threshold
/// below the constant yields shapes the circuit already accepts while one above it does not.
pub fn sp1_config_for_available_vram(
    gpu: Sp1Gpu,
    total: Option<u64>,
    available: u64,
    threshold_cap: Option<u64>,
    lean: Option<bool>,
) -> Option<Sp1Config> {
    sp1_candidate_configs(gpu, total, threshold_cap, lean)
        .find(|(_, need)| need.saturating_add(SP1_VRAM_MARGIN) <= available)
        .map(|(config, _)| config)
}

/// The configurations a worker may choose on `gpu`'s card of `total` bytes under `threshold_cap` and
/// `lean` (see [`sp1_config_for_available_vram`]), largest first, as its server will run them. All of
/// them when the cap is below every measured threshold: the smallest then still stands, as it does
/// for host memory.
fn sp1_candidate_configs(
    gpu: Sp1Gpu,
    total: Option<u64>,
    threshold_cap: Option<u64>,
    lean: Option<bool>,
) -> impl Iterator<Item = (Sp1Config, u64)> {
    let table = sp1_measured_configs(gpu, total, lean);
    let of_kind = move |c: &Sp1Config| !table.sets_savers || lean.is_none_or(|l| c.lean == l);
    let under_cap = move |c: &Sp1Config| threshold_cap.is_none_or(|h| c.threshold <= h);
    let any_under_cap = table
        .configs
        .iter()
        .any(|(c, _)| of_kind(c) && under_cap(c));
    // The savers as the server runs them where the worker leaves them: the operator's, or its own.
    let servers_own =
        lean.unwrap_or_else(|| total.is_some_and(|t| sp1_fork_lean_for_total_vram(gpu, t)));
    table
        .configs
        .iter()
        .copied()
        .filter(move |(c, _)| of_kind(c) && (!any_under_cap || under_cap(c)))
        .map(move |(c, need)| {
            let lean = if table.sets_savers {
                c.lean
            } else {
                servers_own
            };
            (
                Sp1Config {
                    threshold: c.threshold,
                    lean,
                },
                need,
            )
        })
}

/// The variable through which SP1's element threshold is set. An operator who sets it by hand
/// overrides the worker's own bounds below — the worker leaves it alone, and the dispatcher must then
/// size room for the operator's value rather than for one it computed. The server's own tier from the
/// card's total (`sp1_fork_threshold_for_total_vram`) still caps it.
pub const SP1_ELEMENT_THRESHOLD_ENV: &str = "SP1_GPU_ELEMENT_THRESHOLD";

/// The largest element threshold an SP1 worker may run at on its card, set by the dispatcher for a
/// card whose SP1 proof once ran out of GPU memory (`zkminer_prover::sp1_shard_caps`). The worker
/// takes the smaller of it and its own bounds; an operator's [`SP1_ELEMENT_THRESHOLD_ENV`] still
/// wins.
pub const SP1_ELEMENT_THRESHOLD_CAP_ENV: &str = "ZKMINER_SP1_ELEMENT_THRESHOLD_CAP";

/// The measured threshold one below `ran_at` (`None`: nothing bounded it, so the server's own) on
/// `gpu`'s card of `total` bytes: what an SP1 worker that ran out of GPU memory at `ran_at` is lowered
/// to. `None` when it already ran at the smallest measured threshold. A threshold, not a configuration:
/// the card's cap bounds the threshold, and the worker then picks the savers for what is free beside
/// it (`sp1_config_for_available_vram`).
pub fn sp1_tier_below(ran_at: Option<u64>, gpu: Sp1Gpu, total: Option<u64>) -> Option<u64> {
    // The server's own tier, which a table may measure itself (the B70's 402M): the step is below it.
    let ran_at = ran_at.unwrap_or_else(|| {
        total.map_or(
            SP1_FORK_DEFAULT_THRESHOLD,
            sp1_fork_threshold_for_total_vram,
        )
    });
    sp1_measured_configs(gpu, total, None)
        .configs
        .iter()
        .map(|(c, _)| c.threshold)
        .find(|threshold| *threshold < ran_at)
}

/// A card's recorded cap as the worker and the dispatcher apply it on `gpu`'s card of `total` bytes:
/// never below the smallest tier measured for that card (`sp1_smallest_measured_config`). A
/// hand-edited 0 would otherwise hand the server a shard size nothing has measured, and so would the
/// smallest measured on ANY card: that is 67M, measured only on a 16 GB AMD card under Windows, and
/// floored there a CUDA or Intel card would run at a size never measured on it.
pub fn sp1_card_cap(raw: Option<&str>, gpu: Sp1Gpu, total: Option<u64>) -> Option<u64> {
    let floor = sp1_smallest_measured_config(gpu, total, None, None).threshold;
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .map(|cap| cap.max(floor))
}

/// SP1's proving rate one tier down, relative to the tier above: 4.6M c/s at 134M against 5.8M at
/// 268M on the RTX 4070 (the suite's STARK rates).
pub const SP1_TIER_STEP_RATE_FACTOR: f64 = 0.79;

/// The factor to plan an SP1 card capped at `cap` with, when its benchmark ran before the cap: one
/// [`SP1_TIER_STEP_RATE_FACTOR`] per halving between the largest measured threshold the uncapped worker
/// could have run at on `gpu`'s card of `total` bytes (up to the server's own tier; `None`: the fork's
/// default) and the largest it runs at under `cap`. So one per tier lost where the tiers halve, and a
/// share of one for a smaller step: 285M to 268M on the XTX, about 3% measured, is planned 2%.
pub fn sp1_rate_factor_for_cap(cap: u64, gpu: Sp1Gpu, total: Option<u64>) -> f64 {
    // The worker is sized from its free VRAM (every GPU slot is told it), so it never ran above the
    // largest measured threshold, nor above the server's own.
    let server = total.map_or(
        SP1_FORK_DEFAULT_THRESHOLD,
        sp1_fork_threshold_for_total_vram,
    );
    let mut thresholds: Vec<u64> = sp1_measured_configs(gpu, total, None)
        .configs
        .iter()
        .map(|(c, _)| c.threshold)
        .collect();
    thresholds.dedup();
    let Some(ceiling) = thresholds.first().map(|t| (*t).min(server)) else {
        return 1.0;
    };
    let at = thresholds
        .iter()
        .copied()
        .filter(|t| *t <= cap)
        .max()
        .unwrap_or(cap)
        .min(ceiling);
    if at >= ceiling {
        return 1.0;
    }
    SP1_TIER_STEP_RATE_FACTOR.powf((ceiling as f64 / at as f64).log2())
}

/// Set to disable the SP1 worker's host-memory tuning, for bisecting a proving failure against stock
/// SDK behaviour.
pub const SP1_NO_AUTOTUNE_ENV: &str = "ZKMINER_SP1_NO_AUTOTUNE";

/// Set to `1` to run an SP1 worker in MEASURE-ONLY mode: it answers Hello without the GPU usability
/// probe (cycle sizing is pure CPU emulation, so GPU usability is irrelevant) and HARD-REFUSES every
/// `Prove`/`Benchmark` so it can never build the `CudaProver` / fork `sp1-gpu-server`. The dispatcher
/// runs one such server-less worker as the dedicated cycle-measurement slot, so a measure wall-clock
/// watchdog SIGKILL (which group-kills the worker) can never tear down a proving worker's warm server.
pub const SP1_MEASURE_ONLY_ENV: &str = "ZKMINER_SP1_MEASURE_ONLY";

/// For a worker that proves jobs: the retention store's directory, which its witness proofs read
/// their input from (`WitnessProve::input_path` is below it). A worker confines itself before its
/// first guest (Landlock), and reads nothing of the home directory afterwards that it was not told
/// of before.
pub const WITNESS_READ_DIR_ENV: &str = "ZKMINER_WITNESS_READ_DIR";

/// For a risc0 worker that proves jobs: the miner's segment directory (`WitnessProve::segment_dir`
/// is below it). The worker makes a directory of its own below it at its start, for its inline and
/// its witness proofs' segments alike, and its confinement lets it write that one alone: not the
/// whole of this, which every such worker's directory is below.
pub const WITNESS_SEGMENT_DIR_ENV: &str = "ZKMINER_WITNESS_SEGMENT_DIR";

/// What a risc0 worker told [`WITNESS_SEGMENT_DIR_ENV`] says, when it cannot make its own directory
/// there, in the error it answers `Hello` with (it would refuse every witness proof after its
/// claim, so it takes no job): the miner's page for it points at the directory, not at the GPU.
pub const SEGMENT_DIR_DECLINE: &str = "could not make its own segment directory";

/// Where SP1's servers take turns for their final wraps (`SP1_GROTH16_QUEUE_DIR`, lock files, one
/// per slot) unless the operator says otherwise: `<home>/.zkminer/locks`. On disk, owned by the
/// miner, the same for every worker it starts and for a worker started on its own, so every server
/// on the host shares one queue; never `/dev/shm`, which a confined SP1 process cannot reach.
pub fn sp1_groth16_queue_dir(home: &std::path::Path) -> std::path::PathBuf {
    home.join(".zkminer").join("locks")
}

/// Set to `0` to stop the SP1 worker installing the `sp1-gpu-server` shipped beside it over
/// `~/.sp1/bin/sp1-gpu-server`. Shared because the dispatcher has to know which of the two servers
/// a worker will run, to check that the card can run its GPU code.
pub const SP1_SERVER_INSTALL_ENV: &str = "ZKMINER_SP1_SERVER_INSTALL";

/// The kill switch for SP1 on the Apple GPU (SP1 Metal port KS1, owner decision D5): `1` turns SP1
/// on Metal on for this host, `0` turns it off. It overrides `prover.sp1_metal` in the config, which
/// overrides the chip and RAM default ([`sp1_metal_default_enabled`]). Read by the miner's discovery
/// (no SP1 slot on the GPU when off) and by the SP1 worker itself (it declines its handshake when
/// off), so a worker started by hand obeys it too. The dispatcher hands every SP1 worker it starts on
/// a Mac the resolved value. Only macOS reads it: no other platform has an SP1 Metal path.
pub const SP1_METAL_ENV: &str = "ZKMINER_SP1_METAL";

/// The least installed RAM (`hw.memsize`) at which SP1 on Metal is ON by default (item KS1A): 36 GiB,
/// so a 36 GB Mac and every larger one can be on, and 32, 24, 18 and 16 GB Macs are off. Since item
/// KS1B the chip must also be one of [`SP1_METAL_DEFAULT_CHIPS`].
///
/// Owner decision of 2026-12-01, after the KS1 re-gate (`docs/metal-port-notes/SP1-KS1-REGATE.md`,
/// "Can KS1 turn on?"): every re-gate check this 36 GB M5 Max could run passed in round 2, while no
/// 32 GB or 24 GB Mac has passed it (decision 9 keeps 24 GB off until a real 24 GB Mac does). The
/// explicit setting (`ZKMINER_SP1_METAL`, then `prover.sp1_metal`) still overrides it both ways; when
/// it forces SP1 on below this size, the worker's own 24 GB rule and 16/18 GB refusal still apply.
/// The worker and the miner read the RAM the same way: `hw.memsize`, lowered (never raised) by the
/// test override `ZKMINER_SP1_METAL_HOST_RAM_BYTES`.
pub const SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES: u64 = 36 * 1024 * 1024 * 1024;

/// Chip-name prefixes on which SP1 on Metal is ON by default (item KS1B), together with
/// [`SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES`]: only the M5 Max.
///
/// Owner decision of 2026-12-01 (item KS1B, "limit it to M5 Max"): only an M5 Max has run SP1 on
/// Metal and the KS1 re-gate, so the RAM-based default of KS1A is limited to it. A plain M5, an
/// M5 Pro and M1-M4 Macs of any size stay off by default until one passes the re-gate (SP1-ZS13.md's
/// owner steps). This mirrors the SP1 fork's own list of verified GPUs
/// (`sp1-gpu/crates/sys/src/metal/entry.rs`, `DEVICE_ROUNDS_VERIFIED_CHIPS = ["Apple M5 Max"]`, with
/// [`SP1_METAL_DEFAULT_UNVERIFIED_MARKERS`] left out). The chip's name is `sysctl
/// machdep.cpu.brand_string` ("Apple M5 Max"; the GPU is part of the chip, and Metal's device name
/// is the same string), read the same way by the miner and the worker, and lowered (never raised)
/// by the test override [`SP1_METAL_CHIP_ENV`]. `ZKMINER_SP1_METAL=1` or `prover.sp1_metal = true`
/// still turns SP1 on for any chip.
pub const SP1_METAL_DEFAULT_CHIPS: &[&str] = &["Apple M5 Max"];

/// Words in a chip's name that keep SP1 on Metal off by default although the name starts with one
/// of [`SP1_METAL_DEFAULT_CHIPS`] (item KS1B): `Ultra` parts join two dies, and none has run SP1 on
/// Metal (the SP1 fork's `DEVICE_ROUNDS_UNVERIFIED_MARKERS`).
pub const SP1_METAL_DEFAULT_UNVERIFIED_MARKERS: &[&str] = &["Ultra"];

/// Simulation and test override of the chip's name for SP1 on Metal's default (item KS1B), as
/// `ZKMINER_SP1_METAL_HOST_RAM_BYTES` is for the RAM: it can only turn the default off, never on
/// ([`sp1_metal_chip_name`]).
pub const SP1_METAL_CHIP_ENV: &str = "ZKMINER_SP1_METAL_CHIP_NAME";

/// Whether `chip` (`machdep.cpu.brand_string`) is one SP1 on Metal is on by default for (item KS1B):
/// it starts with one of [`SP1_METAL_DEFAULT_CHIPS`] and has none of
/// [`SP1_METAL_DEFAULT_UNVERIFIED_MARKERS`] as a word.
pub fn sp1_metal_default_chip(chip: &str) -> bool {
    let chip = chip.trim();
    let listed = SP1_METAL_DEFAULT_CHIPS
        .iter()
        .any(|prefix| chip.starts_with(prefix));
    let excluded = SP1_METAL_DEFAULT_UNVERIFIED_MARKERS
        .iter()
        .any(|marker| chip.split_whitespace().any(|word| word == *marker));
    listed && !excluded
}

/// The chip name SP1 on Metal's default is decided on (item KS1B): the real one (`real`,
/// `machdep.cpu.brand_string`), or the simulated one (`sim`, [`SP1_METAL_CHIP_ENV`]) when it is set
/// and does not turn the default on for a chip that is not on it. So the override can simulate any
/// other chip on an M5 Max, but cannot make another chip pass for an M5 Max. `None`: not known.
pub fn sp1_metal_chip_name(real: Option<&str>, sim: Option<&str>) -> Option<String> {
    let real = real.map(str::trim).filter(|c| !c.is_empty());
    let sim = sim.map(str::trim).filter(|c| !c.is_empty());
    match sim {
        Some(sim) if real.is_some_and(sp1_metal_default_chip) || !sp1_metal_default_chip(sim) => {
            Some(sim.to_string())
        }
        _ => real.map(str::to_string),
    }
}

/// Whether SP1 on Metal is on when neither `ZKMINER_SP1_METAL` nor `prover.sp1_metal` says, on a host
/// with `host_ram` bytes of installed RAM and the chip `chip`: on when the RAM is at least
/// [`SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES`] (KS1A) and the chip is an M5 Max that is not an Ultra
/// ([`sp1_metal_default_chip`], KS1B); off otherwise, and off when either is not known (which is
/// every host other than a Mac).
pub fn sp1_metal_default_enabled(host_ram: Option<u64>, chip: Option<&str>) -> bool {
    host_ram.is_some_and(|ram| ram >= SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES)
        && chip.is_some_and(sp1_metal_default_chip)
}

/// Where the SP1-on-Metal decision came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sp1MetalSource {
    /// `ZKMINER_SP1_METAL`.
    Env,
    /// `ZKMINER_SP1_METAL` set to something that is neither on nor off: off, since this is a kill
    /// switch and a typo must not turn it on.
    InvalidEnv,
    /// `prover.sp1_metal` in the config.
    Config,
    /// The default ([`sp1_metal_default_enabled`]), with the installed RAM and the chip it was
    /// decided on (`None`: not known).
    Default {
        host_ram: Option<u64>,
        chip: Option<String>,
    },
}

/// The SP1-on-Metal kill switch, resolved (see `SP1_METAL_ENV`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sp1MetalSwitch {
    pub enabled: bool,
    pub source: Sp1MetalSource,
}

impl Sp1MetalSwitch {
    /// The switch from the environment's value (`None` when unset; an empty value counts as unset),
    /// the config's (`None` when the config does not say) and, for the default, this host's
    /// installed RAM and chip name (`None` when not known, as off macOS: the default is then off).
    pub fn resolve(
        env: Option<&str>,
        config: Option<bool>,
        host_ram: Option<u64>,
        chip: Option<&str>,
    ) -> Self {
        if let Some(raw) = env.map(str::trim).filter(|v| !v.is_empty()) {
            return match parse_switch(raw) {
                Some(enabled) => Self {
                    enabled,
                    source: Sp1MetalSource::Env,
                },
                None => Self {
                    enabled: false,
                    source: Sp1MetalSource::InvalidEnv,
                },
            };
        }
        match config {
            Some(enabled) => Self {
                enabled,
                source: Sp1MetalSource::Config,
            },
            None => {
                let chip = chip.map(str::trim).filter(|c| !c.is_empty());
                Self {
                    enabled: sp1_metal_default_enabled(host_ram, chip),
                    source: Sp1MetalSource::Default {
                        host_ram,
                        chip: chip.map(str::to_string),
                    },
                }
            }
        }
    }

    /// The value the dispatcher hands a worker in `ZKMINER_SP1_METAL`.
    pub fn env_value(&self) -> &'static str {
        if self.enabled {
            "1"
        } else {
            "0"
        }
    }

    /// Why SP1 on Metal is on or off, for a log line, the benchmark header or a declined handshake.
    /// For the default it names the rule (an M5 Max, not an Ultra, with at least 36 GiB), this
    /// Mac's chip and RAM, and how to change it.
    pub fn describe(&self) -> String {
        let state = if self.enabled { "on" } else { "off" };
        match &self.source {
            Sp1MetalSource::Env => format!("SP1 on Metal is {state} ({SP1_METAL_ENV})"),
            Sp1MetalSource::InvalidEnv => format!(
                "SP1 on Metal is off: {SP1_METAL_ENV} is set to a value that is neither on \
                 (1, true) nor off (0, false)"
            ),
            Sp1MetalSource::Config => {
                format!("SP1 on Metal is {state} (prover.sp1_metal in the config)")
            }
            Sp1MetalSource::Default { host_ram, chip } => {
                let rule = sp1_metal_default_rule(*host_ram, chip.as_deref());
                let change = if self.enabled {
                    format!("set {SP1_METAL_ENV}=0 or prover.sp1_metal = false to turn it off")
                } else {
                    format!("set {SP1_METAL_ENV}=1 or prover.sp1_metal = true to turn it on")
                };
                format!("SP1 on Metal is {state} by default: {rule}; {change}")
            }
        }
    }
}

/// The default's rule and this host's chip and RAM, for a reason line (items KS1A, KS1B): "it is on
/// by default only on an Apple M5 Max (not an Ultra) with at least 36 GiB of memory; this Mac's chip
/// is …, and this Mac has … GiB (at least|below 36 GiB)". `None`: not known.
pub fn sp1_metal_default_rule(host_ram: Option<u64>, chip: Option<&str>) -> String {
    let min = gib_label(SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES);
    let chips = SP1_METAL_DEFAULT_CHIPS.join(" or an ");
    let this_chip = match chip.map(str::trim).filter(|c| !c.is_empty()) {
        Some(c) if sp1_metal_default_chip(c) => format!("this Mac's chip is {c}"),
        Some(c) if SP1_METAL_DEFAULT_CHIPS.iter().any(|p| c.starts_with(p)) => {
            format!("this Mac's chip is {c} (an Ultra chip is not covered)")
        }
        Some(c) => format!("this Mac's chip is {c} (not an {chips})"),
        None => "this host's chip is not known".to_string(),
    };
    let this_ram = match host_ram {
        Some(ram) => {
            let rule = if ram >= SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES {
                "at least"
            } else {
                "below"
            };
            format!("this Mac has {} ({rule} {min})", gib_label(ram))
        }
        None => "this host's memory is not known".to_string(),
    };
    format!(
        "it is on by default only on an {chips} (not an Ultra) with at least {min} of memory; \
         {this_chip}, and {this_ram}"
    )
}

/// `bytes` as whole GiB when it is a whole number of them (`36 GiB`), else to two decimals.
fn gib_label(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes.is_multiple_of(GIB) {
        format!("{} GiB", bytes / GIB)
    } else {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    }
}

fn parse_switch(raw: &str) -> Option<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

/// The SP1 worker's argument to install the `sp1-gpu-server` shipped beside it and exit (0 when it
/// is installed or there is nothing to install), speaking no IPC and starting no GPU. The Windows
/// miner runs it before the worker's first Low-integrity start, which cannot write `~/.sp1/bin`.
pub const INSTALL_BUNDLED_SERVER_ARG: &str = "--install-bundled-server";

/// The risc0 and SP1 workers' argument to install what their warm-up downloads or builds in the
/// user's profile (risc0's `risc0-groth16` component in `~/.risc0`; SP1's server, its Groth16
/// circuit artifacts in `~/.sp1/circuits` and the stripped circuit) and exit, with no GPU and no
/// guest. It answers on stdout as a `Warmup` does: `SetupProgress` frames, then `WarmupDone` or
/// `Error`, all with request id 0. The Windows miner runs it, at its own integrity, before the
/// warm-up of a worker at Low integrity, which cannot write there (and must not: what a Low process
/// could write there, every worker would read).
pub const INSTALL_ARTIFACTS_ARG: &str = "--install-artifacts";

/// Set to `1` in the environment of a worker the Windows miner starts at Low integrity: its warm-up
/// then installs nothing in the user's profile (the miner did, `INSTALL_ARTIFACTS_ARG`) and says so
/// when something is missing there, rather than failing on a write it may not make.
pub const LOW_INTEGRITY_WORKER_ENV: &str = "ZKMINER_LOW_INTEGRITY_WORKER";

/// Whether this process is a worker the Windows miner started at Low integrity
/// ([`LOW_INTEGRITY_WORKER_ENV`]).
pub fn is_low_integrity_worker() -> bool {
    std::env::var(LOW_INTEGRITY_WORKER_ENV).is_ok_and(|v| v == "1")
}

/// Host budget the STOCK SP1 defaults are assumed to need.
///
/// A lower bound turned into a working figure. The defaults were measured dying at 25.0 GiB against
/// a 25.1 GiB ceiling on this box — so they need MORE than 25.1 GiB, but the kill tells us only where
/// it stopped, not where it would have peaked. Setting the reference AT the observed kill point would
/// make this box scale by 1.00 and change nothing, i.e. fail again. 32 GiB is the next plausible tier
/// for a prover whose own device tiers are 24/40/78 GB, and it makes a 28 GiB host scale to ~0.78 — a
/// real reduction that can then be measured. Refine it when a run on a larger host records the true
/// peak.
pub const SP1_REFERENCE_BUDGET_BYTES: u64 = 32 * 1024 * 1024 * 1024;

/// The smallest factor the host tuning scales SP1's defaults by.
pub const SP1_MIN_SCALE: f64 = 0.25;

/// Element thresholds MEASURED to complete a proof within a host-memory budget, descending. See
/// `sp1_element_threshold_for_host_scale`.
const SP1_HOST_MEASURED_THRESHOLDS: &[u64] = &[268_435_456, 134_217_728];

/// The fork's own default element threshold, which every computed figure may only cap.
const SP1_FORK_DEFAULT_THRESHOLD: u64 = 402_653_184;

/// The factor SP1's defaults are scaled by for a worker with `host_budget` bytes of host memory, in
/// `[SP1_MIN_SCALE, 1.0]`. `1.0` — change nothing — when the budget is unknown or tuning is disabled.
///
/// Shared so the dispatcher can work out the tier a worker WILL use without asking it: the worker
/// applies this to itself at startup, and the dispatcher needs the same answer to decide how much
/// room to make for it on a card.
///
/// DIRECTION IS ONE-WAY. Clamped to at most 1.0, so this only ever reduces the defaults: scaling them
/// UP on a bigger machine might be correct, but nothing has measured it, and a guess in that
/// direction risks the host freeze this exists to prevent.
pub fn sp1_memory_scale(host_budget: Option<u64>, no_autotune: bool) -> f64 {
    if no_autotune {
        return 1.0;
    }
    match host_budget {
        // Unknown budget: change nothing. An absent reading is not evidence of a small machine, and
        // the stock defaults are the only configuration with any track record.
        None => 1.0,
        Some(b) => (b as f64 / SP1_REFERENCE_BUDGET_BYTES as f64).clamp(SP1_MIN_SCALE, 1.0),
    }
}

/// The element threshold a host-memory `scale` allows, or `None` for no host-derived limit.
///
/// THE lever for SP1 host memory, and the only one measured to work: the threshold sizes the
/// per-worker pinned HOST buffer (`num_workers x threshold x 4 bytes`). Measured on this 28 GiB box
/// with the RTX 4090, one Groth16 proof each: the default 402,653,184 was OOM-killed in the wrap at
/// 25.0 GiB (and still was with the trace ring halved); 268,435,456 passed in 55.0 s; 134,217,728 in
/// 58.0 s.
///
/// Only ever a value MEASURED to complete a proof: the computed figure is snapped DOWN to the nearest
/// known-good step rather than used directly, and below the smallest step the smallest is still used
/// rather than inventing one.
pub fn sp1_element_threshold_for_host_scale(scale: f64) -> Option<u64> {
    if scale >= 1.0 {
        return None;
    }
    let want = SP1_FORK_DEFAULT_THRESHOLD as f64 * scale;
    SP1_HOST_MEASURED_THRESHOLDS
        .iter()
        .copied()
        .find(|t| (*t as f64) <= want)
        .or_else(|| SP1_HOST_MEASURED_THRESHOLDS.last().copied())
}

/// The configuration an SP1 worker sets for itself (`SP1_GPU_ELEMENT_THRESHOLD`, and the savers of
/// [`SP1_DROP_LDES_ENV`] unless the operator set them), from the independent bounds — the HOST's
/// budget, and the card's recorded cap, as the threshold they allow (`threshold_cap`:
/// [`sp1_element_threshold_for_host_scale`], [`sp1_card_cap`]), and the CARD's free VRAM — or `None`
/// when none bounds it. `lean` is the operator's own setting of the savers ([`sp1_operator_lean`]).
/// The result is the threshold, and the savers when the worker sets them (`None`: the server's).
///
/// Only among configurations the server will run as set: none above its own tier from the card's
/// `total` ([`sp1_fork_threshold_for_total_vram`]).
///
/// Without a VRAM figure only the caps bound it, and the savers are left to the server. A free-VRAM
/// figure below every measured configuration still bounds it, to the SMALLEST. It used to bound
/// nothing, which handed the choice back to the fork's own rule — the LARGEST configuration on a 24 GB
/// card, for exactly the card with the least room. Nothing measured fits there, but the smallest
/// configuration is the one most likely to; and the dispatcher — which refuses such a card unless
/// the operator lowered or disabled its floor — then predicts the same configuration it would run at.
///
/// This is only the worker's half; see [`sp1_server_config`] for what the server then runs. Ignores
/// the operator's `SP1_ELEMENT_THRESHOLD_ENV`, which callers check first: when it is set the worker
/// applies none of this.
pub fn sp1_worker_sizing(
    gpu: Sp1Gpu,
    total: Option<u64>,
    threshold_cap: Option<u64>,
    available_vram: Option<u64>,
    lean: Option<bool>,
) -> Option<(u64, Option<bool>)> {
    let Some(available) = available_vram else {
        return threshold_cap.map(|t| (t, None));
    };
    let own = total.map(sp1_fork_threshold_for_total_vram);
    let cap = [threshold_cap, own].into_iter().flatten().min();
    let config = sp1_config_for_available_vram(gpu, total, available, cap, lean)
        .unwrap_or_else(|| sp1_smallest_measured_config(gpu, total, cap, lean));
    let threshold = threshold_cap.map_or(config.threshold, |h| h.min(config.threshold));
    let sets = sp1_measured_configs(gpu, total, lean).sets_savers && lean.is_none();
    Some((threshold, sets.then_some(config.lean)))
}

/// The smallest of the configurations a worker may choose on `gpu`'s card of `total` bytes under
/// `threshold_cap` and `lean` (see [`sp1_config_for_available_vram`]).
pub fn sp1_smallest_measured_config(
    gpu: Sp1Gpu,
    total: Option<u64>,
    threshold_cap: Option<u64>,
    lean: Option<bool>,
) -> Sp1Config {
    sp1_candidate_configs(gpu, total, threshold_cap, lean)
        .last()
        .map(|(c, _)| c)
        .unwrap_or(Sp1Config::lean(SP1_134M))
}

/// The smallest SP1 element threshold with a measured VRAM figure in any table: 67M, which only a
/// 16 GB AMD card under Windows steps down to ([`SP1_ROCM_WINDOWS_16GB`]); 134M in every other.
pub fn sp1_smallest_measured_threshold() -> u64 {
    SP1_67M
}

/// The element threshold `sp1-gpu-server` picks for itself from the card's TOTAL VRAM, before any cap.
///
/// Mirrors `local_gpu_opts` in the pinned server (`sp1-gpu/crates/prover_components/src/builder.rs`):
/// it computes `gpu_memory_gb = ceil(total / 1 GiB) + 4`; at most 15 (an 11 GB card) it takes
/// 134,217,728; at most 20 (a card of 16 GiB or less) a CUDA
/// server takes 268,435,456 (`1 << 28`), above that 285,212,672 up to 30 and the full
/// `ELEMENT_THRESHOLD` = 402,653,184 above 30 or with `FULL_SIZE_SHARDS`, and then it uses the minimum
/// of that and `SP1_GPU_ELEMENT_THRESHOLD` if the variable parses.
///
/// Returned as an UPPER bound where the server's choice is not knowable from here, which keeps every
/// prediction on the safe side (`tier_at` takes the minimum, so a higher figure here can only make
/// the predicted tier, and so the room made for it, the larger): 402,653,184 above 16 GiB, whatever
/// `FULL_SIZE_SHARDS` says, and 268,435,456 at or below 16 GiB on every backend — a HIP server there
/// may choose `1 << 26` or 134,217,728 instead, depending on its arena and the video memory budget,
/// and a SYCL one 134,217,728.
///
/// The dispatcher needs it to predict a worker's tier exactly where it matters: an operator's
/// 402,653,184 on a 16 GB card runs at 268,435,456 and needs that tier's room, not an unmeasured one.
pub fn sp1_fork_threshold_for_total_vram(total: u64) -> u64 {
    const GIB: u64 = 1024 * 1024 * 1024;
    let gpu_memory_gb = total.div_ceil(GIB) + 4;
    if gpu_memory_gb <= 15 {
        134_217_728
    } else if gpu_memory_gb <= 20 {
        1 << 28
    } else {
        SP1_FORK_DEFAULT_THRESHOLD
    }
}

/// The configuration `sp1-gpu-server` actually runs on `gpu`'s card of `total` bytes, given the
/// `threshold` and savers (`lean`) set for it — by its worker ([`sp1_worker_sizing`]) or the operator:
/// the smaller of that threshold and the server's own tier, and the savers as set, or as the server
/// decides from the total. `None` when neither a threshold nor the total is known; the savers count
/// as off where nothing says, the larger need.
pub fn sp1_server_config(
    gpu: Sp1Gpu,
    total: Option<u64>,
    threshold: Option<u64>,
    lean: Option<bool>,
) -> Option<Sp1Config> {
    let own = total.map(sp1_fork_threshold_for_total_vram);
    let threshold = [threshold, own].into_iter().flatten().min()?;
    let lean = lean
        .or_else(|| total.map(|t| sp1_fork_lean_for_total_vram(gpu, t)))
        .unwrap_or(false);
    Some(Sp1Config { threshold, lean })
}

/// How much VRAM an SP1 worker running `config` on `gpu`'s card of `total` bytes needs free: that
/// configuration's measured figure plus [`SP1_VRAM_MARGIN`]. `None` for a configuration that card's
/// table has not measured. Where the worker leaves the savers to the server (`sets_savers`), a
/// threshold's figure holds for either, and `lean` (the operator's savers) picks the table as it does
/// for the worker.
///
/// The inverse of [`sp1_config_for_available_vram`], from the same table, so the two cannot disagree:
/// the requirement of a measured configuration buys exactly that configuration. The dispatcher uses it
/// to decide how much room an SP1 proof needs made for it on a card our other workers share.
pub fn sp1_vram_required(
    gpu: Sp1Gpu,
    total: Option<u64>,
    config: Sp1Config,
    lean: Option<bool>,
) -> Option<u64> {
    let table = sp1_measured_configs(gpu, total, lean);
    table
        .configs
        .iter()
        .find(|(c, _)| {
            c.threshold == config.threshold && (!table.sets_savers || c.lean == config.lean)
        })
        .map(|(_, need)| need.saturating_add(SP1_VRAM_MARGIN))
}

/// How much VRAM must be free on `gpu`'s card of `total` bytes before SP1 can be given work there at
/// all: what its smallest measured configuration needs, plus margin; of the operator's kind when they
/// set the savers (`lean`), as the worker can run no other. `u64::MAX` for a card the server refuses.
///
/// Derived from the measured tables rather than written down separately, so this and
/// [`sp1_config_for_available_vram`] cannot disagree about whether a card is usable. Two independent
/// constants could disagree — a floor that admitted a card by ~350 MiB the tier function then had no
/// configuration for would refuse the work one layer later, after the worker was already spawned.
pub fn sp1_min_available_vram_bytes(gpu: Sp1Gpu, total: Option<u64>, lean: Option<bool>) -> u64 {
    sp1_candidate_configs(gpu, total, None, lean)
        .last()
        .map(|(_, need)| need.saturating_add(SP1_VRAM_MARGIN))
        .unwrap_or(u64::MAX)
}

/// Environment variable naming the CUDA device a worker should drive.
///
/// A CONTRACT between the dispatcher and a worker that must not be given `CUDA_VISIBLE_DEVICES`,
/// which is why it lives here rather than on either side of it.
///
/// SP1 is the case. Its SDK sets `CUDA_VISIBLE_DEVICES` on the `sp1-gpu-server` child ITSELF, from
/// the id passed to `CudaProver::new_with_id`, and reaches that child over a per-device socket
/// `/tmp/sp1-cuda-<id>.sock`. `Command::env` overrides, and the id never comes from the worker's
/// environment — so setting `CUDA_VISIBLE_DEVICES` on the worker cannot reach the server and cannot
/// choose its card. The only thing that selects a device is the id handed to the SDK, and the only way
/// to get it there is to tell the worker.
///
/// It also has to be DISTINCT per worker. Two SP1 workers that both default to device 0 both start a
/// server for device 0, and the second unlinks and rebinds the shared socket — so both clients end up
/// on one server, on one card, double-booking its VRAM. That, not the pin, is what killed the earlier
/// attempt at per-card SP1 slots.
///
/// Absent means "let the SDK choose", which is device 0.
pub const CUDA_DEVICE_ID_ENV: &str = "ZKMINER_CUDA_DEVICE_ID";

/// The PCI address (`0000:01:00.0`) of the card a worker is pinned to, set by the dispatcher beside
/// the pin for a worker of an NVIDIA, AMD or Intel card (`gpu_env`). The miner checks it against
/// the worker's answer to `WorkerCommand::Devices` at every spawn: a pin is a vendor index, and the
/// cards are renumbered when one leaves the device list, so after that a respawned worker would run
/// on another slot's card.
pub const GPU_PCI_BUS_ID_ENV: &str = "ZKMINER_GPU_PCI_BUS_ID";

/// Marker in a spawn error meaning the worker SPOKE the protocol and deliberately
/// DECLINED: it can run, but it cannot prove on this host (e.g. an SP1 worker whose
/// `sp1-gpu-server` needs a CUDA runtime the host lacks).
///
/// This is categorically different from a transient spawn failure. A dead-but-eligible
/// slot is intentionally still "healthy" so a crashed worker respawns and claiming does
/// not stall -- but a decline will never succeed on retry, so advertising the backend
/// makes the miner claim jobs it must then release at a penalty. Callers match on this
/// to tell the two apart.
pub const WORKER_DECLINED: &str = "worker declined: cannot prove on this host";
/// What an SP1 worker says when its `sp1-gpu-server` cannot run here (it cannot start, or is not
/// this worker's build): at the handshake, where it declines SP1, and in the failure of a proof that
/// found it so before starting the server. The dispatcher then has a fresh worker's handshake, which
/// no guest has reached, decide whether the slot is declined. A guest can write this text too; it
/// only brings that check forward.
pub const SP1_SERVER_CANNOT_RUN: &str = "this sp1-gpu-server cannot run here";
/// The host has too little RAM free to start this proof right now.
///
/// A TYPED error, not a string marker. It used to be a `&str` embedded in an `anyhow` message and
/// matched with `contains`, which was wrong in both directions. The message the retry loop
/// classifies also carries a worker's `WorkerResponse::Error` text verbatim, and that text can come
/// from the guest ELF named by an on-chain job — so any submitter could have put this literal in a
/// guest panic and bought their job unbounded free retries. Conversely a `.context()` added anywhere
/// in the chain could have hidden it. A type cannot be forged by a message and cannot be lost by
/// wrapping: `anyhow::Error::downcast_ref` either finds it or it does not.
///
/// Callers must not treat this as worker ill-health. Doing so excluded a perfectly healthy slot,
/// burned every retry attempt inside a millisecond — the ledger is process-wide, so "retry on a
/// different GPU" fails identically — and then released the job at the penalty floor, which is
/// precisely the loss the memory gate exists to prevent. Wait for the host instead.
#[derive(Debug, Clone)]
pub struct HostMemoryShortage {
    /// Which memory was short: the operator's remedy differs (`HostMemoryKind`).
    pub kind: HostMemoryKind,
    /// Did a proof actually RUN before this was reported?
    ///
    /// `false` for an admission refusal, which costs a `/proc/meminfo` read: nothing was attempted,
    /// so the caller may wait and retry without spending an attempt.
    ///
    /// `true` for a worker OOM-killed mid-proof, where minutes of real work were done and then lost.
    /// Routing both through the "nothing was attempted" arm let a box that is simply too small run
    /// full proof attempts back to back until the lock deadline expired — `MAX_PROVE_ATTEMPTS`
    /// bypassed, the slot never excluded, the backend never retired, the concurrency slot held
    /// throughout — where before it failed three times and moved on.
    pub attempted: bool,
    /// Which slot was refused, e.g. `risc0:cuda:0`.
    pub slot_key: String,
    /// Bytes the proof was expected to need.
    pub needed: u64,
    /// Bytes already reserved by proofs in flight.
    pub reserved: u64,
    /// What was free of that memory at the moment of the refusal: free RAM (`MemAvailable`), what
    /// may still be committed (free commit plus page-file growth).
    pub available: u64,
}

/// Context on a `HostMemoryShortage` the WORKER reported (SP1 Metal's refused marker, which the
/// worker process writes): the wait is free as for any admission refusal, but the worker is the
/// process that runs the guest, so a release after it is not taken as the host's alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerReportedRefusal;

impl std::fmt::Display for WorkerReportedRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the worker reported it refused the proof while paused for memory")
    }
}

/// The memory a `HostMemoryShortage` ran short of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostMemoryKind {
    /// Physical memory.
    Ram,
    /// Windows commit: RAM plus the page files, which every allocation is charged against (most of
    /// a CUDA proof's is VRAM that is never in RAM). A larger page file adds it; RAM alone does not
    /// show it.
    Commit,
}

impl HostMemoryKind {
    /// The memory, as the operator knows it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Ram => "host RAM",
            Self::Commit => "commit (RAM plus page file)",
        }
    }

    /// The kind a worker that died of a host shortage ran out of: on Windows commit, which is what
    /// an allocation fails on (RAM short only pages out; `memory::windows_failure_is_host_shortage`),
    /// elsewhere RAM (the kernel's OOM killer).
    pub fn of_worker_death() -> Self {
        if cfg!(windows) {
            Self::Commit
        } else {
            Self::Ram
        }
    }
}

impl std::fmt::Display for HostMemoryShortage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
        let (needed, reserved, available) = (
            self.needed as f64 / GIB,
            self.reserved as f64 / GIB,
            self.available as f64 / GIB,
        );
        let slot = &self.slot_key;
        match self.kind {
            HostMemoryKind::Ram => write!(
                f,
                "host RAM is short for {slot}: needs ~{needed:.1} GiB (its worker's own holding \
                 counts toward it), {reserved:.1} GiB already reserved by proofs and measurements \
                 in flight, {available:.1} GiB available"
            ),
            HostMemoryKind::Commit => write!(
                f,
                "Windows commit (RAM plus page file) is short for {slot}: needs ~{needed:.1} GiB, \
                 {reserved:.1} GiB already reserved by proofs and measurements in flight, \
                 {available:.1} GiB can \
                 still be committed. RAM may be free: a larger page file adds commit"
            ),
        }
    }
}

impl std::error::Error for HostMemoryShortage {}

/// Context on an attempted `HostMemoryShortage` (Windows): by the miner's own reading the host ran
/// short of commit for something other than its processes, and the proof's own job stayed within
/// what it was charged. The attempt still counts (a worker can hold commit where the miner does not
/// see it), but it marks no one: the host's trouble is not the requester's or the program's. Only
/// the dispatcher constructs it.
#[derive(Debug, Clone, Copy)]
pub struct ShortageOutsideTheJob;

impl std::fmt::Display for ShortageOutsideTheJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the host ran short of commit for something other than the miner, with this proof \
             within what it was charged"
        )
    }
}

/// Context on a `HostMemoryShortage` refused only to keep memory for a job that has waited longer
/// for it (the dispatcher's memory line): the memory is there, but taking it would hold that job up.
#[derive(Debug, Clone, Copy)]
pub struct MemoryKeptForWaiter;

impl std::fmt::Display for MemoryKeptForWaiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the memory is kept for a job that has waited longer for it, and is due first"
        )
    }
}

/// Every worker/measure slot for a backend was BUSY (or down-and-not-revivable) when a cycle
/// measurement tried to run, so nothing was attempted.
///
/// Typed for the same reason as `HostMemoryShortage`: the caller (the measure path) must not mistake
/// pure scheduling contention for a bad program. It is TRANSIENT — no guest executed, so the
/// (program, input) must not be struck or negative-cached; the next tick retries when a slot frees.
#[derive(Debug, Clone)]
pub struct MeasureSlotsBusy {
    /// The backend whose measure/worker slots were all busy, e.g. `sp1`.
    pub backend: String,
    /// How many candidate slots were checked and found busy/unrevivable.
    pub slots: usize,
}

impl std::fmt::Display for MeasureSlotsBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "all {} '{}' measure/worker slot(s) busy, or down and not revivable; skipping cycle \
             measurement (transient)",
            self.slots, self.backend,
        )
    }
}

impl std::error::Error for MeasureSlotsBusy {}

/// The measure worker chosen for a sizing request (`Execute`, `ProgramId`) was already dead when the
/// request was SENT to it: the pipe was closed while the worker sat idle (an OOM kill or an operator's
/// kill between requests). Nothing ran, so nothing about the (program, input) is known; the dispatcher
/// has cleared the slot, so the next request revives it.
///
/// Typed so a caller can tell this from a worker that died DURING a request (which may be the
/// guest's doing, and stays an untyped error): `zkminer simulate` reports it `unavailable`, not a
/// strike-counted failure. Only the dispatcher's send-failure arms construct it, never from worker
/// text.
#[derive(Debug, Clone)]
pub struct MeasureWorkerGone {
    /// The slot whose worker was gone, e.g. `risc0:measure:0`.
    pub slot_key: String,
    /// The send error (the OS's text, e.g. "Broken pipe").
    pub message: String,
}

impl std::fmt::Display for MeasureWorkerGone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "measure worker {} was gone when the request was sent ({}); nothing ran (transient)",
            self.slot_key, self.message
        )
    }
}

impl std::error::Error for MeasureWorkerGone {}

/// The measure worker died DURING a `ProgramId` request: its pipe closed before it answered, and
/// not by the request's own watchdog (that is [`MeasureWallClockTimeout`]). The derivation is a pure
/// function of the ELF, so a death there is most often the ELF's doing (an image that balloons the
/// SDK past the worker's RSS guard, or past the host's memory); a host OOM that picked the worker
/// reads the same. Typed so a caller can remember the program for a while instead of downloading and
/// deriving it again for each of its jobs. Only the dispatcher's receive-failure arm constructs it.
#[derive(Debug, Clone)]
pub struct MeasureWorkerDied {
    /// The slot whose worker died, e.g. `sp1:measure:0`.
    pub slot_key: String,
    /// The receive error.
    pub message: String,
}

impl std::fmt::Display for MeasureWorkerDied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "measure worker {} died while deriving a program id ({})",
            self.slot_key, self.message
        )
    }
}

impl std::error::Error for MeasureWorkerDied {}

/// A worker answered a `ProgramId` request with `InvalidInput`: its SDK refused to derive a program
/// id from these bytes (risc0: not an ELF it can compute an image id for; SP1: `setup` failed on it).
/// Typed so a caller can tell the worker's verdict on the ELF from everything else that can fail
/// around it (no worker, a dead or OOM-killed one, an internal error) — those say nothing about the
/// program. The message carries SDK text derived from the ELF: never match on it.
#[derive(Debug, Clone)]
pub struct ProgramIdRefused {
    pub message: String,
}

impl std::fmt::Display for ProgramIdRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the worker refused to derive a program id: {}",
            self.message
        )
    }
}

impl std::error::Error for ProgramIdRefused {}

/// A cycle measurement's wall-clock watchdog SIGKILLed the worker because the guest did not finish
/// within the measure budget.
///
/// Typed on purpose (finding RH-round2/4): the measure path treats a genuine wall-clock timeout as
/// POSSIBLY transient (a feasible guest can miss the budget under transient host load) and gives it a
/// retry TTL rather than a permanent blacklist. That leniency MUST be driven by a dispatcher-generated
/// signal — the watchdog's `intentional_kill` — NOT by substring-matching the error text, because a
/// `WorkerResponse::Error` message carries guest-controlled bytes: a guest could panic with the phrase
/// "wall-clock watchdog" and forge the TTL, re-opening the perpetual re-measurement DoS the permanent
/// negative-cache exists to stop. Only the dispatcher's watchdog path constructs this error, so a
/// `downcast_ref` to it is an unforgeable "this was a real timeout" signal. Everything else — a guest
/// panic/trap, an image-id/vkey mismatch, a cap trip — stays permanent.
#[derive(Debug, Clone)]
pub struct MeasureWallClockTimeout {
    /// The slot whose worker the watchdog killed, e.g. `sp1:measure:0`.
    pub slot_key: String,
}

impl std::fmt::Display for MeasureWallClockTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cycle measurement timed out on {}: the guest did not finish within the measure budget \
             (wall-clock watchdog) — may be transient host load",
            self.slot_key,
        )
    }
}

impl std::error::Error for MeasureWallClockTimeout {}

/// A committed (claimed) proof reclaimed this in-flight pre-claim MEASUREMENT's resources by killing
/// its throwaway measure worker (dispatcher `preempt_measures_for_host`).
///
/// Typed, and TRANSIENT, for the same reason as `MeasureSlotsBusy`: nothing about the (program, input)
/// failed — the measurement was healthy and simply YIELDED to a bonded job on the marginal box where a
/// ~12 GiB measure and an ~18 GiB prove cannot co-fit in host RAM. A
/// measurement is speculative work with no collateral; a claimed proof is bonded and on a deadline, so
/// giving the proof priority is the correct resolution of that contention (finding RH-round3 residual
/// A — the "give the committed prove priority over the speculative measure" proper fix). The caller
/// MUST treat it exactly like `MeasureSlotsBusy`: NO strike, NO negative-cache, NO retry TTL — just
/// re-measure on a later tick once the proof has freed the resources.
///
/// Dispatcher-only and unforgeable: only the preemption path constructs it, never a
/// `WorkerResponse::Error` carrying guest-controlled text, so a `downcast_ref` to it cannot be forged
/// by a hostile guest to win the lenient transient treatment.
#[derive(Debug, Clone)]
pub struct MeasurePreempted {
    /// The measure slot whose worker a claimed proof killed to reclaim its resources, e.g.
    /// `sp1:measure:0`.
    pub slot_key: String,
}

impl std::fmt::Display for MeasurePreempted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cycle measurement on {} was preempted to free resources for a claimed proof (transient) \
             — it will be re-measured on a later tick",
            self.slot_key,
        )
    }
}

impl std::error::Error for MeasurePreempted {}

/// A measure worker could not be SET UP before a sizing request (`Execute`, `ProgramId`) ran on it:
/// SP1's measure worker builds its CPU prover once per spawn, and the dispatcher runs that setup
/// first, under its own bound, so the request's bound is the request's alone. The setup is the same
/// work whatever the program (no guest has run), so this is TRANSIENT like `MeasureSlotsBusy`: no
/// strike, no negative-cache, no retry TTL. The dispatcher has cleared the slot when the worker
/// died or was killed at the bound, so the next request revives it.
///
/// Dispatcher-only: only its setup path constructs it, never from a `WorkerResponse::Error`
/// carrying guest-controlled text, so a guest cannot forge it to win the lenient treatment.
#[derive(Debug, Clone)]
pub struct MeasureSetupFailed {
    /// The measure slot whose worker could not be set up, e.g. `sp1:measure:0`.
    pub slot_key: String,
    /// Why: past the bound, died, or the worker's own answer.
    pub message: String,
}

impl std::fmt::Display for MeasureSetupFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "measure worker {} could not be set up ({}); nothing ran (transient)",
            self.slot_key, self.message
        )
    }
}

impl std::error::Error for MeasureSetupFailed {}

/// Not enough of this card's VRAM is free for this backend to be given work on it.
///
/// Distinct from `HostMemoryShortage` (that is system RAM) and from a GPU OOM (that is the proof
/// having already failed). This one is an ADMISSION refusal: nothing ran, so it costs no attempt,
/// and the condition is usually transient — a desktop session, a browser with hardware acceleration,
/// someone else's CUDA job, or one of this miner's own workers of the other backend that could not be
/// recycled to make room yet — so the honest response is to try the other card and then wait; or,
/// when the obstacle is ours (`ours_in_the_way`), to come back to this card shortly.
///
/// Typed for the same reason as `HostMemoryShortage`: the caller must not mistake it for worker
/// ill-health, and `msg` embeds worker text that can originate in a submitter's guest ELF, so any
/// substring test would let a job buy itself free retries.
#[derive(Debug, Clone)]
pub struct GpuMemoryShortage {
    /// Which slot was refused, e.g. `sp1:cuda:0`.
    pub slot_key: String,
    /// VRAM held on that card by processes that are not ours, in bytes.
    pub foreign_bytes: u64,
    /// VRAM still held on that card by this miner's OTHER processes, in bytes: another backend's
    /// worker that was busy, memory of one recycled moments ago that had not come back yet, one still
    /// starting up, a worker pinned to another card holding a context on this one, or one not worth
    /// recycling because doing so would not have made room.
    ///
    /// Separate from `foreign_bytes` because the operator's remedy differs. Foreign VRAM is a
    /// desktop or someone else's job, which only they can close; this is ours.
    pub sibling_bytes: u64,
    /// What was actually free to this slot, in bytes: the card's total less its driver-reserved
    /// memory, `foreign_bytes` and `sibling_bytes`.
    pub available_bytes: u64,
    /// What this backend needs free before it may be given work, in bytes — or `None` when that is not
    /// known: a backend whose requirement nothing has measured, refused because our own worker still
    /// stood in the way.
    pub needed_bytes: Option<u64>,
    /// The obstacle is OURS and transient: another of this miner's workers on the card could not be
    /// recycled yet (its slot was busy), or the memory of one just torn down had not come back. The
    /// retry should come back to THIS card shortly rather than exclude it — it is often the only card
    /// that can take the job, and excluding it parked the job behind a long proof on the other card.
    pub ours_in_the_way: bool,
    /// Total VRAM of the card, in bytes, for the operator's benefit in the log line.
    pub total_bytes: u64,
    /// Not an admission refusal: the proof was STOPPED part-way, because Windows was moving this
    /// much of its memory off the full card (bytes), which slows a
    /// proof many times over. 0 for a refusal before the proof started. Either way the card is
    /// short of memory now, and the job is better tried where it fits.
    pub evicted_bytes: u64,
}

/// Foreign VRAM below this is driver bookkeeping, not an occupant: an idle card with nothing running
/// reads 1-2 MiB used. Telling the operator to close something over that would send them looking for
/// a process that does not exist.
const NOTABLE_FOREIGN_BYTES: u64 = 64 * MIB;

impl std::fmt::Display for GpuMemoryShortage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const MIB: f64 = 1024.0 * 1024.0;
        let mib = |b: u64| (b as f64 / MIB).round() as u64;
        let backend = self.slot_key.split(':').next().unwrap_or("this backend");
        let foreign = self.foreign_bytes >= NOTABLE_FOREIGN_BYTES;
        // Whatever the other figures do not account for is the driver's own reservation (or, rarely,
        // memory that came and went between readings).
        let reserved = self
            .total_bytes
            .saturating_sub(self.available_bytes)
            .saturating_sub(self.foreign_bytes)
            .saturating_sub(self.sibling_bytes);
        if self.evicted_bytes > 0 {
            write!(
                f,
                "{} was stopped part-way: Windows was moving {} MiB of its proof's memory off the \
                 full card",
                self.slot_key,
                mib(self.evicted_bytes),
            )?;
            if foreign {
                write!(
                    f,
                    " ({} MiB of the card's {} MiB is held by other processes)",
                    mib(self.foreign_bytes),
                    mib(self.total_bytes),
                )?;
            }
            return write!(
                f,
                ", which slows a proof many times over. The job runs again where it fits. Close \
                 whatever is using the card, or drive the display from another GPU."
            );
        }
        let mut held = Vec::new();
        if foreign {
            held.push(format!(
                "{} MiB is held by another process",
                mib(self.foreign_bytes)
            ));
        }
        if self.sibling_bytes > 0 {
            held.push(format!(
                "{} MiB is still held by this miner's other workers on the card",
                mib(self.sibling_bytes)
            ));
        }
        if held.is_empty() && reserved >= NOTABLE_FOREIGN_BYTES {
            held.push(format!("{} MiB is reserved by the driver", mib(reserved)));
        }
        write!(
            f,
            "{} has only {} MiB of its {} MiB VRAM free",
            self.slot_key,
            mib(self.available_bytes),
            mib(self.total_bytes),
        )?;
        let and = if held.is_empty() {
            " and".to_string()
        } else {
            format!(" -- {} -- and", held.join(" and "))
        };
        match self.needed_bytes {
            Some(needed) => write!(f, "{and} {backend} needs {} MiB.", mib(needed))?,
            None => write!(
                f,
                "{and} {backend} needs that memory freed before it can start."
            )?,
        }
        if self.needed_bytes.is_some() && !self.ours_in_the_way {
            write!(
                f,
                " It is not started below that, so it cannot run out of device memory part-way \
                 through a claimed job."
            )?;
        }
        // Each cause gets its own remedy: ours clears by itself; a foreign occupant only if closed.
        if self.ours_in_the_way && self.sibling_bytes > 0 {
            write!(f, " The memory of ours is temporary.")?;
        }
        if foreign {
            write!(
                f,
                " Close whatever is using the card, or drive the display from another GPU."
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for GpuMemoryShortage {}

/// The job's own deadline ran out: no retry on any GPU can beat it.
///
/// Typed for the same reason as `HostMemoryShortage`, and here the stakes are higher. The caller
/// treats this class as TERMINAL — zero retries, release immediately — and it used to be recognised
/// by `msg.contains("deadline cutoff") || msg.contains("job deadline reached")` against a string that
/// embeds a worker's `WorkerResponse::Error` text verbatim. That text can originate in the guest ELF
/// of a submitter's job, so a guest that panicked with the right words made its own provable job
/// terminal on the first attempt and collected the release penalty. The substring test was already a
/// tightening of a bare `contains("deadline")`; a type ends the class of bug.
#[derive(Debug, Clone)]
pub struct ProofDeadlineReached {
    /// Human-readable detail: which slot, how much budget was left, and at which stage.
    pub detail: String,
    /// Whether no proof of the job started before the refusal: no card could finish it in time by
    /// its estimate, or the time to start ran out while it waited. Such a refusal rests on this
    /// host's estimates and queue, never on what the guest did, so the caller does not blame the
    /// job's submitter for it.
    pub before_start: bool,
}

impl std::fmt::Display for ProofDeadlineReached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.detail)
    }
}

impl std::error::Error for ProofDeadlineReached {}

/// A proof failed and the WORKER said why, in its own `ErrorKind` field.
///
/// Typed for the reason `HostMemoryShortage` and `ProofDeadlineReached` are: the retry loop used to
/// decide "GPU out of memory, route to a bigger card" and "invalid proof, do not exclude this slot"
/// by searching a string that embeds the worker's message verbatim — and that message can carry text
/// from the guest ELF of an on-chain job. A guest panicking with `out of memory` steered its own
/// retry onto the largest card and set a VRAM floor; one panicking with `proof is invalid` suppressed
/// the slot exclusion so the retry landed back on the same card. The `kind` comes from the worker's
/// own classification of its own failure, which no guest can set.
#[derive(Debug, Clone)]
pub struct WorkerProofError {
    /// The worker's own classification.
    pub kind: ErrorKind,
    /// Which slot, e.g. `risc0:cuda:0`.
    pub slot_key: String,
    /// The worker's message. DIAGNOSTIC ONLY — may contain guest-controlled text, so nothing may
    /// branch on it.
    pub message: String,
}

impl WorkerProofError {
    /// Did the GPU run out of memory, so a bigger card might succeed?
    pub fn is_gpu_oom(&self) -> bool {
        matches!(self.kind, ErrorKind::ResourceExhausted)
    }

    /// Was the input or the proof itself rejected, so another card would fail the same way?
    pub fn is_invalid(&self) -> bool {
        matches!(self.kind, ErrorKind::InvalidInput)
    }

    /// Did the served ELF's verifying key / image id fail to match the job's `programId`? Then no job
    /// for this program can ever be proved: the caller should stop claiming the program, not retry.
    pub fn is_program_mismatch(&self) -> bool {
        matches!(self.kind, ErrorKind::ProgramMismatch)
    }

    /// Did a witness proof's input fail the bundle's length or hash? Then the retained `W` is
    /// corrupt: no card can prove it, and the bundle needs §15.2's handling.
    pub fn is_input_mismatch(&self) -> bool {
        matches!(self.kind, ErrorKind::InputMismatch)
    }

    /// Did the worker's typed cause say the job itself cannot be proven, by any card (v25)? Then one
    /// attempt is all it gets: see [`ErrorKind::JobUnprovable`].
    pub fn is_job_unprovable(&self) -> bool {
        matches!(self.kind, ErrorKind::JobUnprovable)
    }

    /// Did the worker's typed cause put the failure on the device (v25)? See [`ErrorKind::CardFault`].
    pub fn is_card_fault(&self) -> bool {
        matches!(self.kind, ErrorKind::CardFault)
    }
}

impl std::fmt::Display for WorkerProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "worker {} proof error ({:?}): {}",
            self.slot_key, self.kind, self.message
        )
    }
}

impl std::error::Error for WorkerProofError {}

/// True if a worker error message indicates a GPU out-of-memory / device
/// allocation failure (CUDA, HIP/ROCm or Level Zero/SYCL). Workers use this to tag such errors as
/// [`ErrorKind::ResourceExhausted`] so the dispatcher kills + respawns the worker
/// with a clean GPU context instead of reusing a wedged one. Match is
/// case-insensitive and covers the phrasings seen from the risc0/sp1 GPU stacks
/// (e.g. "witness generation failure: std::bad_alloc: cudaErrorMemoryAllocation:
/// out of memory").
pub fn is_gpu_oom(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    m.contains("out of memory")
        // sp1-gpu's own `CudaError::OutOfMemory`.
        || m.contains("out of gpu memory")
        || m.contains("bad_alloc")
        || m.contains("cudaerrormemoryallocation")
        || m.contains("cuda_error_out_of_memory")
        || m.contains("hiperroroutofmemory")
        || m.contains("hip_error_out_of_memory")
        || m.contains("cudamalloc")
        || m.contains("hsa_status_error_out_of_resources")
        // Level Zero and SYCL's Unified Runtime: ZE_RESULT_ERROR_OUT_OF_DEVICE_MEMORY,
        // UR_RESULT_ERROR_OUT_OF_DEVICE_MEMORY ("Native API returns: 39"), and SYCL's own wording.
        || m.contains("out_of_device_memory")
        || m.contains("out of device memory")
        // And their OUT_OF_RESOURCES (UR 40), which an Arc Pro B70 answers about as often as 39 at
        // a segment size too large for it (risc0 po2 22: "level_zero backend failed with error: 40
        // (UR_RESULT_ERROR_OUT_OF_RESOURCES)"); its device is then lost to that worker.
        || m.contains("ur_result_error_out_of_resources")
        || m.contains("ze_result_error_out_of_resources")
}

/// One program of a benchmark request: the worker proves its own build of the guest `name` on
/// `input`. The suite these come from is the miner's; see `crate::suite`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkProgramSpec {
    /// One of the BENCH_* names.
    pub name: String,
    /// The guest's input, as it reads it.
    pub input: Vec<u8>,
    /// Copied into the result row.
    pub weight: f64,
    /// Copied into the result row.
    pub precompile: bool,
    /// Also time the Groth16 wrap on this program (`BenchmarkEntry::wrap_secs`).
    pub measure_wrap: bool,
}

/// A single benchmark measurement from a worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkEntry {
    /// Must be one of the BENCH_* constants.
    pub program_name: String,
    /// Must be one of the BACKEND_* constants.
    pub prover_backend: String,
    pub cycles: u64,
    /// STARK proving time in seconds: execution, the core/segment proofs, and the recursion that
    /// folds them into ONE constant-size STARK (risc0's succinct receipt, SP1's compressed proof).
    ///
    /// Deliberately EXCLUDES two things. The Groth16 wrap, reported separately in `wrap_secs`,
    /// because it is a fixed cost — it proves a fixed circuit with a fixed, version-pinned proving
    /// key — while everything here scales with cycles. And per-program proving-key setup, which the
    /// SP1 worker caches per ELF in production and so pays once per program rather than per proof.
    ///
    /// This is the figure `throughput` divides by. Before protocol v4 it was core proving alone
    /// (risc0's composite receipt, SP1's Core mode) and, for SP1, included key setup.
    pub duration_secs: f64,
    /// Cycles per second over `duration_secs`: the STARK proving rate.
    pub throughput: f64,
    /// Weight in the zkOP/s blend.
    pub weight: f64,
    /// Whether this program uses zkVM precompile acceleration.
    pub precompile: bool,
    /// Seconds to turn the constant-size STARK into the Groth16 proof that is submitted on chain,
    /// or `None` when it was not measured for this program.
    ///
    /// risc0 measures it on every program, exactly, by staging one proof: composite, then `compress`
    /// to succinct, then `compress` to Groth16. SP1 cannot be staged from the client — the CUDA
    /// server runs the whole pipeline as one request — so it measures by DIFFERENCE, proving one
    /// program a second time in Groth16 mode and subtracting the compressed run, and does it once
    /// per slot: the wrap is fixed, and a second full proof per program would multiply the suite's
    /// run time against a per-slot benchmark timeout.
    pub wrap_secs: Option<f64>,
    /// The power state while this program was measured (protocol v12 of the macOS line, v17 since W11-ON37), or `None` when the worker
    /// cannot read one (non-Mac workers) or does not report it (`ZKMINER_POWER_STATE_IN_BENCH=0`).
    /// A state read reduced before or after the program counts ([`BenchPowerState::merge`]).
    #[serde(default)]
    pub power_state: Option<BenchPowerState>,
}

/// Revert knob for the power state in benchmarks (W7-M11): `0` makes the worker report none and
/// the host ignore any it gets, so a benchmark taken throttled is used as measured, as before.
pub const POWER_STATE_IN_BENCH_ENV: &str = "ZKMINER_POWER_STATE_IN_BENCH";

/// Whether [`POWER_STATE_IN_BENCH_ENV`] is off (`0`, `off` or `false`) in this process.
pub fn power_state_in_bench_off() -> bool {
    std::env::var(POWER_STATE_IN_BENCH_ENV).is_ok_and(|v| matches!(v.trim(), "0" | "off" | "false"))
}

/// The host's power state while a benchmark program ran (macOS: `NSProcessInfo` and IOKit, as the
/// risc0 Metal worker reads them). `None` fields could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BenchPowerState {
    /// Low Power Mode (`NSProcessInfo.isLowPowerModeEnabled`).
    pub low_power_mode: Option<bool>,
    /// The providing power source is the battery.
    pub on_battery: Option<bool>,
    /// `NSProcessInfo.thermalState`: 0 nominal, 1 fair, 2 serious, 3 critical.
    pub thermal: Option<u8>,
}

/// Windows: the power source and energy saver (`GetSystemPowerStatus`), as a benchmark row and the
/// host read them: `on_battery` when the AC line is off and a battery is present, `low_power_mode`
/// for energy saver (battery saver). `None` where the reading fails.
#[cfg(windows)]
pub fn windows_power_state() -> Option<BenchPowerState> {
    #[repr(C)]
    #[derive(Default)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
    }
    let mut status = SystemPowerStatus::default();
    // SAFETY: `status` is valid for writes of its size and outlives the call.
    if unsafe { GetSystemPowerStatus(&mut status) } == 0 {
        return None;
    }
    Some(windows_power_state_from(
        status.ac_line_status,
        status.battery_flag,
        status.system_status_flag,
    ))
}

/// [`windows_power_state`] from `SYSTEM_POWER_STATUS`'s `ACLineStatus` (0 offline, 1 online, 255
/// unknown), `BatteryFlag` (128: no system battery) and `SystemStatusFlag` (1: energy saver on).
pub fn windows_power_state_from(ac_line: u8, battery_flag: u8, status_flag: u8) -> BenchPowerState {
    const NO_SYSTEM_BATTERY: u8 = 128;
    BenchPowerState {
        low_power_mode: Some(status_flag == 1),
        on_battery: Some(ac_line == 0 && battery_flag & NO_SYSTEM_BATTERY == 0),
        thermal: None,
    }
}

/// `NSProcessInfo.thermalState` from which proving is throttled (serious). Fair is normal under
/// sustained load and does not count.
pub const THERMAL_THROTTLED: u8 = 2;

impl BenchPowerState {
    /// Why proving in this state is slower than the host's full speed, or `None` when nothing says
    /// so (unknown fields count as full speed).
    pub fn reduced(&self) -> Option<String> {
        let mut why = Vec::new();
        if self.low_power_mode == Some(true) {
            why.push("Low Power Mode");
        }
        if self.on_battery == Some(true) {
            why.push("on battery");
        }
        match self.thermal {
            Some(t) if t >= 3 => why.push("thermal critical"),
            Some(t) if t >= THERMAL_THROTTLED => why.push("thermal serious"),
            _ => {}
        }
        (!why.is_empty()).then(|| why.join(", "))
    }

    /// The worse of two readings, field by field (a reading of `true` or a higher thermal state
    /// wins; a known value wins over an unknown one): the state a program was measured under, from
    /// a reading before it and one after it.
    pub fn merge(self, other: BenchPowerState) -> BenchPowerState {
        let worst = |a: Option<bool>, b: Option<bool>| match (a, b) {
            (Some(x), Some(y)) => Some(x || y),
            (x, None) => x,
            (None, y) => y,
        };
        BenchPowerState {
            low_power_mode: worst(self.low_power_mode, other.low_power_mode),
            on_battery: worst(self.on_battery, other.on_battery),
            thermal: match (self.thermal, other.thermal) {
                (Some(x), Some(y)) => Some(x.max(y)),
                (x, None) => x,
                (None, y) => y,
            },
        }
    }
}

#[cfg(test)]
mod zkop_mix_tests {
    use super::*;

    fn entry(duration_secs: f64) -> BenchmarkEntry {
        BenchmarkEntry {
            program_name: BENCH_ZKOP_MIX.to_string(),
            prover_backend: BACKEND_SP1.to_string(),
            cycles: ZKOP_MIX_SP1_CYCLES,
            duration_secs,
            throughput: 0.0,
            weight: 0.0,
            precompile: false,
            wrap_secs: None,
            power_state: None,
        }
    }

    /// Plays back `times`, recording the iteration count of each call.
    fn measure(times: &[f64]) -> (Option<BenchmarkEntry>, Vec<u32>) {
        let mut calls = Vec::new();
        let mut times = times.iter();
        let result = measure_zkop_mix(|iterations| {
            calls.push(iterations);
            times.next().map(|secs| entry(*secs))
        });
        (result, calls)
    }

    #[test]
    fn a_setup_step_describes_its_bytes() {
        let step = |done, total| SetupStep {
            status: "Downloading".to_string(),
            done_bytes: done,
            total_bytes: total,
        };
        assert_eq!(
            step(Some(2_600_000_000), Some(6_200_000_000)).describe(),
            "Downloading: 2.6 of 6.2 GB (42%)"
        );
        assert_eq!(
            step(Some(2_600_000_000), None).describe(),
            "Downloading: 2.6 GB so far"
        );
        assert_eq!(step(None, None).describe(), "Downloading");
        assert_eq!(step(Some(7), Some(5)).fraction(), Some(1.0));
        assert_eq!(step(Some(1), Some(0)).fraction(), None);
    }

    #[test]
    fn a_gpu_scores_the_geometric_mean_of_its_zkvms_in_sp1_terms() {
        let close = |a: f64, b: f64| (a - b).abs() / b < 1e-9;
        // At the typical ratio, a card scores its SP1 figure.
        let typical = blended_zkops(Some(10e6), Some(10e6 / ZKOP_SP1_PER_RISC0)).unwrap();
        assert!(close(typical, 10e6), "{typical}");
        // Weaker at RISC Zero than typical: below its SP1 figure.
        let weak = blended_zkops(Some(10e6), Some(1.5e6)).unwrap();
        assert!(
            close(weak, (10e6 * 1.5e6 * ZKOP_SP1_PER_RISC0).sqrt()),
            "{weak}"
        );
        assert!(weak < 10e6);
        // Only the zkVMs it measured count.
        assert_eq!(blended_zkops(Some(10e6), None), Some(10e6));
        let risc0_only = blended_zkops(None, Some(2e6)).unwrap();
        assert!(close(risc0_only, 2e6 * ZKOP_SP1_PER_RISC0));
        assert_eq!(blended_zkops(None, None), None);
        assert_eq!(blended_zkops(Some(0.0), Some(f64::NAN)), None);
    }

    #[test]
    fn the_warm_up_is_small_and_not_scored() {
        let (result, calls) = measure(&[1000.0, 5.0, 6.0, 7.0]);
        assert_eq!(calls[0], ZKOP_MIX_WARMUP_ITERATIONS);
        assert_eq!(result.unwrap().duration_secs, 6.0);
    }

    #[test]
    fn a_fast_card_gets_three_runs_and_a_slow_outlier_is_ignored() {
        let (result, calls) = measure(&[1.0, 18.0, 24.7, 18.1]);
        assert_eq!(calls.len(), 4);
        assert_eq!(result.unwrap().duration_secs, 18.1);
    }

    #[test]
    fn a_slow_card_stops_after_one_run() {
        let (result, calls) = measure(&[10.0, 157.0, 157.0, 157.0]);
        assert_eq!(calls.len(), 2);
        assert_eq!(result.unwrap().duration_secs, 157.0);
    }

    #[test]
    fn two_runs_report_their_midpoint() {
        let (result, calls) = measure(&[4.0, 33.0, 35.0, 40.0]);
        assert_eq!(calls.len(), 3);
        let entry = result.unwrap();
        assert_eq!(entry.duration_secs, 34.0);
        assert_eq!(entry.throughput, ZKOP_MIX_SP1_CYCLES as f64 / 34.0);
    }

    #[test]
    fn a_failed_proof_produces_no_score() {
        assert!(measure(&[1.0, 18.0]).0.is_none());
    }

    #[test]
    fn a_zkop_is_one_sp1_cycle_of_the_program() {
        assert_eq!(
            zkops_from_stark_secs(10.0),
            ZKOP_MIX_SP1_CYCLES as f64 / 10.0
        );
        assert_eq!(zkops_from_stark_secs(0.0), 0.0);
        assert_eq!(zkops_from_stark_secs(f64::NAN), 0.0);
    }
}

#[cfg(test)]
mod sp1_metal_switch_tests {
    use super::{
        sp1_metal_chip_name, sp1_metal_default_chip, sp1_metal_default_enabled, Sp1MetalSource,
        Sp1MetalSwitch, SP1_METAL_DEFAULT_CHIPS, SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES,
        SP1_METAL_DEFAULT_UNVERIFIED_MARKERS,
    };

    const GIB: u64 = 1024 * 1024 * 1024;
    const M5_MAX: &str = "Apple M5 Max";

    /// The kill switch (SP1 Metal port KS1): the environment over the config over the default; a
    /// value that is neither on nor off is off. The default here is a 36 GB M5 Max's (on), a 24 GB
    /// M5 Max's and a 36 GB M5 Pro's (off) and an unknown host's (off);
    /// `the_default_is_on_only_for_an_m5_max_from_36_gib` covers every size and chip.
    #[test]
    fn the_environment_wins_then_the_config_then_the_default() {
        for (ram, chip) in [
            (Some(24 * GIB), Some(M5_MAX)),
            (Some(36 * GIB), Some(M5_MAX)),
            (Some(36 * GIB), Some("Apple M5 Pro")),
            (None, None),
        ] {
            let r = |env, config| Sp1MetalSwitch::resolve(env, config, ram, chip);
            let default = Sp1MetalSwitch {
                enabled: sp1_metal_default_enabled(ram, chip),
                source: Sp1MetalSource::Default {
                    host_ram: ram,
                    chip: chip.map(str::to_string),
                },
            };
            assert_eq!(r(None, None), default, "{ram:?} {chip:?}");
            assert_eq!(r(Some(""), None), default, "{ram:?} {chip:?}");
            assert_eq!(r(Some("  "), Some(true)).source, Sp1MetalSource::Config);
            for on in ["1", "true", "ON", " yes "] {
                assert_eq!(
                    r(Some(on), Some(false)),
                    Sp1MetalSwitch {
                        enabled: true,
                        source: Sp1MetalSource::Env
                    },
                    "{on:?} {ram:?} {chip:?}"
                );
            }
            for off in ["0", "false", "Off", "no"] {
                assert_eq!(
                    r(Some(off), Some(true)),
                    Sp1MetalSwitch {
                        enabled: false,
                        source: Sp1MetalSource::Env
                    },
                    "{off:?} {ram:?} {chip:?}"
                );
            }
            for typo in ["2", "enable", "tru", "\u{FFFD}"] {
                assert_eq!(
                    r(Some(typo), Some(true)),
                    Sp1MetalSwitch {
                        enabled: false,
                        source: Sp1MetalSource::InvalidEnv
                    },
                    "{typo:?} {ram:?} {chip:?}"
                );
            }
            assert!(r(None, Some(true)).enabled);
            assert!(!r(None, Some(false)).enabled);
            assert_eq!(r(None, Some(true)).env_value(), "1");
            assert_eq!(r(None, Some(false)).env_value(), "0");
            // Every reason names how to change it.
            assert!(r(Some("x"), None)
                .describe()
                .contains("neither on (1, true) nor off"));
            assert!(r(None, Some(false)).describe().contains("prover.sp1_metal"));
        }
    }

    /// Items KS1A and KS1B (owner decisions 2026-12-01): with nothing set, SP1 on Metal is on only
    /// on an M5 Max that is not an Ultra with at least 36 GiB of installed RAM, and off on every
    /// other chip or size; the explicit setting overrides it both ways; a host whose RAM or chip is
    /// not known (every host but a Mac) keeps the old default, off.
    #[test]
    fn the_default_is_on_only_for_an_m5_max_from_36_gib() {
        assert_eq!(SP1_METAL_DEFAULT_MIN_HOST_RAM_BYTES, 36 * GIB);
        // The SP1 fork's verified-chip list and markers (`sys/src/metal/entry.rs`).
        assert_eq!(SP1_METAL_DEFAULT_CHIPS, &["Apple M5 Max"]);
        assert_eq!(SP1_METAL_DEFAULT_UNVERIFIED_MARKERS, &["Ultra"]);
        let forced_on = [
            (Some("1"), None),
            (Some("1"), Some(false)),
            (None, Some(true)),
        ];
        let forced_off = [
            (Some("0"), None),
            (Some("0"), Some(true)),
            (None, Some(false)),
        ];
        // An M5 Max below 36 GiB: off, the RAM is the reason.
        for gib in [8, 16, 18, 24, 32] {
            let ram = Some(gib * GIB);
            let s = Sp1MetalSwitch::resolve(None, None, ram, Some(M5_MAX));
            assert!(!s.enabled, "{gib} GiB");
            assert_eq!(s.env_value(), "0");
            let why = s.describe();
            assert!(
                why.contains(&format!("this Mac has {gib} GiB (below 36 GiB)")),
                "{why}"
            );
            assert!(why.contains("this Mac's chip is Apple M5 Max,"), "{why}");
            assert!(
                why.contains("only on an Apple M5 Max (not an Ultra)"),
                "{why}"
            );
            assert!(why.contains("ZKMINER_SP1_METAL=1"), "{why}");
            // `1` forces it on (the worker's own 24 GB rule and 16/18 GB refusal still apply).
            for (env, config) in forced_on {
                assert!(
                    Sp1MetalSwitch::resolve(env, config, ram, Some(M5_MAX)).enabled,
                    "{gib} GiB"
                );
            }
        }
        // An M5 Max from 36 GiB: on.
        for gib in [36, 48, 64, 96, 128] {
            let ram = Some(gib * GIB);
            let s = Sp1MetalSwitch::resolve(None, None, ram, Some(M5_MAX));
            assert!(s.enabled, "{gib} GiB");
            assert_eq!(s.env_value(), "1");
            let why = s.describe();
            assert!(
                why.contains(&format!("this Mac has {gib} GiB (at least 36 GiB)")),
                "{why}"
            );
            assert!(
                why.contains("on by default only on an Apple M5 Max"),
                "{why}"
            );
            assert!(why.contains("ZKMINER_SP1_METAL=0"), "{why}");
            // `0` forces it off.
            for (env, config) in forced_off {
                assert!(
                    !Sp1MetalSwitch::resolve(env, config, ram, Some(M5_MAX)).enabled,
                    "{gib} GiB"
                );
            }
            // A typo is off, whatever the RAM.
            assert!(!Sp1MetalSwitch::resolve(Some("enable"), None, ram, Some(M5_MAX)).enabled);
        }
        // Every other chip, at every size from 36 GiB: off, the chip is the reason; `1` still
        // forces it on.
        let others = [
            ("Apple M5 Max Ultra", "an Ultra chip is not covered"),
            ("Apple M5 Ultra", "not an Apple M5 Max"),
            ("Apple M5", "not an Apple M5 Max"),
            ("Apple M5 Pro", "not an Apple M5 Max"),
            ("Apple M4 Max", "not an Apple M5 Max"),
            ("Apple M4 Pro", "not an Apple M5 Max"),
            ("Apple M3 Max", "not an Apple M5 Max"),
            ("Apple M3 Ultra", "not an Apple M5 Max"),
            ("Apple M2 Ultra", "not an Apple M5 Max"),
            ("Apple M2 Max", "not an Apple M5 Max"),
            ("Apple M1 Max", "not an Apple M5 Max"),
            ("Apple M1 Ultra", "not an Apple M5 Max"),
            ("Apple M1", "not an Apple M5 Max"),
            (
                "Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz",
                "not an Apple M5 Max",
            ),
        ];
        for (chip, why_chip) in others {
            assert!(!sp1_metal_default_chip(chip), "{chip}");
            for gib in [36, 48, 64, 96, 128] {
                let ram = Some(gib * GIB);
                let s = Sp1MetalSwitch::resolve(None, None, ram, Some(chip));
                assert!(!s.enabled, "{chip} {gib} GiB");
                let why = s.describe();
                assert!(
                    why.contains(&format!("this Mac's chip is {chip} ({why_chip})")),
                    "{why}"
                );
                assert!(
                    why.contains(&format!("this Mac has {gib} GiB (at least 36 GiB)")),
                    "{why}"
                );
                assert!(why.contains("ZKMINER_SP1_METAL=1"), "{why}");
                for (env, config) in forced_on {
                    assert!(
                        Sp1MetalSwitch::resolve(env, config, ram, Some(chip)).enabled,
                        "{chip} {gib} GiB"
                    );
                }
            }
        }
        // The chip rule is a prefix with the Ultra word left out, as in the fork.
        assert!(sp1_metal_default_chip("Apple M5 Max"));
        assert!(sp1_metal_default_chip(" Apple M5 Max "));
        assert!(!sp1_metal_default_chip("Apple M5 Maximal Ultra"));
        assert!(!sp1_metal_default_chip(""));
        // The boundary is the byte.
        assert!(sp1_metal_default_enabled(Some(36 * GIB), Some(M5_MAX)));
        assert!(!sp1_metal_default_enabled(Some(36 * GIB - 1), Some(M5_MAX)));
        // An unknown chip (the brand string could not be read, or is empty): off.
        for chip in [None, Some(""), Some("  ")] {
            let s = Sp1MetalSwitch::resolve(None, None, Some(64 * GIB), chip);
            assert!(!s.enabled, "{chip:?}");
            assert!(
                s.describe().contains("chip is not known"),
                "{}",
                s.describe()
            );
        }
        // Not a Mac (no RAM figure, no chip): off, as before KS1A; the environment still decides.
        let other = Sp1MetalSwitch::resolve(None, None, None, None);
        assert!(!other.enabled);
        assert!(
            other.describe().contains("memory is not known"),
            "{}",
            other.describe()
        );
        assert!(Sp1MetalSwitch::resolve(Some("1"), None, None, None).enabled);
        assert!(!Sp1MetalSwitch::resolve(None, None, None, Some(M5_MAX)).enabled);
    }

    /// Item KS1B: the chip override can simulate another chip on an M5 Max (off), and cannot make
    /// another chip pass for an M5 Max.
    #[test]
    fn the_chip_override_can_only_turn_the_default_off() {
        let m = Some(M5_MAX);
        assert_eq!(sp1_metal_chip_name(m, None).as_deref(), m);
        assert_eq!(sp1_metal_chip_name(m, Some("")).as_deref(), m);
        assert_eq!(
            sp1_metal_chip_name(m, Some("Apple M5 Pro")).as_deref(),
            Some("Apple M5 Pro")
        );
        assert_eq!(
            sp1_metal_chip_name(m, Some(" Apple M5 Max Ultra ")).as_deref(),
            Some("Apple M5 Max Ultra")
        );
        assert_eq!(
            sp1_metal_chip_name(Some("Apple M3 Max"), Some(M5_MAX)).as_deref(),
            Some("Apple M3 Max"),
            "never raised"
        );
        assert_eq!(
            sp1_metal_chip_name(Some("Apple M3 Max"), Some("Apple M1")).as_deref(),
            Some("Apple M1")
        );
        assert_eq!(
            sp1_metal_chip_name(None, Some(M5_MAX)),
            None,
            "never raised"
        );
        assert_eq!(
            sp1_metal_chip_name(None, Some("Apple M2")).as_deref(),
            Some("Apple M2")
        );
        assert_eq!(sp1_metal_chip_name(Some(" "), None), None);
    }
}

#[cfg(test)]
mod tests {

    /// The cards the tests size: `memory.total` (or amdgpu's, or xe's) for each.
    const RTX4090: Option<u64> = Some(24_564 * super::MIB);
    const RTX5080: Option<u64> = Some(16_303 * super::MIB);
    const RTX4070: Option<u64> = Some(12_282 * super::MIB);
    const RTX5090: Option<u64> = Some(32_607 * super::MIB);
    const RX7900XTX: Option<u64> = Some(24_560 * super::MIB);
    const ARC_B70: Option<u64> = Some(32_620 * super::MIB);
    const ARC_B580: Option<u64> = Some(12_216 * super::MIB);
    const RX9070XT: Option<u64> = Some(16_304 * super::MIB);

    use super::Sp1Gpu::{Cuda, Intel, Rocm};

    /// Every card class the tables distinguish, and a card whose total is not given.
    const CARDS: [(super::Sp1Gpu, Option<u64>); 10] = [
        (Cuda, RTX4090),
        (Cuda, RTX5080),
        (Cuda, RTX4070),
        (Cuda, RTX5090),
        (Rocm, RX7900XTX),
        (Rocm, RX9070XT),
        (Intel, ARC_B70),
        (Intel, ARC_B580),
        (Cuda, None),
        (Rocm, None),
    ];

    #[test]
    fn the_server_runs_its_savers_on_cards_it_accepts_up_to_16_gib() {
        const MIB: u64 = 1 << 20;
        assert!(!super::sp1_savers_are_the_default(10 * 1024 * MIB));
        assert!(super::sp1_savers_are_the_default(11_264 * MIB));
        assert!(super::sp1_savers_are_the_default(12_282 * MIB));
        assert!(super::sp1_savers_are_the_default(16 * 1024 * MIB));
        assert!(!super::sp1_savers_are_the_default(24_564 * MIB));
    }

    #[test]
    fn the_server_runs_its_savers_by_itself_on_small_cards() {
        use super::sp1_fork_lean_for_total_vram as lean;
        const MIB: u64 = 1 << 20;
        assert!(lean(Cuda, 12_282 * MIB));
        assert!(lean(Cuda, 16 * 1024 * MIB));
        assert!(!lean(Cuda, 24_564 * MIB));
        assert!(lean(Rocm, 16 * 1024 * MIB));
        assert!(!lean(Rocm, 24 * 1024 * MIB));
        // Intel keeps a 16 GB card's LDEs, and drops them on a 12 GB one.
        assert!(!lean(Intel, 16 * 1024 * MIB));
        assert!(lean(Intel, 12 * 1024 * MIB));
    }

    #[test]
    fn a_capped_card_is_planned_a_tier_step_slower_per_tier_lost() {
        let f = super::SP1_TIER_STEP_RATE_FACTOR;
        // A 12 GB card ran at 268M, the server's own tier: one step.
        assert_eq!(
            super::sp1_rate_factor_for_cap(134_217_728, Cuda, RTX4070),
            f
        );
        assert_eq!(
            super::sp1_rate_factor_for_cap(268_435_456, Cuda, RTX4070),
            1.0
        );
        // A 24 GB card's worker runs at most the largest measured threshold, 268M (its server would
        // run 285M, but the worker is sized from its free VRAM): capped at 134M is one step, at 268M
        // none.
        assert_eq!(
            super::sp1_rate_factor_for_cap(268_435_456, Cuda, RTX4090),
            1.0
        );
        assert_eq!(
            super::sp1_rate_factor_for_cap(134_217_728, Cuda, RTX4090),
            f
        );
        // The XTX's runs at its server's 285M: 268M is a sixteenth smaller, a share of a step (2%),
        // and 134M a little more than one.
        let xtx = |cap| super::sp1_rate_factor_for_cap(cap, Rocm, RX7900XTX);
        assert_eq!(xtx(285_212_672), 1.0);
        assert!(
            (xtx(268_435_456) - 0.98).abs() < 0.005,
            "{}",
            xtx(268_435_456)
        );
        assert!(xtx(134_217_728) < f && xtx(134_217_728) > f * 0.97);
        // The B70's runs at its server's 402M: 268M is 0.58 of a halving below it, planned 13% slower
        // (8% measured), and 134M 1.58 halvings.
        let b70 = |cap| super::sp1_rate_factor_for_cap(cap, Intel, ARC_B70);
        assert_eq!(b70(402_653_184), 1.0);
        assert!(
            (b70(268_435_456) - 0.871).abs() < 0.005,
            "{}",
            b70(268_435_456)
        );
        assert!(b70(134_217_728) < f && b70(134_217_728) > f * f);
        assert_eq!(super::sp1_rate_factor_for_cap(134_217_728, Cuda, None), f);
        // A recorded cap is never below the smallest threshold measured for its card (67M only on a
        // 16 GB AMD card under Windows, 134M on every other), and garbage is no cap.
        let rtx4070 = Some(12_282 * super::MIB);
        assert_eq!(
            super::sp1_card_cap(Some("0"), Cuda, rtx4070),
            Some(134_217_728)
        );
        assert_eq!(
            super::sp1_card_cap(Some("1000"), Intel, ARC_B70),
            Some(134_217_728)
        );
        assert_eq!(
            super::sp1_card_cap(Some("0"), Cuda, None),
            Some(134_217_728)
        );
        let xt = super::sp1_card_cap(Some("0"), Rocm, RX9070XT);
        if cfg!(windows) {
            assert_eq!(xt, Some(67_108_864));
        } else {
            assert_eq!(xt, Some(134_217_728));
        }
        assert_eq!(
            super::sp1_card_cap(Some("268435456"), Cuda, rtx4070),
            Some(268_435_456)
        );
        assert_eq!(super::sp1_card_cap(Some("x"), Cuda, rtx4070), None);
        assert!(super::is_gpu_oom("Proving failed: out of GPU memory"));
    }

    #[test]
    fn an_sp1_worker_that_ran_out_is_lowered_one_measured_tier() {
        let below = super::sp1_tier_below;
        assert_eq!(below(Some(268_435_456), Cuda, RTX4070), Some(134_217_728));
        // Lean or full, 268M is one threshold: the 4090 is lowered to 134M.
        assert_eq!(below(Some(268_435_456), Cuda, RTX4090), Some(134_217_728));
        // The B70 that ran out at its server's 402M, as predicted or as nothing bounded it, is lowered
        // to 268M, the next it has measured.
        assert_eq!(below(Some(402_653_184), Intel, ARC_B70), Some(268_435_456));
        assert_eq!(below(None, Intel, ARC_B70), Some(268_435_456));
        assert_eq!(below(None, Rocm, RX7900XTX), Some(285_212_672));
        // Already at the smallest: nothing lower has been measured.
        assert_eq!(below(Some(134_217_728), Cuda, RTX4070), None);
        // Unbounded (the server's own tier): the largest measured.
        assert_eq!(below(None, Cuda, None), Some(268_435_456));
        // Between tiers (an operator-shaped or host-bounded value): the next measured below it.
        assert_eq!(below(Some(200_000_000), Cuda, RTX4070), Some(134_217_728));
    }

    #[test]
    fn the_small_card_savers_are_off_only_when_set_to_off() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert!(!super::sp1_small_card_savers_off(env(&[])));
        assert!(!super::sp1_small_card_savers_off(env(&[(
            "SP1_GPU_DROP_LDES",
            "1"
        )])));
        // The server reads anything else as unset, so keeps its default (on).
        assert!(!super::sp1_small_card_savers_off(env(&[(
            "SP1_GPU_DROP_LDES",
            "no"
        )])));
        assert!(super::sp1_small_card_savers_off(env(&[(
            "SP1_GPU_DROP_LDES",
            "0"
        )])));
        assert!(super::sp1_small_card_savers_off(env(&[(
            "SP1_GPU_RECOMPUTE_FIRST_LAYER",
            "false"
        )])));
        // The operator's savers, as the worker leaves them and the tables read them: lean when the
        // server then runs both, a saver left unset running as its default for the card; half lean
        // is sized full, the larger need.
        let lean = |pairs, gpu, total| super::sp1_operator_lean(env(pairs), gpu, total);
        let both: &'static [(&'static str, &'static str)] = &[
            ("SP1_GPU_DROP_LDES", "1"),
            ("SP1_GPU_RECOMPUTE_FIRST_LAYER", "true"),
        ];
        let drop_on: &'static [(&'static str, &'static str)] = &[("SP1_GPU_DROP_LDES", "1")];
        let drop_off: &'static [(&'static str, &'static str)] = &[("SP1_GPU_DROP_LDES", "0")];
        let recompute_on: &'static [(&'static str, &'static str)] =
            &[("SP1_GPU_RECOMPUTE_FIRST_LAYER", "1")];
        for (gpu, total) in CARDS {
            assert_eq!(lean(&[], gpu, total), None, "{gpu:?} {total:?}");
            assert_eq!(lean(both, gpu, total), Some(true), "{gpu:?} {total:?}");
            assert_eq!(lean(drop_off, gpu, total), Some(false), "{gpu:?} {total:?}");
        }
        // One saver on, the other at the server's default: on for a 12-16 GB card, so lean there,
        // as the server runs it (and as main accepted a 4070 with it); off above, so half, full.
        assert_eq!(lean(drop_on, Cuda, RTX4070), Some(true));
        assert_eq!(lean(drop_on, Cuda, RTX5080), Some(true));
        assert_eq!(lean(drop_on, Cuda, RTX4090), Some(false));
        assert_eq!(lean(drop_on, Rocm, RX7900XTX), Some(false));
        // Intel keeps the LDEs of a 16 GB card (A770) by default, drops them on a 12 GB one (B580).
        assert_eq!(
            lean(recompute_on, Intel, Some(16_288 * super::MIB)),
            Some(false)
        );
        assert_eq!(lean(recompute_on, Intel, ARC_B580), Some(true));
        // A card of unknown size: an unset saver counts as off.
        assert_eq!(lean(drop_on, Cuda, None), Some(false));
        // A value the server does not read leaves that saver unset.
        assert_eq!(lean(&[("SP1_GPU_DROP_LDES", "yes")], Cuda, RTX4070), None);
        assert_eq!(
            lean(
                &[
                    ("SP1_GPU_DROP_LDES", "yes"),
                    ("SP1_GPU_RECOMPUTE_FIRST_LAYER", "0")
                ],
                Cuda,
                RTX4070
            ),
            Some(false)
        );
    }

    /// Each table is in [`super::Sp1Config`]'s order, largest first, and every entry needs strictly
    /// less than the one above it. The dispatcher compares configurations by that order (`then > now`
    /// is a worker sized for more than the card now has), so an entry below another that needed MORE
    /// would be one the worker could never pick, and would invert that comparison.
    #[test]
    fn each_sp1_table_is_largest_first_and_needs_fall_down_it() {
        for (gpu, total) in CARDS {
            let table = super::sp1_measured_configs(gpu, total, None);
            assert!(
                !table.configs.is_empty(),
                "{gpu:?} {total:?} has no measured configuration"
            );
            for pair in table.configs.windows(2) {
                assert!(
                    pair[0].0 > pair[1].0,
                    "{gpu:?}: {} above {}",
                    pair[0].0,
                    pair[1].0
                );
                assert!(
                    pair[0].1 > pair[1].1,
                    "{gpu:?}: {} needs no more than {}",
                    pair[0].0,
                    pair[1].0
                );
            }
            // Nothing above 268M but the servers' own tiers measured on their cards: the XTX's 285M
            // and the B70's 402M.
            for (c, _) in table.configs {
                assert!(
                    c.threshold <= 268_435_456
                        || (gpu == Rocm && c.threshold == 285_212_672)
                        || (gpu == Intel && c.threshold == 402_653_184),
                    "{gpu:?}: {c} is above any threshold measured"
                );
            }
            // The smallest is 134M on every card but a 16 GB AMD one under Windows, whose 67M is the
            // smallest measured anywhere: a recorded cap may only floor at that.
            let smallest = table.configs.last().unwrap().0.threshold;
            if cfg!(windows) && gpu == Rocm && total == RX9070XT {
                assert_eq!(smallest, super::sp1_smallest_measured_threshold());
            } else {
                assert_eq!(smallest, 134_217_728, "{gpu:?} {total:?}");
            }
            assert!(smallest >= super::sp1_smallest_measured_threshold());
        }
    }

    /// The configuration must never be one whose MEASURED need does not fit, and must grow with the
    /// room, never shrink.
    #[test]
    fn the_sp1_configuration_only_picks_one_that_fits() {
        use super::{sp1_config_for_available_vram as config, Sp1Config, MIB};
        const GIB: u64 = 1024 * 1024 * 1024;
        for (gpu, total) in CARDS {
            let mut prev: Option<Sp1Config> = None;
            for mib in (0..=49_152u64).step_by(64) {
                let got = config(gpu, total, mib * MIB, None, None);
                if let Some(c) = got {
                    let need = super::sp1_vram_required(gpu, total, c, None).expect("measured");
                    assert!(
                        need <= mib * MIB,
                        "{gpu:?}: {c} needs {need} with {mib} MiB free"
                    );
                    assert!(c.threshold <= 402_653_184);
                }
                assert!(
                    got >= prev,
                    "{gpu:?}: the configuration fell as free VRAM grew, at {mib} MiB"
                );
                prev = got;
            }
        }
        // Empty 24 GB-class cards and the B70 run the largest measured configuration, full: the XTX
        // and the B70 their servers' own 285M and 402M, the faster there, until less than it needs is
        // free.
        assert_eq!(
            config(Cuda, RTX4090, 23 * GIB, None, None),
            Some(Sp1Config::full(268_435_456))
        );
        assert_eq!(
            config(Intel, ARC_B70, 23 * GIB, None, None),
            Some(Sp1Config::full(402_653_184))
        );
        assert_eq!(
            config(Rocm, RX7900XTX, 23 * GIB, None, None),
            Some(Sp1Config::full(285_212_672))
        );
        assert_eq!(
            config(Rocm, RX7900XTX, (19_185 + 512) * MIB, None, None),
            Some(Sp1Config::full(285_212_672))
        );
        assert_eq!(
            config(Rocm, RX7900XTX, (19_185 + 511) * MIB, None, None),
            Some(Sp1Config::full(268_435_456))
        );
        // One that ran out at 285M is lowered to 268M, which proved with less free.
        assert_eq!(
            super::sp1_tier_below(Some(285_212_672), Rocm, RX7900XTX),
            Some(268_435_456)
        );
        // THE REGRESSION THIS GUARDS (2026-11-24): a 24 GB card with an idle risc0 worker's 7.4 GiB
        // Groth16 cache beside it. The XTX's SP1 worker ran 268M full in the 17.1 GiB left and ran out
        // of memory in every proof; the 4090's did the same at 18,024 MiB free. There 268M runs lean.
        assert_ne!(
            config(Rocm, RX7900XTX, 17_137 * MIB, None, None),
            Some(Sp1Config::full(268_435_456))
        );
        assert_eq!(
            config(Cuda, RTX4090, 18_024 * MIB, None, None),
            Some(Sp1Config::lean(268_435_456))
        );
        // Below the smallest measured configuration there is nothing to offer.
        for (gpu, total) in CARDS {
            assert_eq!(config(gpu, total, 7 * GIB, None, None), None);
        }
    }

    /// A CUDA card of 16 GiB or less has its own table: the server runs lean there by itself, and a
    /// larger card's figures would refuse a 12 GB card that proves at 268M (measured on an RTX 4070).
    #[test]
    fn a_16gb_or_smaller_card_is_sized_by_its_own_measurements() {
        use super::{sp1_config_for_available_vram as config, Sp1Config, MIB};
        let tier = |available, total| config(Cuda, total, available, None, None);
        // An idle 4070: its total less the driver's 272 MiB reservation. 268M peaked at 11,377 MiB.
        assert_eq!(
            tier(12_010 * MIB, RTX4070),
            Some(Sp1Config::lean(268_435_456))
        );
        // 1.5 GiB of it taken (a test allocation standing in for a display): 268M spilled into
        // system memory there, so 134M, whose peak (the wrap's) was 8,655 MiB.
        assert_eq!(
            tier(10_337 * MIB, RTX4070),
            Some(Sp1Config::lean(134_217_728))
        );
        assert_eq!(
            tier((8_655 + 512) * MIB, RTX4070),
            Some(Sp1Config::lean(134_217_728))
        );
        assert_eq!(tier((8_655 + 512) * MIB - 1, RTX4070), None);
        // A 5080 is a 16 GB card to the server too: an idle one (less its 423 MiB) takes 268M.
        assert_eq!(
            tier(15_880 * MIB, RTX5080),
            Some(Sp1Config::lean(268_435_456))
        );
        // Exactly 16 GiB is still a 16 GB card; a byte more is a 24 GB-class one, which needs more:
        // 12 GiB free there is a little short of 134M full (11,880 MiB and the margin).
        assert_eq!(
            tier(12 * 1024 * MIB, Some(16 * 1024 * MIB)),
            Some(Sp1Config::lean(268_435_456))
        );
        assert_eq!(
            tier(12 * 1024 * MIB, Some(16 * 1024 * MIB + 1)),
            Some(Sp1Config::lean(134_217_728))
        );
        // A 5090 (32 GB class, measured under Windows): 268M full needs 22,944 MiB.
        assert_eq!(
            tier(23_456 * MIB, RTX5090),
            Some(Sp1Config::full(268_435_456))
        );
        assert_eq!(
            tier(23_455 * MIB, RTX5090),
            Some(Sp1Config::full(134_217_728))
        );
    }

    /// A card nothing has measured — a 16 GB AMD card off Windows, a 12 GB Intel one, one whose total
    /// is not given — keeps the v6.0.0 figures, and its savers are its server's.
    #[test]
    fn an_unmeasured_card_keeps_the_other_servers_figures_and_its_own_savers() {
        use super::{sp1_config_for_available_vram as config, sp1_worker_sizing as sizing, MIB};
        const GIB: u64 = 1024 * 1024 * 1024;
        // Under Windows the 16 GB AMD card is measured (`a_16_gb_amd_card_under_windows_steps_to_67m`).
        let rx9070 = if cfg!(windows) { None } else { RX9070XT };
        assert_eq!(
            config(Rocm, rx9070, 16 * GIB, None, None).map(|c| c.threshold),
            Some(134_217_728)
        );
        assert_eq!(config(Cuda, None, 12 * GIB, None, None), None);
        assert_eq!(config(Intel, ARC_B580, 12 * GIB, None, None), None);
        // Its server's savers, as predicted: on for a 16 GB AMD card.
        assert_eq!(
            config(Rocm, RX9070XT, 16 * GIB, None, None).map(|c| c.lean),
            Some(true)
        );
        // And the worker sets the threshold only, off Windows.
        if !cfg!(windows) {
            assert_eq!(
                sizing(Rocm, RX9070XT, None, Some(16 * GIB), None),
                Some((134_217_728, None))
            );
        }
        // A CUDA card of 16 GiB or less with the operator's savers off is sized by these figures too:
        // its own table measured them on.
        assert_eq!(
            config(Cuda, RTX4070, 12_010 * MIB, None, Some(false)),
            None,
            "15,604 MiB for 134M with its savers off, more than the card"
        );
    }

    /// A 16 GB AMD card under Windows proves at 134M when nothing else holds its memory and steps down
    /// to 67M when a 134M proof runs out, the only card that does; off Windows it keeps 134M as its
    /// smallest.
    #[test]
    fn a_16_gb_amd_card_under_windows_steps_to_67m() {
        use super::{sp1_config_for_available_vram as config, sp1_tier_below as below, Sp1Config};
        use super::{MIB, SP1_VRAM_MARGIN};
        let ran_out_at_134m = below(Some(134_217_728), Rocm, RX9070XT);
        if !cfg!(windows) {
            assert_eq!(ran_out_at_134m, None);
            return;
        }
        assert_eq!(ran_out_at_134m, Some(67_108_864));
        assert_eq!(
            below(Some(67_108_864), Rocm, RX9070XT),
            None,
            "the smallest"
        );
        // The server's own tier on the card (268M) steps to 134M first.
        assert_eq!(below(None, Rocm, RX9070XT), Some(134_217_728));
        // No other card steps below 134M.
        for (gpu, total) in CARDS {
            if (gpu, total) != (Rocm, RX9070XT) {
                assert_eq!(
                    below(Some(134_217_728), gpu, total),
                    None,
                    "{gpu:?} {total:?}"
                );
            }
        }
        // Where the miner reads no free figure (an AMD card under Windows), the worker takes the
        // card's total as free: the card to itself, at 134M.
        assert_eq!(
            config(Rocm, RX9070XT, RX9070XT.unwrap(), None, None),
            Some(Sp1Config::lean(134_217_728))
        );
        // An idle 9070 XT as Windows reads it: 15,977 MiB, 4 in use.
        assert_eq!(
            config(Rocm, RX9070XT, (15_977 - 4) * MIB, None, None),
            Some(Sp1Config::lean(134_217_728))
        );
        // By what is free, where that is known.
        let free = |mib: u64| mib * MIB + SP1_VRAM_MARGIN;
        assert_eq!(
            config(Rocm, RX9070XT, free(15_361), None, None),
            Some(Sp1Config::lean(134_217_728))
        );
        assert_eq!(
            config(Rocm, RX9070XT, free(15_360), None, None),
            Some(Sp1Config::lean(67_108_864))
        );
        assert_eq!(config(Rocm, RX9070XT, free(14_208), None, None), None);
        // A 134M proof that ran out is capped at 67M, and a 67M cap holds.
        assert_eq!(
            config(Rocm, RX9070XT, RX9070XT.unwrap(), Some(67_108_864), None),
            Some(Sp1Config::lean(67_108_864))
        );
    }

    /// The server panics at start-up on a card of 10 GiB or less (`ceil(total GiB) + 4 < 15`), so no
    /// amount of free memory there buys a configuration, and the floor is out of reach.
    #[test]
    fn a_card_the_server_refuses_has_no_tier() {
        use super::{sp1_config_for_available_vram as config, Sp1Config, MIB};
        let ten = Some(10 * 1024 * MIB);
        assert_eq!(config(Cuda, ten, 10 * 1024 * MIB, None, None), None);
        assert_eq!(
            super::sp1_min_available_vram_bytes(Cuda, ten, None),
            u64::MAX
        );
        assert_eq!(
            super::sp1_vram_required(Cuda, ten, Sp1Config::lean(134_217_728), None),
            None
        );
        // A byte over 10 GiB is an 11 GB card to the server.
        let eleven = Some(10 * 1024 * MIB + 1);
        assert_eq!(
            config(Cuda, eleven, 10 * 1024 * MIB, None, None),
            Some(Sp1Config::lean(134_217_728))
        );
    }

    /// An 11 GB card (an RTX 2080 Ti, 11,264 MiB) gets the one configuration its server runs there,
    /// 134,217,728 lean, when its measured peak fits with margin, and never 268,435,456, which took
    /// more than such a card has on a 12 GB one. Only on CUDA: nothing has measured another
    /// vendor's 11 GB card.
    #[test]
    fn an_11_gb_card_runs_sp1_at_134m_lean_only() {
        use super::{sp1_config_for_available_vram as config, Sp1Config, MIB};
        let rtx2080ti = Some(11_264 * MIB);
        let lean134 = Some(Sp1Config::lean(134_217_728));
        assert_eq!(config(Cuda, rtx2080ti, 11_264 * MIB, None, None), lean134);
        assert_eq!(config(Cuda, rtx2080ti, 9_483 * MIB, None, None), lean134);
        assert_eq!(config(Cuda, rtx2080ti, 9_482 * MIB, None, None), None);
        assert_eq!(
            super::sp1_vram_required(Cuda, rtx2080ti, Sp1Config::lean(268_435_456), None),
            None
        );
        assert_eq!(
            super::sp1_fork_threshold_for_total_vram(11_264 * MIB),
            134_217_728
        );
        assert_eq!(
            super::sp1_fork_threshold_for_total_vram(12_282 * MIB),
            268_435_456
        );
        assert_eq!(config(Rocm, rtx2080ti, 11_264 * MIB, None, None), None);
    }

    /// The floor and the table must agree about whether a card is usable at all. Two independent
    /// constants did not: the floor admitted a card by ~350 MiB that the tier function had no
    /// configuration for, so the work would have been refused a layer later, after a worker spawn.
    #[test]
    fn the_floor_is_exactly_what_the_smallest_configuration_needs() {
        // With the operator's savers too: the floor of a kind is that kind's smallest configuration,
        // not the table's (a lean 134M floor admitted a card with the savers off that the worker,
        // left only full configurations, then ran out of memory on).
        for (gpu, total) in CARDS {
            for lean in [None, Some(true), Some(false)] {
                let floor = super::sp1_min_available_vram_bytes(gpu, total, lean);
                assert!(
                    super::sp1_config_for_available_vram(gpu, total, floor, None, lean).is_some(),
                    "{gpu:?} {total:?} {lean:?}: a card that exactly clears the floor must have a \
                     configuration"
                );
                assert!(
                    super::sp1_config_for_available_vram(gpu, total, floor - 1, None, lean)
                        .is_none(),
                    "{gpu:?} {total:?} {lean:?}: one byte below the floor there must be nothing on \
                     offer"
                );
            }
        }
        // The 4090 with the savers off: its smallest full configuration, 134M, not the lean one.
        let (full, any) = (
            super::sp1_min_available_vram_bytes(Cuda, RTX4090, Some(false)),
            super::sp1_min_available_vram_bytes(Cuda, RTX4090, None),
        );
        assert!(full > any, "{full} vs {any}");
        assert_eq!(
            Some(full),
            super::sp1_vram_required(Cuda, RTX4090, Sp1Config::full(134_217_728), Some(false))
        );
    }

    /// What a configuration needs and what a figure buys must be exact inverses, at every measured
    /// configuration. The dispatcher evicts our other workers from a card until an SP1 proof has
    /// `required(c)` free; if that figure bought a SMALLER configuration the worker would be recycled
    /// down on a card we had just emptied for it, and if a larger one it would be sized past the room
    /// made for it.
    #[test]
    fn the_requirement_buys_exactly_its_own_configuration() {
        use super::{sp1_config_for_available_vram as config, sp1_vram_required as required};
        for (gpu, total) in CARDS {
            let table = super::sp1_measured_configs(gpu, total, None);
            for (c, _) in table.configs {
                let need = required(gpu, total, *c, None).expect("every measured one has a need");
                let got = config(gpu, total, need, None, None).expect("its need buys it");
                assert_eq!(
                    got.threshold, c.threshold,
                    "{gpu:?} {total:?}: {need} bytes must buy {c}"
                );
                if table.sets_savers {
                    assert_eq!(got, *c, "{gpu:?} {total:?}: {need} bytes must buy {c}");
                }
                assert_ne!(
                    config(gpu, total, need - 1, None, None),
                    Some(got),
                    "{gpu:?} {total:?}: {need} - 1 must not buy {c}"
                );
            }
            let smallest = table.configs.last().unwrap().0;
            assert_eq!(
                required(gpu, total, smallest, None),
                Some(super::sp1_min_available_vram_bytes(gpu, total, None))
            );
            // An unmeasured configuration has no requirement — never a guess: 402M full on every card
            // whose table does not measure it (only the B70's does), 402M lean on all of them.
            let full_402m = super::Sp1Config::full(402_653_184);
            if !table.configs.iter().any(|(c, _)| *c == full_402m) {
                assert_eq!(required(gpu, total, full_402m, None), None);
            }
            assert_eq!(
                required(gpu, total, super::Sp1Config::lean(402_653_184), None),
                None
            );
            assert_eq!(required(gpu, total, super::Sp1Config::full(0), None), None);
        }
    }

    /// The host-memory half of SP1's sizing, which the worker applies to itself and the dispatcher
    /// predicts with these same functions, and how it combines with the card's.
    #[test]
    fn the_host_scale_only_ever_lowers_and_snaps_to_measured_steps() {
        use super::{
            sp1_element_threshold_for_host_scale as host, sp1_memory_scale as scale,
            sp1_worker_sizing as sizing,
        };
        const GIB: u64 = 1024 * 1024 * 1024;
        // Unknown budget, or tuning off: change nothing.
        assert_eq!(scale(None, false), 1.0);
        assert_eq!(scale(Some(4 * GIB), true), 1.0);
        // Never above 1.0, never below the floor.
        assert_eq!(scale(Some(64 * GIB), false), 1.0);
        assert_eq!(scale(Some(GIB), false), super::SP1_MIN_SCALE);
        // This box: ~25.1 GiB of budget scales to ~0.78 and snaps DOWN to 268M.
        assert_eq!(host(scale(Some(25 * GIB), false)), Some(268_435_456));
        // A smaller host snaps to 134M, and below the smallest step still gets the smallest.
        assert_eq!(host(scale(Some(20 * GIB), false)), Some(134_217_728));
        assert_eq!(host(super::SP1_MIN_SCALE), Some(134_217_728));
        assert_eq!(host(1.0), None);
        // The bounds combine as the smaller; none present means the fork decides.
        assert_eq!(
            sizing(Cuda, RTX4090, None, Some(24 * GIB), None),
            Some((268_435_456, Some(false)))
        );
        let held = host(0.6);
        assert_eq!(held, Some(134_217_728));
        assert_eq!(
            sizing(Cuda, RTX4090, held, Some(24 * GIB), None),
            Some((134_217_728, Some(false)))
        );
        // An RTX 4090 with an idle risc0 worker's 7.4 GiB beside it: 268M lean.
        assert_eq!(
            sizing(Cuda, RTX4090, None, Some(17 * GIB), None),
            Some((268_435_456, Some(true)))
        );
        // Too little free for any measured configuration still bounds it — to the smallest, never to
        // nothing, which would hand a 24 GB card back to the fork's 285M without its savers.
        for (gpu, total) in CARDS {
            let table = super::sp1_measured_configs(gpu, total, None);
            let smallest = table.configs.last().unwrap().0;
            let set = table.sets_savers.then_some(smallest.lean);
            assert_eq!(
                sizing(gpu, total, None, Some(GIB), None),
                Some((smallest.threshold, set))
            );
        }
        // No VRAM figure: only the caps bound it, and the savers are the server's.
        assert_eq!(
            sizing(Cuda, RTX4090, held, None, None),
            Some((134_217_728, None))
        );
        assert_eq!(sizing(Cuda, RTX4090, None, None, None), None);
        // The operator's savers: the configuration is of their kind, and the worker leaves them.
        assert_eq!(
            sizing(Cuda, RTX4090, None, Some(24 * GIB), Some(true)),
            Some((268_435_456, None))
        );
    }

    /// What the server runs: the smaller of the threshold it was given and its own tier, and the
    /// savers as given or as it decides from the card's total.
    #[test]
    fn the_server_config_mirrors_the_forks_own_choice() {
        use super::{sp1_server_config as server, Sp1Config};
        // Nothing set: a 4090 runs the fork's tier (402M, an upper bound for its 285M) full, a 16 GB
        // CUDA card 268M lean, a 12 GB Intel card lean.
        assert_eq!(
            server(Cuda, RTX4090, None, None),
            Some(Sp1Config::full(402_653_184))
        );
        assert_eq!(
            server(Cuda, RTX5080, None, None),
            Some(Sp1Config::lean(268_435_456))
        );
        assert_eq!(
            server(Intel, ARC_B580, None, None).map(|c| c.lean),
            Some(true)
        );
        // A threshold set caps the server's own; the savers set are what runs, alone or with one.
        assert_eq!(
            server(Cuda, RTX4090, Some(268_435_456), Some(true)),
            Some(Sp1Config::lean(268_435_456))
        );
        assert_eq!(
            server(Cuda, RTX4090, None, Some(true)),
            Some(Sp1Config::lean(402_653_184))
        );
        // Savers unknown and no total: off, the larger need. Nothing at all: nothing to predict.
        assert_eq!(
            server(Cuda, None, Some(268_435_456), None),
            Some(Sp1Config::full(268_435_456))
        );
        assert_eq!(server(Cuda, None, None, None), None);
    }

    /// These messages are operator-facing and go to a one-line log sink, so a wrapped literal must be
    /// continued with `\` rather than left to carry its own indentation. `cargo fmt` collapses the
    /// literal onto one physical line and the leading spaces survive into the output, e.g.
    /// "more than              the 512 MiB".
    #[test]
    fn shortage_messages_render_as_one_clean_line() {
        const MIB: u64 = 1024 * 1024;
        let gpu = |slot: &str,
                   foreign: u64,
                   sibling: u64,
                   available: u64,
                   needed: Option<u64>,
                   total: u64,
                   ours: bool| {
            super::GpuMemoryShortage {
                slot_key: slot.to_string(),
                foreign_bytes: foreign * MIB,
                sibling_bytes: sibling * MIB,
                available_bytes: available * MIB,
                needed_bytes: needed.map(|n| n * MIB),
                ours_in_the_way: ours,
                total_bytes: total * MIB,
                evicted_bytes: 0,
            }
            .to_string()
        };
        let msgs = [
            // 0: a display holding 2,444 MiB of a 4090 (24,564 less 455 reserved).
            gpu("sp1:cuda:1", 2444, 0, 21665, Some(18278), 24564, false),
            // 1: our risc0 worker on the 5080 was busy (2 MiB of driver bookkeeping is not "foreign").
            gpu("sp1:cuda:0", 2, 1806, 14072, Some(15604), 16303, true),
            // 2: both a display and a busy sibling.
            gpu("sp1:cuda:1", 2444, 7134, 14531, Some(15604), 24564, true),
            // 3: risc0, whose requirement is unmeasured, behind an idle SP1 arena.
            gpu("risc0:cuda:0", 2, 15124, 754, None, 16303, true),
            // 4: nothing but the driver's reservation short of an operator-raised floor.
            gpu("sp1:cuda:0", 2, 0, 15878, Some(16000), 16303, false),
            super::HostMemoryShortage {
                kind: super::HostMemoryKind::Ram,
                attempted: false,
                slot_key: "sp1:cuda:0".to_string(),
                needed: 18 << 30,
                reserved: 0,
                available: 4 << 30,
            }
            .to_string(),
        ];
        let has = |i: usize, what: &str| msgs[i].contains(what);
        // A host shortage names the memory short, and the page file only where commit is.
        let host = |kind| {
            super::HostMemoryShortage {
                kind,
                attempted: false,
                slot_key: "sp1:cuda:0".to_string(),
                needed: 74 << 30,
                reserved: 0,
                available: 40 << 30,
            }
            .to_string()
        };
        let ram = host(super::HostMemoryKind::Ram);
        assert!(ram.starts_with("host RAM is short for sp1:cuda:0"), "{ram}");
        assert!(!ram.contains("page file"), "{ram}");
        let commit = host(super::HostMemoryKind::Commit);
        assert!(
            commit.starts_with("Windows commit (RAM plus page file) is short for sp1:cuda:0"),
            "{commit}"
        );
        assert!(
            commit.contains("40.0 GiB can still be committed"),
            "{commit}"
        );
        assert!(
            commit.contains("a larger page file adds commit"),
            "{commit}"
        );
        for m in [&ram, &commit] {
            assert!(!m.contains("  "), "{m}");
        }
        // A proof stopped part-way because Windows was paging it off the card: said as such, with
        // what was off the card and what another program held, and none of a refusal's wording.
        let stopped = super::GpuMemoryShortage {
            slot_key: "sp1:cuda:1".to_string(),
            foreign_bytes: 2_185 * MIB,
            sibling_bytes: 0,
            available_bytes: 9_825 * MIB,
            needed_bytes: None,
            ours_in_the_way: false,
            total_bytes: 12_282 * MIB,
            evicted_bytes: 9_866 * MIB,
        }
        .to_string();
        assert!(
            stopped.starts_with(
                "sp1:cuda:1 was stopped part-way: Windows was moving 9866 MiB of its proof's memory"
            ),
            "{stopped}"
        );
        assert!(
            stopped.contains("(2185 MiB of the card's 12282 MiB is held by other processes)"),
            "{stopped}"
        );
        assert!(stopped.contains("runs again where it fits"), "{stopped}");
        assert!(!stopped.contains("needs that memory freed"), "{stopped}");
        assert!(!stopped.contains("  "), "{stopped}");
        // A foreign occupant is named, with the advice to remove it; nothing of ours is invented.
        assert!(has(0, "2444 MiB is held by another process"), "{}", msgs[0]);
        assert!(has(0, "Close whatever"), "{}", msgs[0]);
        assert!(!has(0, "other workers"), "{}", msgs[0]);
        // Our own worker in the way: named, said to be temporary, and the operator is NOT told to
        // close anything — nor told that the 2 MiB of bookkeeping is another process.
        assert!(
            has(1, "-- 1806 MiB is still held by this miner's other workers"),
            "{}",
            msgs[1]
        );
        assert!(has(1, "of ours is temporary"), "{}", msgs[1]);
        assert!(!has(1, "Close whatever"), "{}", msgs[1]);
        assert!(!has(1, "another process"), "{}", msgs[1]);
        // Both at once, joined; each cause with its own remedy.
        assert!(
            has(
                2,
                "is held by another process and 7134 MiB is still held by"
            ),
            "{}",
            msgs[2]
        );
        assert!(
            has(2, "of ours is temporary") && has(2, "Close whatever"),
            "{}",
            msgs[2]
        );
        // An unmeasured requirement is not invented.
        assert!(has(3, "needs that memory freed"), "{}", msgs[3]);
        assert!(!has(3, "risc0 needs 1"), "{}", msgs[3]);
        assert!(!has(3, "not started below"), "{}", msgs[3]);
        // The reservation alone is named rather than left as a dangling clause.
        assert!(
            has(
                4,
                "-- 423 MiB is reserved by the driver -- and sp1 needs 16000 MiB."
            ),
            "{}",
            msgs[4]
        );
        assert!(!has(4, "Close whatever"), "{}", msgs[4]);
        for m in msgs {
            assert!(!m.contains('\n'), "embedded newline in {m:?}");
            assert!(
                !m.contains("  "),
                "run of spaces from an uncontinued literal in {m:?}"
            );
            assert!(!m.contains("-- --") && !m.contains("free --  and"), "{m:?}");
        }
    }

    /// The server's own tier from the card's TOTAL, as the pinned server's `local_gpu_opts` computes
    /// it for CUDA (an upper bound for the other backends).
    #[test]
    fn the_fork_tier_follows_the_cards_total() {
        use super::sp1_fork_threshold_for_total_vram as fork;
        const MIB: u64 = 1024 * 1024;
        assert_eq!(
            fork(16_303 * MIB),
            268_435_456,
            "RTX 5080: ceil(15.92) + 4 = 20"
        );
        assert_eq!(
            fork(12_282 * MIB),
            268_435_456,
            "RTX 4070: ceil(11.99) + 4 = 16"
        );
        assert_eq!(
            fork(24_564 * MIB),
            402_653_184,
            "RTX 4090: ceil(23.99) + 4 = 28"
        );
        assert_eq!(
            fork(16 * 1024 * MIB),
            268_435_456,
            "exactly 16 GiB: 16 + 4 = 20"
        );
        assert_eq!(
            fork(16 * 1024 * MIB + 1),
            402_653_184,
            "a byte over: 17 + 4 = 21"
        );
    }

    use super::*;

    /// Windows' power reading: on battery only with the AC line off and a battery present; energy
    /// saver is the reduced-power mode. Read once here (it answers on any PC).
    #[test]
    fn the_windows_power_source_is_read_as_a_benchmark_row_carries_it() {
        let on = |ac, flag, saver| windows_power_state_from(ac, flag, saver).reduced();
        assert_eq!(on(1, 0, 0), None);
        assert_eq!(on(0, 0, 0).as_deref(), Some("on battery"));
        assert_eq!(on(0, 128, 0), None, "no battery");
        assert_eq!(on(255, 0, 0), None, "unknown");
        assert_eq!(on(1, 0, 1).as_deref(), Some("Low Power Mode"));
        #[cfg(windows)]
        assert!(windows_power_state().is_some());
    }

    #[test]
    fn gpu_oom_classification() {
        // Real strings observed from the risc0/sp1 CUDA+HIP stacks.
        assert!(is_gpu_oom(
            "witness generation failure: std::bad_alloc: cudaErrorMemoryAllocation: out of memory"
        ));
        assert!(is_gpu_oom("CUDA_ERROR_OUT_OF_MEMORY"));
        assert!(is_gpu_oom("hipErrorOutOfMemory"));
        assert!(is_gpu_oom("cudaMalloc failed"));
        // An Arc Pro B70's two answers to a risc0 segment size too large for it.
        assert!(is_gpu_oom(
            "Intel GPU error: level_zero backend failed with error: 39 \
             (UR_RESULT_ERROR_OUT_OF_DEVICE_MEMORY)"
        ));
        assert!(is_gpu_oom(
            "Intel GPU error: level_zero backend failed with error: 40 \
             (UR_RESULT_ERROR_OUT_OF_RESOURCES)"
        ));
        assert!(is_gpu_oom(
            "Native API failed. Native API returns: 39 (UR_RESULT_ERROR_OUT_OF_DEVICE_MEMORY)"
        ));
        assert!(is_gpu_oom(
            "zeMemAllocDevice: ZE_RESULT_ERROR_OUT_OF_DEVICE_MEMORY"
        ));
        // Non-OOM proof failures must NOT be misclassified as ResourceExhausted.
        assert!(!is_gpu_oom(
            "Proof verification FAILED — SP1 proof is invalid"
        ));
        assert!(!is_gpu_oom("guest panicked at 'index out of bounds'"));
        assert!(!is_gpu_oom("po2 value 25 out of valid range 13..=24"));
    }

    #[test]
    fn command_round_trip() {
        let cmd = WorkerCommand::Prove {
            request_id: 42,
            elf: vec![1, 2, 3],
            input_data: vec![4, 5, 6],
            po2: Some(20),
            program_id: Some([7u8; 32]),
            witness: None,
            measured: None,
            output: Default::default(),
        };
        let bytes = bincode::serialize(&cmd).unwrap();
        let decoded: WorkerCommand = bincode::deserialize(&bytes).unwrap();
        match decoded {
            WorkerCommand::Prove {
                request_id,
                elf,
                input_data,
                po2,
                program_id,
                witness,
                measured: _,
                output: _,
            } => {
                assert_eq!(request_id, 42);
                assert_eq!(elf, vec![1, 2, 3]);
                assert_eq!(input_data, vec![4, 5, 6]);
                assert_eq!(po2, Some(20));
                assert_eq!(program_id, Some([7u8; 32]));
                assert_eq!(witness, None);
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn a_witness_execute_failure_round_trips_through_its_exit_code() {
        let codes: Vec<i32> = WitnessExecuteFailure::ALL
            .iter()
            .map(|f| f.code())
            .collect();
        for f in WitnessExecuteFailure::ALL {
            assert_eq!(WitnessExecuteFailure::from_code(f.code()), Some(f));
            assert!((80..=90).contains(&f.code()), "{f:?}");
            assert!(!f.describe().is_empty());
        }
        let mut unique = codes.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), codes.len(), "codes are distinct");
        for other in [0, 1, 2, 75, 101, 126, 127, 137] {
            assert_eq!(WitnessExecuteFailure::from_code(other), None, "{other}");
        }
        // The one a requester can fix themselves says how.
        let old = WitnessExecuteFailure::OldRisc0Guest.describe();
        assert!(
            old.contains("older than 3.2")
                && old.contains("Rebuild the guest with risc0-zkvm 3.2.0"),
            "{old}"
        );
    }

    #[test]
    fn execute_carries_the_segment_size_to_measure_at() {
        for po2 in [None, Some(RISC0_JOB_PO2_MIN), Some(19)] {
            let cmd = WorkerCommand::Execute {
                request_id: 7,
                elf: vec![1],
                input_data: vec![2],
                program_id: Some([3u8; 32]),
                po2,
                sp1_check: None,
            };
            let bytes = bincode::serialize(&cmd).unwrap();
            match bincode::deserialize::<WorkerCommand>(&bytes).unwrap() {
                WorkerCommand::Execute {
                    po2: got,
                    program_id,
                    ..
                } => {
                    assert_eq!(got, po2);
                    assert_eq!(program_id, Some([3u8; 32]));
                }
                _ => panic!("wrong variant"),
            }
        }
    }

    #[test]
    fn response_round_trip() {
        let resp = WorkerResponse::ProofResult {
            request_id: 1,
            journal: vec![0xAB],
            seal: vec![0xCD],
            duration_secs: 12.5,
            cycles: 1_000_000,
            succinct: None,
        };
        let bytes = bincode::serialize(&resp).unwrap();
        let decoded: WorkerResponse = bincode::deserialize(&bytes).unwrap();
        match decoded {
            WorkerResponse::ProofResult {
                request_id,
                duration_secs,
                cycles,
                ..
            } => {
                assert_eq!(request_id, 1);
                assert!((duration_secs - 12.5).abs() < f64::EPSILON);
                assert_eq!(cycles, 1_000_000);
            }
            _ => panic!("wrong variant"),
        }
    }

    /// `MeasurePreempted` is a real `std::error::Error`, names its slot, says "transient", and is a
    /// DISTINCT type from the other transient/timeout measure errors — so the measure path can
    /// downcast it specifically and treat it like `MeasureSlotsBusy` (no strike, no TTL).
    #[test]
    fn measure_preempted_is_a_typed_transient() {
        let e = MeasurePreempted {
            slot_key: "sp1:measure:0".to_string(),
        };
        let msg = e.to_string();
        assert!(msg.contains("sp1:measure:0"), "names the slot: {msg}");
        assert!(msg.contains("transient"), "flagged transient: {msg}");

        // Boxed as a trait object, it downcasts to itself and NOT to the sibling measure errors — the
        // unforgeable-type property the measure path relies on.
        let boxed: Box<dyn std::error::Error> = Box::new(MeasurePreempted {
            slot_key: "sp1:measure:1".to_string(),
        });
        assert!(boxed.downcast_ref::<MeasurePreempted>().is_some());
        assert!(boxed.downcast_ref::<MeasureSlotsBusy>().is_none());
        assert!(boxed.downcast_ref::<MeasureWallClockTimeout>().is_none());
    }

    /// `MeasureSetupFailed` names its slot and the cause, says "transient", and is its own type:
    /// the measure path downcasts it to skip a strike, so it must not read as a timeout or a
    /// preemption.
    #[test]
    fn measure_setup_failed_is_a_typed_transient() {
        let e = MeasureSetupFailed {
            slot_key: "sp1:measure:1".to_string(),
            message: "not set up within 600 s".to_string(),
        };
        let msg = e.to_string();
        assert!(msg.contains("sp1:measure:1"), "names the slot: {msg}");
        assert!(msg.contains("within 600 s"), "says why: {msg}");
        assert!(msg.contains("transient"), "flagged transient: {msg}");
        let boxed: Box<dyn std::error::Error> = Box::new(e);
        assert!(boxed.downcast_ref::<MeasureSetupFailed>().is_some());
        assert!(boxed.downcast_ref::<MeasurePreempted>().is_none());
        assert!(boxed.downcast_ref::<MeasureWallClockTimeout>().is_none());
    }
}

#[cfg(test)]
mod describe_tests {
    use super::WorkerResponse;

    /// A frame the miner did not expect is described by kind and size: a megabyte of a worker's
    /// text is not copied into a log line or an error.
    #[test]
    fn an_unexpected_frame_is_described_by_kind_and_size_only() {
        let frame = WorkerResponse::WarmupDone {
            request_id: 7,
            summary: "x\n".repeat(1 << 19),
            groth16_helper: false,
        };
        let said = frame.describe();
        assert!(said.starts_with("WarmupDone ("), "{said}");
        assert!(said.ends_with(" bytes)"), "{said}");
        assert!(said.len() < 40 && !said.contains('x') && !said.contains('\n'));
        let bytes: u64 = said["WarmupDone (".len()..said.len() - " bytes)".len()]
            .parse()
            .unwrap();
        assert_eq!(bytes, bincode::serialize(&frame).unwrap().len() as u64);
        assert_eq!(
            WorkerResponse::Cancelled { request_id: 1 }.variant_name(),
            "Cancelled"
        );
    }
}

#[cfg(test)]
mod bounded_message_tests {
    use super::*;

    /// A message that fits is kept whole; one that does not keeps both ends, cut on character
    /// boundaries, and says how much it left out: never more than the bound, whether it came in
    /// one piece or in many.
    #[test]
    fn an_error_message_is_kept_whole_or_cut_to_its_ends() {
        let fits = "x".repeat(MAX_ERROR_MESSAGE_BYTES);
        assert_eq!(cut_error_message(&fits), (fits.clone(), false));
        assert!(cut_error_message(format!("{fits}y")).1);
        assert_eq!(bounded_error_message("execute: no"), "execute: no");

        let long = format!(
            "execute: Session limit exceeded {} root cause",
            "é".repeat(1 << 20)
        );
        let cut = bounded_error_message(&long);
        assert!(cut.len() <= MAX_ERROR_MESSAGE_BYTES, "{}", cut.len());
        assert!(cut.starts_with("execute: Session limit exceeded"));
        assert!(cut.ends_with(" root cause"));
        assert!(cut.contains(" bytes cut]… "));

        // A `Display` that writes a byte at a time is held to the bound as it writes.
        struct Drip(usize);
        impl std::fmt::Display for Drip {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("start")?;
                for _ in 0..self.0 {
                    f.write_str("\u{7f}")?;
                }
                f.write_str("end")
            }
        }
        let dripped = bounded_error_message(Drip(1 << 20));
        assert!(dripped.len() <= MAX_ERROR_MESSAGE_BYTES);
        assert!(dripped.starts_with("start") && dripped.ends_with("end"));
        let just_over = bounded_error_message(Drip(MAX_ERROR_MESSAGE_BYTES));
        assert!(just_over.len() <= MAX_ERROR_MESSAGE_BYTES && just_over.ends_with("end"));
        assert_eq!(
            bounded_error_message(Drip(10)),
            format!("start{}end", "\u{7f}".repeat(10))
        );
    }

    /// An `Error` frame carries at most the bound, whatever message it was given, and a frame that
    /// carries more (a worker of another build, or one a guest took over) is cut as it is read.
    #[test]
    fn an_error_frame_is_bounded_when_written_and_when_read() {
        let huge = "\u{7f}".repeat(8 << 20);
        let response = WorkerResponse::Error {
            request_id: 7,
            kind: ErrorKind::ProofFailed,
            message: format!("execute: Unknown syscall: {huge}"),
        };
        let mut frame = Vec::new();
        crate::codec::write_message(&mut frame, &response).unwrap();
        assert!(frame.len() < 2 * MAX_ERROR_MESSAGE_BYTES, "{}", frame.len());
        let read: WorkerResponse = crate::codec::read_message(&mut frame.as_slice()).unwrap();
        let WorkerResponse::Error { message, .. } = read else {
            panic!("not an error")
        };
        assert!(message.starts_with("execute: Unknown syscall: "));

        // The same frame written whole: the message is the last field, a length and its bytes.
        let empty = WorkerResponse::Error {
            request_id: 7,
            kind: ErrorKind::ProofFailed,
            message: String::new(),
        };
        let mut raw = bincode::serialize(&empty).unwrap();
        raw.truncate(raw.len() - 8);
        raw.extend_from_slice(&(huge.len() as u64).to_le_bytes());
        raw.extend_from_slice(huge.as_bytes());
        let read: WorkerResponse = bincode::deserialize(&raw).unwrap();
        let WorkerResponse::Error { message, kind, .. } = read else {
            panic!("not an error")
        };
        assert!(matches!(kind, ErrorKind::ProofFailed));
        assert!(
            message.len() <= MAX_ERROR_MESSAGE_BYTES,
            "{}",
            message.len()
        );
    }
}
