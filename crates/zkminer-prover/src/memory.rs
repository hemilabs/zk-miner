//! Host memory: how much is left, how hard the box is stalling, and who the kernel should kill.
//!
//! WHY THIS EXISTS. Prover processes can take the whole host down, and they do it in two very
//! different shapes that rule out most of the obvious single defences:
//!
//! | | the freeze | the cgroup kill |
//! |---|---|---|
//! | victim | 4x `zkminer-prove-risc0` | `sp1-gpu-server` |
//! | `total_vm` | 54-72 GB each | **139 GB** |
//! | anon RSS | **2-11 MB each** | 17.6 GB |
//! | constraint | `global_oom` | `CONSTRAINT_MEMCG` |
//! | outcome | hard reboot | one failed proof |
//!
//! What that table forces:
//!
//! * **Virtual size is meaningless for a CUDA process.** 139 GB mapped against 17.6 GB resident.
//!   So `RLIMIT_AS` and `RLIMIT_DATA` are not options — either would kill the prover at startup —
//!   and neither is `vm.overcommit_memory=2`, because this box's `CommitLimit` (23 GB) is already
//!   BELOW its `MemTotal` (28 GB). Everything here measures RESIDENT memory.
//! * **Two different failure shapes.** SP1 is one process with a real multi-gigabyte heap. The
//!   risc0 case had negligible anon RSS per process: the pressure came from driver, pinned and
//!   file-backed pages across four concurrent provers. A per-process budget alone would have
//!   missed the freeze, and a concurrency cap alone would miss SP1. Both are needed.
//! * **Kill order decides whether the host survives.** Same prover, same appetite, both times. The
//!   only difference was which process the kernel was allowed to pick.
//!
//! The defence is layered, and the layers have deliberately different jobs:
//!
//! 1. `oom_score_adj` on every worker (see `worker::spawn_on_this_thread`) so the kernel's victim
//!    is always a prover rather than sshd, systemd or the miner itself.
//! 2. `cap_process_memory` — a kernel-enforced ceiling per worker, so ONE runaway cannot take the
//!    host down. Summing across concurrent workers is deliberately NOT this layer's job.
//! 3. `oom_kill_count` — so a kill is reported as a host OOM rather than as a prover bug. Mistaking
//!    one for the other is an easy and costly error.

use std::time::Duration;

/// Leave this much for the rest of the system when sizing a worker's ceiling.
///
/// The OS, the miner, the TUI, and the page cache the prover itself needs to read a 236 MB binary.
/// Too small and the cap does not prevent a freeze; too large and a legitimate proof is refused.
pub const DEFAULT_HOST_RESERVE_BYTES: u64 = 3 * 1024 * 1024 * 1024;

/// Host memory SP1's one-time warm-up (`WorkerPool::warm_up`) may use at peak: where the server
/// runs Groth16 in a helper, building the stripped circuit reads the full one (13.9 GB measured on
/// the v6.1.0 circuit). The artifact download alone needs little.
pub const SP1_WARMUP_PEAK_BYTES: u64 = 15 * 1024 * 1024 * 1024;

/// What SP1's Groth16 helper process peaks at (16.0 GiB measured on the v6.1.0 circuit with Go's
/// default GC), for a peak read from live processes only, by which time the helper has exited.
pub const SP1_GROTH16_HELPER_PEAK_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// SP1's own `DEFAULT_MEMORY_LIMIT` (executor `opts.rs`): the executor SIGKILLs the guest at this RSS.
pub const SP1_DEFAULT_MEMORY_LIMIT_BYTES: u64 = 24 * 1024 * 1024 * 1024;

/// Host-RAM charged to the shared ledger for ONE risc0/openvm pre-claim execute (finding H4), and the
/// enforced ceiling the risc0 worker's in-process RSS self-guard aborts at. Charge == enforced ceiling
/// (the `charge == enforced-cap` discipline the SP1 path follows), so admission reserves the true
/// worst case and the aggregate across per-GPU risc0 slots cannot under-count into the host reserve.
/// Must equal the risc0 worker's `ZKMINER_RISC0_EXECUTE_MAX_RSS_BYTES` default; an operator who RAISES
/// that env raises the enforced ceiling above this charge (documented: then size the host reserve up).
pub const RISC0_EXECUTE_PEAK_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// SP1 Metal port ZS13 (F1, owner decision 1 of 2026-11-30): the most guest memory an SP1
/// measurement may use on a Mac, whatever the Mac's RAM: 4 GiB. [`sp1_measure_cap_bytes`] clamps
/// to it on macOS, and `ZKMINER_SP1_MEASURE_PEAK_BYTES` can only lower it.
///
/// Why 4 GiB:
/// * real guests use far less: 3-42 MiB measured (fibonacci, memory-merkle; SP1-ZS2), fibonacci
///   under 1.8 MB;
/// * a guest's pages live in the `sp1-gpu-server` during a proof's core phase, on top of what the
///   trace takes there. ZS13 fix round 1 found that the room between the proof's table charge
///   (2^28: 22.0 GiB, `sp1_metal_floor_bytes`) and the server group's measured peak depends on the
///   guest's trace: with the allocator arena (the 36 GB Mac's default since the SP1 fork's
///   E-W6b-9), compressed proofs on the 36 GB M5 Max peaked at zkop-mix 16.05 GiB, bigint-mul
///   20.4-20.7 GiB and ecdsa-verify 21.21 GiB, so 0.79 GiB of room for an ecdsa-like trace.
///   ZS13b (owner option (c), DECISIONS.md amendment 1b) therefore charges an SP1 proof on a Mac its
///   guest's memory ON TOP of the table figure ([`sp1_proof_guest_bytes`]: the claim-time
///   measurement, else this cap). The guest no longer has to fit in the room: the invariant
///   "server group peak with the guest ≤ the proof's charge" holds by construction for any guest up
///   to this cap whenever the guest-free group peak is under the table figure (21.21 ≤ 22.0 GiB at
///   2^28), which `the_mac_measure_cap_room_under_the_proof_charge` checks. The charge is never
///   clamped (ZS13b fix round 2): on a 24 GB Mac (19.25 GiB at 2^27, 21 GiB of room) a proof is
///   admitted only with a guest of at most 1.75 GiB, which is also all the SP1 worker's own rule
///   starts its server beside, and an unmeasured one never is. The guest-free peaks are measured
///   with guests of at most about 50 MiB; a guest that really uses close to 4 GiB also grows its
///   memory trace, which no run has measured yet (SP1-ZS13b.md, owner steps). Not covered: a proof
///   the dispatcher admits at 2^27's charge on a 36 GB Mac (20.5 GiB) when 2^28's does not fit.
///   2^27's 28 GiB-budget figure is not an upper bound (`sp1_metal_sizing::Setting::peak_bytes`):
///   the Groth16 helper sizes its heap from the memory then free, so that phase can pass it
///   whatever the guest (20.89 GiB measured in ZS13b's review r2, 0.39 GiB over), inside the
///   3 GiB reserve;
/// * a fixed figure, not one derived from RAM, so every Mac agrees on which guests it can take,
///   and a measurement does not evict the idle SP1 server for almost every job.
///
/// A guest over it fails its measurement on a Mac with `TooMuchMemory` (struck and, after three,
/// remembered, like any guest over the cap); Linux miners can still take it. Revisit 8 GiB only after
/// the SP1 server's idle trim, and only on 36 GB Macs and up (owner decision 1).
pub const SP1_METAL_MEASURE_CAP_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// The enforced SP1 EXECUTE memory cap for a host with `total` bytes of RAM: `min(SP1's 24 GiB
/// default, the admissible budget)` (locked #1), and on macOS also at most
/// [`SP1_METAL_MEASURE_CAP_BYTES`] (ZS13).
///
/// This single number is used in THREE coupled places, and MUST be the same in all of them:
/// * the `MEMORY_LIMIT` env set on the dedicated MEASURE worker — the in-band ceiling of SP1's
///   executor, turning a ballooning guest into a clean `TooMuchMemory` decline instead of a host-OOM
///   that kills the warm `sp1-gpu-server`. On Linux the native executor's 100 ms RSS monitor
///   enforces it; on a Mac the portable executor counts the guest's allocated page bytes in-process,
///   at every instruction, and stops the guest in-band once they pass it;
/// * the `MEMORY_LIMIT` env set on the SP1 PROVE worker (CUDA/ROCm/Intel only; not on a Mac, where
///   it would reach the `sp1-gpu-server` the worker starts: a separate item, owner decision 4) —
///   EQUAL to the measure one so a guest whose execute is too heavy declines identically at measure
///   and at prove (measurable ⇔ provable, finding F); a legitimately-claimed job was measured under
///   this cap, so its prove-phase execute never trips it, making this a pure safety backstop on the
///   prove path;
/// * the host-RAM ledger CHARGE for a measurement ([`sp1_measure_charge_bytes`]) — so the charge
///   covers the worst-case memory the cap allows (charge >= enforced cap), closing the old 4 GiB
///   under-charge that let a measure plus admitted proofs sum past physical RAM.
///
/// On a sub-36 GiB Linux host the budget clamps it below 24 GiB (≈18 GiB on a 28 GiB box), which
/// serialises measurements and leans on prover eviction — the accepted trade. Honors
/// `ZKMINER_SP1_MEASURE_PEAK_BYTES`, clamped to the computed cap, so an operator can only ever LOWER
/// the enforced cap — never raise it above SP1's own default, the Mac cap, nor past what the host can
/// actually admit (which would desync the charge from the enforced ceiling).
pub fn sp1_measure_cap_bytes(total: u64) -> u64 {
    // An RSS ceiling, so bounded by physical memory: a caller's `total` (a test's or a figure that
    // is not physical RAM, such as a commit limit) never takes it past what this host has, and the
    // three places above must agree. `mem_total_bytes` is physical RAM on every platform.
    let total = total.min(physical_total_bytes().unwrap_or(u64::MAX));
    sp1_measure_cap_for(
        total,
        cfg!(target_os = "macos"),
        std::env::var("ZKMINER_SP1_MEASURE_PEAK_BYTES")
            .ok()
            .as_deref(),
    )
}

/// The `MEMORY_LIMIT` an SP1 prove worker is spawned with on this host: [`sp1_measure_cap_bytes`]
/// of its RAM, as the measure worker's. One function, so the sandboxed witness execute
/// (`Sp1WitnessExecuteRequest::memory_limit`) runs under at most the limit the prove worker's
/// execution before a witness proof does (lowered to what its sandbox holds).
pub fn sp1_prove_worker_memory_limit() -> u64 {
    sp1_measure_cap_bytes(mem_total_bytes().unwrap_or(u64::MAX))
}

/// [`sp1_measure_cap_bytes`] for a host with `total` bytes of RAM (already bounded by physical
/// memory), a Mac or not (`mac`), and the operator's `ZKMINER_SP1_MEASURE_PEAK_BYTES` (`operator`):
/// pure, so both platforms' rules are tested on either.
fn sp1_measure_cap_for(total: u64, mac: bool, operator: Option<&str>) -> u64 {
    // Not bounded by the size of `/dev/shm`: SP1's executor shares the guest's memory and trace ring
    // with its runner through memfds, which are host RAM (charged to the host ledger, and bounded by
    // the worker's cgroup and this limit's RSS monitor), not a tmpfs that SIGBUSes when full.
    let cap = SP1_DEFAULT_MEMORY_LIMIT_BYTES.min(max_admissible_budget(total));
    let cap = if mac {
        cap.min(SP1_METAL_MEASURE_CAP_BYTES)
    } else {
        cap
    };
    operator
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .map(|o| o.min(cap))
        .unwrap_or(cap)
}

/// SP1 Metal port ZS13 (F1): what the host-RAM ledger is charged for one SP1 measurement (an
/// `Execute`, a `ProgramId`, or the measure worker's setup) on a host with `total` bytes of RAM.
/// `set_up`: whether the measure worker that runs it has built its CPU prover already
/// (`WorkerPool::measure_slot_set_up`).
///
/// The cap ([`sp1_measure_cap_bytes`]), plus, on a Mac whose measure worker has not built its CPU
/// prover yet, that prover ([`crate::sp1_metal_sizing::CPU_PROVER_BYTES`], 7.25 GiB): a cold
/// measure worker builds it inside the measurement's reservation, and on a Mac it is held in the
/// same unified memory the GPU proofs use. Elsewhere, and on a Mac with the prover built, the cap
/// alone (unchanged off macOS).
pub fn sp1_measure_charge_bytes(total: u64, set_up: bool) -> u64 {
    sp1_measure_charge_for(
        sp1_measure_cap_bytes(total),
        cfg!(target_os = "macos"),
        set_up,
    )
}

/// [`sp1_measure_charge_bytes`] for an enforced `cap`, pure.
fn sp1_measure_charge_for(cap: u64, mac: bool, set_up: bool) -> u64 {
    if mac && !set_up {
        cap.saturating_add(crate::sp1_metal_sizing::CPU_PROVER_BYTES)
    } else {
        cap
    }
}

/// macOS: the footprint ceiling of an SP1 measure worker (`ZKMINER_WORKER_MAX_FOOTPRINT_BYTES`,
/// which its group guard enforces), for a host with `total` bytes of RAM: what a measurement can
/// legitimately hold (the worker, its CPU prover, the guest's pages up to the enforced cap:
/// [`sp1_measure_charge_bytes`] of a cold worker, the measurement's layers of the pre-claim check:
/// [`SP1_MEASURE_CHECK_BYTES`]) plus [`SP1_MEASURE_CEILING_SLACK_BYTES`], and never
/// above the generic per-worker ceiling.
///
/// The executor's in-band cap counts only the guest's page table: a guest `write` to the public
/// values or hint stream builds a host buffer of any size it names, for a fixed 256 cycles, which
/// that cap never sees (review G-2). With the generic ceiling (RAM less 3 GiB) such a guest grew the
/// measure worker some 20 GiB past what the ledger reserved for it, beside the warm SP1 server. With
/// this one the guard ends it close to what was reserved, and the job is not claimed.
pub fn sp1_metal_measure_ceiling_bytes(total: u64) -> u64 {
    let need = crate::sp1_metal_sizing::WORKER_BYTES
        .saturating_add(sp1_measure_charge_bytes(total, false))
        .saturating_add(SP1_MEASURE_CHECK_BYTES)
        .saturating_add(SP1_MEASURE_CEILING_SLACK_BYTES);
    match total.checked_sub(DEFAULT_HOST_RESERVE_BYTES) {
        Some(generic) if generic > 0 => need.min(generic),
        _ => need,
    }
}

/// Room over a measurement's legitimate peak before the SP1 measure worker's guard ends it: the
/// runtime, the guest's public values and hints, and what the 50 ms guard polls let through.
pub const SP1_MEASURE_CEILING_SLACK_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Windows: room a measure worker's job commit limit ([`measure_job_commit_limit`]) leaves over
/// the guest's own memory cap, for what the executor itself commits beside the guest's pages (its
/// gas executors, the run's bookkeeping, an honest guest's public values and hints). Commit, not
/// resident memory: an allocation counts in full when it is made, touched or not. No Windows run
/// has measured an honest measurement's commit; this is four times what the Mac's guard leaves for
/// the same things ([`SP1_MEASURE_CEILING_SLACK_BYTES`]), and a limit that an honest measurement
/// reaches says so in a page (`dispatcher`), with the figure.
pub const WINDOWS_MEASURE_COMMIT_SLACK_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Windows: the commit a measure worker's processes may hold together (its job's limit,
/// `windows_job::new_worker_job_limited`), on a host with `total` bytes of RAM.
///
/// A guest's `write` to its public values or hint stream makes SP1's executor build a host buffer of
/// whatever size the guest names, in one allocation and for a fixed 256 cycles, outside the
/// executor's own cap, which counts the guest's pages only; and a worker that a guest took over
/// allocates what it likes. Linux ends such a worker at its cgroup's ceiling and a Mac's ends itself
/// at its footprint guard ([`sp1_metal_measure_ceiling_bytes`]); here the job refuses the allocation,
/// and the worker dies of it (a Rust allocation that fails aborts): a death the measure path counts
/// against the guest, as Linux counts a cgroup's kill. Without it one free measurement could take
/// all the host's commit, and with it the proofs in flight.
///
/// SP1: the worker, the CPU prover it keeps (the Mac's measured figures:
/// `sp1_metal_sizing::WORKER_BYTES`, `CPU_PROVER_BYTES`), the guest's pages up to the cap
/// ([`sp1_measure_cap_bytes`]), the measurement's layers of the pre-claim check
/// ([`SP1_MEASURE_CHECK_BYTES`]) and [`WINDOWS_MEASURE_COMMIT_SLACK_BYTES`]. A deep check raises its
/// worker's limit by what it was reserved, just before it is sent (`WorkerHandle::raise_job_commit_limit`):
/// the worker answers that one request and is ended. risc0 (and any other
/// backend measured on a pool): its measure charge, which its worker's own guard holds the guest
/// to, plus the same slack. Never on a worker that proves: under WDDM a process's VRAM is charged to
/// its commit (see `commit_figures`). Pagefile-backed sections (SP1's trace chunks are such, see
/// [`SP1_MEASURE_TRACE_SECTIONS_BYTES`]) do not count against a job's limit.
pub fn measure_job_commit_limit(backend: &str, total: u64) -> u64 {
    let guest = if backend == zkminer_prover_protocol::BACKEND_SP1 {
        crate::sp1_metal_sizing::WORKER_BYTES
            .saturating_add(crate::sp1_metal_sizing::CPU_PROVER_BYTES)
            .saturating_add(sp1_measure_cap_bytes(total))
            .saturating_add(SP1_MEASURE_CHECK_BYTES)
    } else {
        RISC0_EXECUTE_PEAK_BYTES.min(max_admissible_budget(total))
    };
    guest.saturating_add(WINDOWS_MEASURE_COMMIT_SLACK_BYTES)
}

/// What the measurement's layers of SP1's pre-claim provability check (the shape pass at five
/// tiers, completeness, the final-state memory check: `sp1_check::Sp1CheckRequest`) hold beside the
/// guest, which every SP1 measurement is charged with it, and its Windows job limit leaves room
/// for. Measured on the release build, as the rise of the worker's private commit over a plain
/// execution of the same job: 0.07-0.21 GiB on fibonacci, SHA-256 and Keccak at 10^7 and 10^8
/// cycles, an ECDSA guest, a precompile mix and three Ethereum blocks (98-241M cycles), the most on
/// 10^8 SHA-256 cycles; rounded up to 1 GiB, about five times that. The deeper layers do not run in
/// a measurement: a deep check is charged what its own prediction says ([`sp1_deep_check_bytes`]).
pub const SP1_MEASURE_CHECK_BYTES: u64 = 1024 * 1024 * 1024;

/// What a deep check (`WorkerCommand::Sp1DeepCheck`) is charged beyond a measurement: the
/// deeper layers' bytes its request asks for, as the measurement predicted them
/// (`Sp1DeepCheckRequest::peak_bytes`), and half a GiB for the runtime around them. The prediction
/// is a bound of its own: measured on the release build at 402M, the full check rose the worker's
/// commit by 3.7-5.3 GiB with one record in flight and 5.0-8.4 GiB with two (fibonacci, SHA-256 and
/// Keccak, two Ethereum blocks), against 6.0 and 10.5 GiB predicted; the precompile layer by 2.7
/// and 5.0 GiB on those blocks, against 4.9 and 9.2 GiB predicted.
pub fn sp1_deep_check_bytes(predicted: u64) -> u64 {
    predicted.saturating_add(512 * 1024 * 1024)
}

/// The SP1 execute peak the claim gate weighs (`WorkerPool::sp1_execute_provable_beside_server`)
/// for a measurement that reported `measured` bytes, on a host with `total` bytes of RAM, on Windows
/// or not (`windows`): the figure itself; for a 0 on Windows, what a measurement may grow by under
/// its job's limit (the cap and [`WINDOWS_MEASURE_COMMIT_SLACK_BYTES`]), since a Windows measure
/// worker that ran a guest reports at least a byte and a 0 there is no reading (an older worker, or
/// one that said nothing true); `None` (not gated, as before) for a 0 elsewhere, where a guest that
/// grew the worker by less than a page reads 0.
pub fn sp1_execute_peak_to_gate(measured: u64, windows: bool, total: u64) -> Option<u64> {
    match (measured, windows) {
        (0, true) => {
            Some(sp1_measure_cap_bytes(total).saturating_add(WINDOWS_MEASURE_COMMIT_SLACK_BYTES))
        }
        (0, false) => None,
        (peak, _) => Some(peak),
    }
}

/// Windows: the commit one measurement is charged (`WorkerPool::execute_cycles`), beside its RAM,
/// on a host with `total` bytes of RAM: what its worker's job limit (`measure_job_commit_limit`) lets
/// it commit beyond what the worker holds when it starts (its CPU prover, once built: `set_up`), and
/// for SP1 its trace chunks' sections ([`SP1_MEASURE_TRACE_SECTIONS_BYTES`]), which the limit does
/// not count. The most it can take, as RAM is charged its cap: a charge that covered only what an
/// ordinary guest takes would leave the rest to come out of the commit proofs were admitted on.
pub fn measure_commit_charge(backend: &str, total: u64, set_up: bool) -> u64 {
    let limit = measure_job_commit_limit(backend, total);
    if backend == zkminer_prover_protocol::BACKEND_SP1 {
        let held = if set_up {
            crate::sp1_metal_sizing::WORKER_BYTES
                .saturating_add(crate::sp1_metal_sizing::CPU_PROVER_BYTES)
        } else {
            0
        };
        limit
            .saturating_sub(held)
            .saturating_add(SP1_MEASURE_TRACE_SECTIONS_BYTES)
    } else {
        limit
    }
}

/// Windows: the commit an SP1 measurement takes in pagefile-backed sections, which no job limit
/// counts: SP1's portable executor maps each gas trace chunk with `memmap2`'s anonymous map
/// (`CreateFileMappingW` on the page file), about 2.2 GiB each (2^27 entries of 16 bytes, and a
/// ninth more), committed when mapped, and up to five live at once (two gas executors, two queued,
/// one being filled). Rounded up.
pub const SP1_MEASURE_TRACE_SECTIONS_BYTES: u64 = 12 * 1024 * 1024 * 1024;

/// SP1 Metal port ZS13b (owner option (c), DECISIONS.md amendment 1b): the guest memory an SP1
/// proof on a Mac is charged ON TOP of ZS3's table figure, at the claim and when the proof starts.
/// `measured`: the job's claim-time measurement (`ExecuteMeasurement::peak_host_bytes`: on a Mac
/// how far the measure worker's group grew over the execute; `0` = no measurement). On macOS the
/// measurement when there is one, else [`SP1_METAL_MEASURE_CAP_BYTES`] (4 GiB): a guest that passes
/// a measurement on a Mac uses no more. Off macOS `0`: the charge there is unchanged.
pub fn sp1_proof_guest_bytes(measured: u64) -> u64 {
    sp1_proof_guest_for(measured, cfg!(target_os = "macos"))
}

/// [`sp1_proof_guest_bytes`] on a Mac or not (`mac`), pure.
pub(crate) fn sp1_proof_guest_for(measured: u64, mac: bool) -> u64 {
    match (mac, measured) {
        (false, _) => 0,
        (true, 0) => SP1_METAL_MEASURE_CAP_BYTES,
        (true, m) => m,
    }
}

/// `/proc/pressure/memory`'s `full avg10`, in percent, above which the host is genuinely stalling.
///
/// This is the SYSTEM-wide PSI file, not a cgroup's `memory.pressure`. `full` means all non-idle
/// tasks were stalled on memory at once — time the machine lost outright, which is the thing to
/// react to. It is a better signal than free-memory thresholds
/// because it measures the symptom (stalling) rather than a proxy for it. A `full avg10` of
/// 67.95% has been seen on a host that was effectively unusable.
pub const STALL_BRAKE_PERCENT: f64 = 10.0;

/// Above this, the host is losing real time; stop admitting and raise an alarm.
pub const STALL_CRITICAL_PERCENT: f64 = 30.0;

/// How long to let `busctl` take. It talks to the user bus, so it CAN block; this bounds how long
/// a worker spawn waits for the cap. Bounded rather than absent because the respawn path is
/// latency-sensitive — a wedged bus must cost one timeout, not the spawn.
const CAP_TIMEOUT: Duration = Duration::from_secs(5);

/// `MemAvailable` from `/proc/meminfo`, in bytes.
///
/// The kernel's own estimate of what can be allocated without swapping — NOT `MemFree`, which
/// excludes reclaimable page cache and on this box reads ~9 GB while 26 GB is actually available.
///
/// On macOS there is no `/proc`; see [`macos_mem_available_bytes`] for the equivalent estimate.
#[cfg(not(windows))]
pub fn mem_available_bytes() -> Option<u64> {
    #[cfg(any(test, feature = "testing"))]
    if let Some(available) = mem_available_override() {
        return Some(available);
    }
    #[cfg(target_os = "macos")]
    let available = macos_mem_available_bytes();
    #[cfg(not(target_os = "macos"))]
    let available = parse_meminfo_kb(
        &std::fs::read_to_string("/proc/meminfo").ok()?,
        "MemAvailable",
    );
    within_mem_total_override(available)
}

/// `MemTotal` from `/proc/meminfo`, in bytes. On macOS, `sysctl hw.memsize`.
///
/// Known on macOS so the host-memory ledger's committed term (`can_admit`, `host_side_refusal`,
/// `sp1_concurrent_capacity`, `worker_memory_ceiling_bytes`) works there as it does on Linux,
/// instead of every caller's `unwrap_or(u64::MAX)` fail-open path.
/// `MemTotal` from `/proc/meminfo`, in bytes.
#[cfg(not(windows))]
pub fn mem_total_bytes() -> Option<u64> {
    #[cfg(any(test, feature = "testing"))]
    if let Some(total) = mem_total_override() {
        return Some(total);
    }
    #[cfg(target_os = "macos")]
    {
        sysctl_u64("hw.memsize").filter(|&b| b > 0)
    }
    #[cfg(not(target_os = "macos"))]
    {
        parse_meminfo_kb(&std::fs::read_to_string("/proc/meminfo").ok()?, "MemTotal")
    }
}

#[cfg(any(test, feature = "testing"))]
thread_local! {
    /// A test's installed RAM for this thread (`with_mem_total`, `with_test_host_memory`).
    static MEM_TOTAL_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
    /// A test's free memory for this thread (`with_test_host_memory`).
    static MEM_AVAILABLE_OVERRIDE: std::cell::RefCell<Option<std::rc::Rc<dyn Fn() -> u64>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `f` as if this host had `bytes` of RAM: on this thread, [`mem_total_bytes`] and
/// [`physical_total_bytes`] read `bytes`, and [`mem_available_bytes`] at most that, so a test of a
/// RAM-sized figure checks every size on any host (a 14 GiB CI runner as well as a 64 GiB Mac).
/// Restored when `f` returns or panics; nested calls restore the outer size. Tests only.
#[cfg(test)]
pub(crate) fn with_mem_total<R>(bytes: u64, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<u64>);
    impl Drop for Restore {
        fn drop(&mut self) {
            MEM_TOTAL_OVERRIDE.with(|o| o.set(self.0));
        }
    }
    let _restore = Restore(MEM_TOTAL_OVERRIDE.with(|o| o.replace(Some(bytes))));
    f()
}

/// Run `f` as if this host had `total` bytes of RAM of which `available()` are free whenever it
/// is asked: on this thread, [`mem_total_bytes`] and [`physical_total_bytes`] read `total` and
/// [`mem_available_bytes`] what `available` returns then, so a test can put a request short of
/// memory on any host and give the memory back when a worker is ended. Only the calling thread
/// reads them: a request is admitted on the thread that makes it. Restored when `f` returns or
/// panics. Tests only.
#[cfg(any(test, feature = "testing"))]
pub fn with_test_host_memory<R>(
    total: u64,
    available: impl Fn() -> u64 + 'static,
    f: impl FnOnce() -> R,
) -> R {
    struct Restore(Option<u64>, Option<std::rc::Rc<dyn Fn() -> u64>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            MEM_TOTAL_OVERRIDE.with(|o| o.set(self.0));
            MEM_AVAILABLE_OVERRIDE.with(|o| *o.borrow_mut() = self.1.take());
        }
    }
    let available: std::rc::Rc<dyn Fn() -> u64> = std::rc::Rc::new(available);
    let _restore = Restore(
        MEM_TOTAL_OVERRIDE.with(|o| o.replace(Some(total))),
        MEM_AVAILABLE_OVERRIDE.with(|o| o.borrow_mut().replace(available)),
    );
    f()
}

/// The RAM a test set for this thread (`with_mem_total`, `with_test_host_memory`), if any.
#[cfg(any(test, feature = "testing"))]
fn mem_total_override() -> Option<u64> {
    MEM_TOTAL_OVERRIDE.with(|o| o.get())
}

/// The free memory a test set for this thread (`with_test_host_memory`), if any, read now.
#[cfg(any(test, feature = "testing"))]
fn mem_available_override() -> Option<u64> {
    // Not called under the borrow: it may read memory figures itself.
    let available = MEM_AVAILABLE_OVERRIDE.with(|o| o.borrow().clone())?;
    Some(available())
}

/// `available`, at most a test's RAM for this thread (`with_mem_total`).
#[cfg(any(test, feature = "testing"))]
fn within_mem_total_override(available: Option<u64>) -> Option<u64> {
    match mem_total_override() {
        Some(total) => available.map(|a| a.min(total)),
        None => available,
    }
}

/// `available` as it is (only a test sets a RAM, `with_mem_total`).
#[cfg(not(any(test, feature = "testing")))]
#[inline]
fn within_mem_total_override(available: Option<u64>) -> Option<u64> {
    available
}

/// macOS's nearest equivalent of Linux's `MemAvailable`: pages that can be handed out without
/// compressing or swapping anyone's anonymous memory, i.e. free pages, file-backed pageable pages
/// (page cache, which the kernel drops on demand) and purgeable (volatile) pages, all read with
/// `sysctlbyname` and multiplied by `vm.pagesize`. Capped at `hw.memsize`.
///
/// Deliberately NOT `kern.memorystatus_level`, the kernel's own "percent available": that counts
/// anonymous memory the compressor could squeeze, and read 90% on a 36 GiB M5 Max whose
/// anonymous pages held 16 GB — the ledger would have admitted proofs into the compressor.
/// Anonymous memory is excluded here exactly as `MemAvailable` excludes it (without swap).
#[cfg(target_os = "macos")]
fn macos_mem_available_bytes() -> Option<u64> {
    let page = sysctl_u64("vm.pagesize").filter(|&p| p > 0)?;
    let pages = sysctl_u64("vm.page_free_count")?
        .saturating_add(sysctl_u64("vm.page_pageable_external_count")?)
        .saturating_add(sysctl_u64("vm.page_purgeable_count").unwrap_or(0));
    let bytes = pages.saturating_mul(page);
    Some(match mem_total_bytes() {
        Some(total) => bytes.min(total),
        None => bytes,
    })
}

/// An integer `sysctl` by name (`hw.memsize`, `vm.page_free_count`, ...), whether the kernel stores
/// it as 32 or 64 bits. `None` when the name does not exist or the value is not an integer.
#[cfg(target_os = "macos")]
pub(crate) fn sysctl_u64(name: &str) -> Option<u64> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut buf = [0u8; 8];
    let mut len: libc::size_t = buf.len();
    // SAFETY: `cname` is NUL-terminated; `buf` is writable for `len` bytes and the kernel writes at
    // most `len` bytes and stores the written size back into `len`. No new value is set.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    match len {
        4 => Some(u32::from_ne_bytes(buf[..4].try_into().ok()?) as u64),
        8 => Some(u64::from_ne_bytes(buf)),
        _ => None,
    }
}

/// A string `sysctl` by name (`machdep.cpu.brand_string`, ...), trimmed of its NUL and whitespace.
/// `None` when the name does not exist or the value is empty.
#[cfg(target_os = "macos")]
pub(crate) fn sysctl_string(name: &str) -> Option<String> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut len: libc::size_t = 0;
    // SAFETY: a NULL `oldp` asks only for the size, which the kernel stores into `len`.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` is writable for `len` bytes; the kernel writes at most that and updates `len`.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(len);
    let s = String::from_utf8_lossy(&buf)
        .trim_end_matches('\0')
        .trim()
        .to_string();
    (!s.is_empty()).then_some(s)
}

/// Windows: free physical memory, which (like `MemAvailable`) counts the reclaimable standby list.
///
/// RAM only. Windows also charges every allocation to its COMMIT limit, which is admitted
/// separately (`commit_figures`): most of a CUDA prover's commit is VRAM that is never in RAM.
#[cfg(windows)]
pub fn mem_available_bytes() -> Option<u64> {
    #[cfg(any(test, feature = "testing"))]
    if let Some(available) = mem_available_override() {
        return Some(available);
    }
    let available = win32::memory_status().map(|s| s.avail_phys);
    within_mem_total_override(available)
}

/// Windows: physical memory.
#[cfg(windows)]
pub fn mem_total_bytes() -> Option<u64> {
    #[cfg(any(test, feature = "testing"))]
    if let Some(total) = mem_total_override() {
        return Some(total);
    }
    win32::memory_status().map(|s| s.total_phys)
}

/// The second measure Windows admits a proof against, besides RAM: COMMIT, in bytes.
///
/// Windows has no overcommit: every allocation is charged against the commit limit (RAM plus page
/// files) when it is made, touched or not. And under WDDM every byte of GPU memory a process
/// allocates is charged too, one for one, while its working set and free RAM do not move (measured
/// here for `cudaMalloc`, `cudaMallocAsync` and `cuMemCreate`; NVIDIA: it is Windows' doing, and
/// GeForce cards cannot leave WDDM). So an SP1 proof on an RTX 5090 commits 63 GB with 37 GB of it
/// in RAM, and an idle SP1 server keeps 22 GB of VRAM and so 22 GB of commit.
///
/// Running into the limit does not necessarily fail: a page file whose maximum is above its current
/// size (system-managed, the default) grows on demand, so ordinary allocations and GPU allocations
/// past the limit still succeed (measured). `growth` is how far the page files can still grow,
/// within the free space of their disks.
///
/// The one thing that does fail at the limit is PINNED host memory (`cudaMallocHost`, measured: it
/// does not wait for the page file to grow). `free_now`, the commit free without any growth, is
/// what the margin for it (`PINNED_COMMIT_MARGIN_BYTES`) is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitFigures {
    /// Free commit plus page-file growth: what proofs may still commit.
    pub available: u64,
    /// The commit limit plus page-file growth: the most that can ever be committed.
    pub total: u64,
    /// Free commit without growth.
    pub free_now: u64,
    /// The commit limit as it is now, without growth.
    pub limit: u64,
}

/// Windows: the commit figures (`CommitFigures`); `None` elsewhere, where admission is by RAM alone.
#[cfg(windows)]
pub fn commit_figures() -> Option<CommitFigures> {
    win32::memory_status_with_growth().map(|s| commit_figures_of(&s))
}

#[cfg(not(windows))]
pub fn commit_figures() -> Option<CommitFigures> {
    None
}

/// `CommitFigures` from what Windows reports.
pub fn commit_figures_of(s: &WindowsMemoryStatus) -> CommitFigures {
    CommitFigures {
        available: s.commit_free.saturating_add(s.commit_growth),
        total: s.commit_limit.saturating_add(s.commit_growth),
        free_now: s.commit_free,
        limit: s.commit_limit,
    }
}

/// Free commit (without page-file growth) that a proof must find before it starts, beyond what it
/// will take: pinned host allocations fail at the commit limit instead of waiting for the page file
/// to grow (measured: `cudaMallocHost` of 2 GiB failed in 16 ms with 1 GiB free and succeeded with
/// 6 GiB free). Windows grows a page file once commit reaches 90% of the limit, so normally far
/// more than this is free. On a small machine it is a twentieth of the limit
/// (`pinned_commit_margin`), which stays below the tenth Windows keeps free by growing.
pub const PINNED_COMMIT_MARGIN_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// The pinned margin (`PINNED_COMMIT_MARGIN_BYTES`) for a commit `limit`.
pub fn pinned_commit_margin(limit: u64) -> u64 {
    PINNED_COMMIT_MARGIN_BYTES.min(limit / 20)
}

/// How a proof's host part can start, by `WorkerPool::reserve_commit`'s rule: `host_need` (the RAM
/// the admitted proofs have still to take, plus the pinned margin) must be free commit without
/// growth. `Now` when it is; `AfterGrowing(n)` when the page file can grow by the `n` short
/// (grow it first, `grow_commit`, then check again); `No` when not even its growth covers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCommitStart {
    Now,
    AfterGrowing(u64),
    No,
}

/// See `HostCommitStart`.
pub fn host_commit_start(figures: &CommitFigures, host_need: u64) -> HostCommitStart {
    if figures.free_now >= host_need {
        HostCommitStart::Now
    } else if figures.available >= host_need {
        HostCommitStart::AfterGrowing(host_need - figures.free_now)
    } else {
        HostCommitStart::No
    }
}

/// Windows: make the page files grow now so that `bytes` more than is free can be committed, by
/// committing that much (untouched: it takes no RAM) and releasing it at once; whether it did.
///
/// A system-managed page file grows only when commit reaches the limit (measured: it did not grow
/// at 90%), so proofs that count on its growth run commit to the very edge, where pinned host
/// memory fails rather than wait (`PINNED_COMMIT_MARGIN_BYTES`). Grown ahead of a proof, it holds:
/// measured, the extension was still there 20 s after the commit that caused it was released (and
/// gone within a minute), and once the proof's own allocations use it, it cannot shrink below
/// them. The commit is at the limit only for the moment the growth takes (about 0.1 s for 8 GiB).
pub fn grow_commit(bytes: u64) -> bool {
    #[cfg(windows)]
    {
        let Some(status) = win32::memory_status() else {
            return false;
        };
        let Ok(n) = usize::try_from(status.commit_free.saturating_add(bytes)) else {
            return false;
        };
        win32::commit_and_release(n)
    }
    #[cfg(not(windows))]
    {
        let _ = bytes;
        false
    }
}

/// How far page files can still grow, in bytes: each one's maximum less its current size, within
/// the free space of its disk less `PAGE_FILE_DISK_MARGIN_BYTES` (Windows will not fill a disk).
/// `page_files` holds (current size, maximum size, free space of its disk if known); a page file on
/// a disk whose free space cannot be read is not counted on to grow.
pub fn page_file_growth(page_files: &[(u64, u64, Option<u64>)]) -> u64 {
    page_files
        .iter()
        .fold(0u64, |sum, &(current, maximum, disk_free)| {
            let room = disk_free.map_or(0, |d| d.saturating_sub(PAGE_FILE_DISK_MARGIN_BYTES));
            sum.saturating_add(maximum.saturating_sub(current).min(room))
        })
}

/// Free disk space a growing page file is not counted on to take.
pub const PAGE_FILE_DISK_MARGIN_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// [`page_file_growth`] for a claim: each page file's disk (`page_files`: drive such as `C:`, then
/// [`page_file_growth`]'s figures) less what `held` says the miner has promised on that drive
/// already (a proof's segment files: [`set_disk_held`]). The same free bytes are then counted once:
/// as room for the page file to grow or as room for a proof's files, never as both.
pub fn page_file_growth_beside(
    page_files: &[(Option<String>, u64, u64, Option<u64>)],
    held: &[(String, u64)],
) -> u64 {
    let files: Vec<(u64, u64, Option<u64>)> = page_files
        .iter()
        .map(|(drive, current, maximum, disk_free)| {
            let on_drive = drive.as_deref().map_or(0, |drive| {
                held.iter()
                    .filter(|(d, _)| d.eq_ignore_ascii_case(drive))
                    .fold(0u64, |sum, (_, bytes)| sum.saturating_add(*bytes))
            });
            (
                *current,
                *maximum,
                disk_free.map(|f| f.saturating_sub(on_drive)),
            )
        })
        .collect();
    page_file_growth(&files)
}

/// Reads what the miner has promised on each drive (`C:`, bytes) for files it will write.
pub type DiskHeldReader = fn() -> Vec<(String, u64)>;

/// What the miner has promised on each drive for files it will write: registered once at startup
/// by the miner ([`set_disk_held`]); none when not registered.
static DISK_HELD: std::sync::OnceLock<DiskHeldReader> = std::sync::OnceLock::new();

/// At startup: how to read the disk space the miner has promised on each drive (`C:`) for files it
/// will write, such as a proof's risc0 segments. A claim's commit figures
/// ([`claim_commit_figures`]) do not count on a page file growing into it.
pub fn set_disk_held(read: DiskHeldReader) {
    let _ = DISK_HELD.set(read);
}

/// What [`set_disk_held`]'s reader says now.
#[cfg(windows)]
fn disk_held() -> Vec<(String, u64)> {
    DISK_HELD.get().map_or_else(Vec::new, |read| read())
}

/// The promised disk space changed (a reservation made or given back): the next claim reads it
/// again rather than a cached figure.
pub fn disk_held_changed() {
    #[cfg(windows)]
    win32::forget_claim_growth();
}

/// How large the page files are now, in bytes, summed (Windows; `None` elsewhere or where they
/// cannot be read): a page file that grew during a proof attempt took that much of its disk.
pub fn page_files_size() -> Option<u64> {
    #[cfg(windows)]
    {
        let files = win32::page_files();
        (!files.is_empty()).then(|| {
            files
                .iter()
                .fold(0u64, |sum, (current, _, _)| sum.saturating_add(*current))
        })
    }
    #[cfg(not(windows))]
    None
}

/// The commit figures a CLAIM is weighed against (Windows): [`commit_figures`], with the page files'
/// growth counted only into disk space the miner has not promised to a proof's files already
/// ([`page_file_growth_beside`]). Not for a proof already held: its start is admitted on
/// [`commit_figures`], as before, so a lock is never refused at its start for this.
#[cfg(windows)]
pub fn claim_commit_figures() -> Option<CommitFigures> {
    win32::memory_status_with_claim_growth().map(|s| commit_figures_of(&s))
}

#[cfg(not(windows))]
pub fn claim_commit_figures() -> Option<CommitFigures> {
    None
}

/// Physical memory, in bytes (`mem_total_bytes`, read without the cgroup or commit question).
pub fn physical_total_bytes() -> Option<u64> {
    #[cfg(all(windows, any(test, feature = "testing")))]
    if let Some(total) = mem_total_override() {
        return Some(total);
    }
    #[cfg(windows)]
    {
        win32::memory_status().map(|s| s.total_phys)
    }
    #[cfg(not(windows))]
    {
        mem_total_bytes()
    }
}

/// What the pressure check (`classify_pressure`) reads as available: `mem_available_bytes`, except
/// on Windows, where it is the smaller of free RAM and what proofs may still commit
/// (`CommitFigures::available`), each counting what IDLE workers hold of it as free (`idle_ram`,
/// `idle_commit`): a proof that needs it stops them (`WorkerPool::idle_reclaimable_host_bytes`), so
/// braking on it would stop the dispatch that gives it back. macOS counts `idle_ram` the same way.
pub fn pressure_available_bytes(idle_ram: u64, idle_commit: u64) -> Option<u64> {
    #[cfg(windows)]
    {
        let s = win32::memory_status_with_growth()?;
        let commit = commit_figures_of(&s).available.saturating_add(idle_commit);
        Some(s.avail_phys.saturating_add(idle_ram).min(commit))
    }
    // macOS: what idle workers (and running proofs) hold is unified memory that free + reclaimable
    // pages leave out, and that a dispatch gives back or proves on: counted as available, never
    // above the RAM there is (review A-2). No commit limit here.
    #[cfg(target_os = "macos")]
    {
        let _ = idle_commit;
        let available = mem_available_bytes()?.saturating_add(idle_ram);
        Some(mem_total_bytes().map_or(available, |total| available.min(total)))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (idle_ram, idle_commit);
        mem_available_bytes()
    }
}

/// Windows: `(commit limit, free commit)`, in bytes: physical memory plus page files, and what of
/// that no process has committed yet. `None` elsewhere.
#[cfg(windows)]
pub fn commit_bytes() -> Option<(u64, u64)> {
    win32::memory_status().map(|s| (s.commit_limit, s.commit_free))
}

#[cfg(not(windows))]
pub fn commit_bytes() -> Option<(u64, u64)> {
    None
}

/// What Windows reports, in bytes: `GlobalMemoryStatusEx`, and how far the page files can grow
/// (`page_file_growth`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsMemoryStatus {
    pub total_phys: u64,
    pub avail_phys: u64,
    /// Physical memory plus page files, as they are now: what all processes together may commit.
    pub commit_limit: u64,
    /// The commit limit less what is committed now.
    pub commit_free: u64,
    /// How much larger the page files can still grow (`page_file_growth`): 0 for a fixed one.
    pub commit_growth: u64,
}

/// What a process tree holds, in bytes (`tree_memory`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TreeMemory {
    /// Committed now (private commit charge, `PagefileUsage`, which on Windows includes the VRAM
    /// the processes allocated, and the kernel pool charged to them).
    pub commit: u64,
    /// In RAM now: the private working set (pinned memory included), not the pages shared with
    /// other processes.
    pub ram: u64,
}

/// Windows: what a process and every process it started (`process_tree`) hold now, summed
/// (`TreeMemory`). `None` when the root cannot be read (exited, or a different process with the
/// number).
#[cfg(windows)]
pub fn tree_memory(root: u32, root_started: Option<u64>) -> Option<TreeMemory> {
    let tree = process_tree(root, root_started);
    let (root_pid, _) = *tree.first()?;
    let mut sum = TreeMemory::default();
    let mut root_read = false;
    for (pid, started) in tree {
        // Query rights only (`win32::Process::memory`): a process a Low worker starts grants this
        // user no more, and asking for `PROCESS_VM_READ` too skipped it.
        let Some(process) = win32::open(pid, win32::PROCESS_QUERY_LIMITED_INFORMATION) else {
            continue;
        };
        // The number may have been reused since the tree was walked.
        if process.creation_time() != Some(started) {
            continue;
        }
        let Some(m) = process.memory() else {
            continue;
        };
        root_read |= pid == root_pid;
        sum.commit = sum.commit.saturating_add(m.commit);
        sum.ram = sum.ram.saturating_add(m.ram);
    }
    root_read.then_some(sum)
}

/// What processes hold of the host's commit and RAM, in bytes, as the miner reads them by job
/// (`job_commit_of`, `ours_now`), not by the parent walk: a worker's job holds everything it ever
/// started (no process breaks away), whatever its parent or the access it grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CommitHeld {
    /// Committed privately (the job's own accounting where it is asked; under WDDM the VRAM the
    /// processes allocated is in it), and charged to their pool quotas.
    pub private: u64,
    /// Taken by the pagefile-backed sections the processes hold or map (`SharedCommitUsage`),
    /// counted once for every process that holds one: SP1's portable executor maps its trace chunks
    /// so (memmap2's anonymous map), and so can any process, for commit no private figure shows.
    pub shared: u64,
    /// In RAM: their private working sets.
    pub ram: u64,
    /// Whether every one of the processes could be read (a process may refuse the miner; a Windows
    /// that does not report shared commit reads none). If not, the figures are floors.
    pub complete: bool,
}

impl CommitHeld {
    /// All of it: private and section commit.
    pub fn commit(&self) -> u64 {
        self.private.saturating_add(self.shared)
    }

    #[cfg(windows)]
    fn add(&mut self, other: CommitHeld) {
        self.private = self.private.saturating_add(other.private);
        self.shared = self.shared.saturating_add(other.shared);
        self.ram = self.ram.saturating_add(other.ram);
        self.complete &= other.complete;
    }
}

/// How far the host's commit grew for something other than the miner's own processes between two
/// readings: `committed` is the commit limit less free commit (the page file growing or shrinking
/// moves neither), `ours` what every worker's job and the miner itself held (`ours_now`), at the
/// start and now. `None` when either reading of ours is not complete: what could not be read may
/// be what grew.
///
/// The private part counts as its growth. Section commit counts in full as it is now, not as its
/// growth: a section is counted once for every process of ours that holds it, so a growth figure
/// could be lowered by spreading a section over more of them before and closing it after, and a
/// worker could then make commit it took itself read as another's. Taken whole, the sections ours
/// hold now only ever lower the result. Commit a worker leaves in no process the miner reads (a
/// handle given to another program's process, kernel memory charged to no process) is not
/// attributed to it, so the answer is the miner's best reading, not a proof of whose doing it was.
pub fn foreign_commit_growth(
    committed_start: u64,
    ours_start: CommitHeld,
    committed_now: u64,
    ours_now: CommitHeld,
) -> Option<u64> {
    if !(ours_start.complete && ours_now.complete) {
        return None;
    }
    let grew = i128::from(committed_now) - i128::from(committed_start);
    let ours_grew = i128::from(ours_now.private) - i128::from(ours_start.private);
    let foreign = grew - ours_grew - i128::from(ours_now.shared);
    Some(u64::try_from(foreign.max(0)).unwrap_or(u64::MAX))
}

/// Windows: what worker `pid`'s job (`netwatch::register_job`) holds now (`CommitHeld`): every process
/// in it and its nested jobs. `None` when the worker has no job the miner holds.
#[cfg(windows)]
pub fn job_commit_of(pid: u32) -> Option<CommitHeld> {
    let job = crate::netwatch::job_of(pid)?;
    Some(win32::job_held(&job))
}

/// Windows: what the miner's own processes hold now (`CommitHeld`): every live worker's job,
/// proving or measuring, and the miner itself.
#[cfg(windows)]
pub fn ours_now() -> CommitHeld {
    let mut held = win32::own_held();
    for (_, job) in crate::netwatch::worker_jobs() {
        held.add(win32::job_held(&job));
    }
    held
}

/// Pull one `kB` field out of `/proc/meminfo` and return it in bytes.
///
/// Split out so the parse is testable without a particular host: the field order and the presence
/// of `MemAvailable` both vary by kernel version.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn parse_meminfo_kb(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name != key {
            continue;
        }
        let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
        return kb.checked_mul(1024);
    }
    None
}

/// `full avg10` from `/proc/pressure/memory`, as a percentage.
///
/// `None` when PSI is unavailable (`CONFIG_PSI` off, or an old kernel), in which case callers must
/// fall back to a free-memory floor rather than treating the absence as "no pressure".
#[cfg(not(windows))]
pub fn memory_stall_percent() -> Option<f64> {
    parse_pressure_full_avg10(&std::fs::read_to_string("/proc/pressure/memory").ok()?)
}

/// Windows has no PSI: unavailable, so the callers use the free-memory floor. Not read: there a
/// path rooted at `/` is relative to the current drive, and any local account may create
/// `\proc\pressure\memory` at its root, whose line would then hold every claim back.
#[cfg(windows)]
pub fn memory_stall_percent() -> Option<f64> {
    None
}

#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn parse_pressure_full_avg10(text: &str) -> Option<f64> {
    for line in text.lines() {
        if !line.starts_with("full ") {
            continue;
        }
        for field in line.split_whitespace() {
            if let Some(v) = field.strip_prefix("avg10=") {
                return v.parse().ok();
            }
        }
    }
    None
}

/// Cumulative count of processes in our cgroup subtree killed by ANY OOM killer.
///
/// This is the signal that makes a kill attributable, and getting it from the right place matters:
///
/// * A worker's own scope cgroup is destroyed the instant its last process exits (verified), so
///   reading the victim's own `memory.events` after the fact always loses the race.
/// * `memory.events` is HIERARCHICAL — an ancestor's counter includes its descendants' kills
///   (verified: `app.slice` went 2 -> 3 when a child scope was OOM-killed) — and the ancestor
///   persists. So we read an ancestor and compare across the worker's lifetime.
/// * cgroup v2 defines `oom_kill` as kills by any OOM killer, so this covers BOTH shapes we have
///   seen: a cgroup-limit kill and a global one.
pub fn oom_kill_count() -> Option<u64> {
    let events = std::fs::read_to_string(oom_events_path()?).ok()?;
    parse_oom_kill(&events)
}

pub(crate) fn parse_oom_kill(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("oom_kill ") {
            return rest.trim().parse().ok();
        }
    }
    None
}

/// The ancestor cgroup whose `memory.events` we watch.
///
/// Our own cgroup is not enough: an adopted worker lives in a SIBLING scope under `app.slice`, not
/// under us. We walk up to a level that contains both.
#[cfg(not(windows))]
fn oom_events_path() -> Option<std::path::PathBuf> {
    let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    // cgroup v2: a single line, "0::/path".
    let rel = own
        .lines()
        .next()?
        .rsplit_once("::")
        .map(|(_, p)| p)?
        .trim();
    let mut dir = std::path::PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    // Walk up until we find a level that has memory.events AND is high enough to contain the
    // transient scopes our workers are adopted into (those are siblings of our own scope).
    for _ in 0..6 {
        if !dir.pop() {
            break;
        }
        let candidate = dir.join("memory.events");
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

/// Windows has no cgroups (a path rooted at `/` there names a folder at the current drive's root,
/// which any local account may create): no counter, so a kill is not attributed to the host.
#[cfg(windows)]
fn oom_events_path() -> Option<std::path::PathBuf> {
    None
}

/// The ceiling to put on a single worker.
///
/// Deliberately generous: this layer's job is "no ONE worker can take the host down", not "the sum
/// of workers fits". Making it tight enough to guarantee the sum would refuse a lone proof that
/// would have fitted perfectly well — on this 28 GB box, dividing by two slots gives 12.5 GB and
/// would kill a single 17.6 GB SP1 proof that had the machine to itself. Keeping the workers from
/// summing past RAM is admission control's job, where it can be done with knowledge of what is
/// already in flight.
pub fn worker_memory_ceiling_bytes(reserve: u64) -> Option<u64> {
    // Physical memory, not Windows' commit limit (`mem_total_bytes` there): SP1 sizes pinned host
    // buffers from this, and pinned memory has to sit in RAM.
    let total = physical_total_bytes()?;
    total.checked_sub(reserve).filter(|c| *c > 0)
}

/// Put a kernel-enforced memory ceiling on an ALREADY-SPAWNED pid, best effort.
///
/// Adoption rather than a wrapper, and that is the whole point. `systemd-run --scope` FORKS: the
/// pid the caller holds is the wrapper's, not the worker's (verified — we spawned a `sleep` through
/// it and got two different pids). Every pid-keyed thing in this crate would break on that:
/// `child.id()`, the `waitid` exit probe, `exit_reason`, the `reaped` gate, the process-group sweep,
/// and `PR_SET_PDEATHSIG` (which would protect the wrapper, leaving the real worker unparented).
/// Handing systemd a pid we already own keeps all of it intact — the pid, the process group and the
/// parent relationship are untouched, and the cap still comes from the kernel.
///
/// `MemorySwapMax=0` is deliberate. Swap turns a kill into a stall, and for a prover that is the
/// worse outcome: a killed proof can be released and retried, whereas a thrashing one takes the
/// host's responsiveness with it — which is the failure this module exists to prevent. A cgroup
/// kill otherwise burns gigabytes of swap (4 GB, in one observed case) on its way down for no
/// benefit.
///
/// Best effort by design: no systemd user bus, no `busctl`, a different init, or a container
/// without delegation all mean no cap, and that must not stop a worker from starting. The
/// `oom_score_adj` layer still protects the host in that case.
///
/// Known limit, and it is wider than it looks: `StartTransientUnit` returns a systemd JOB, so the
/// pid is moved into the capped cgroup ASYNCHRONOUSLY — `Ok` means "systemd accepted the request",
/// not "the ceiling is in force". Between `spawn` and the job completing, a process that allocates
/// catastrophically can still escape the cap. Workers perform a handshake before doing any real
/// work, so the margin is wide in practice, but this is why the `oom_score_adj` layer is not
/// redundant: it is in effect from `exec` onwards with no window at all.
/// The transient-scope unit name for a worker, derived purely from `(unit_hint, pid)`.
///
/// Deterministic on purpose, so the readers that need to prove provenance — `peak_memory_of_pid`,
/// `current_memory_of_pid` — can reconstruct the expected name instead of the dispatcher having to
/// carry it in shared state. Those readers take no lock (avoiding the `bus_id_for_slot` deadlock),
/// so there is nowhere lock-free for a per-worker string to live.
pub fn cap_unit_name(unit_hint: &str, pid: u32) -> String {
    format!(
        "{CAP_UNIT_PREFIX}{}-{}.scope",
        sanitize_unit(unit_hint),
        pid
    )
}

/// The leaf name a worker's cgroup must have for the memory readers to trust its counters: the
/// cgroup of its own the miner made for it (`containment`), else its scope ([`cap_unit_name`]).
pub fn worker_cgroup_leaf(unit_hint: &str, pid: u32) -> String {
    #[cfg(target_os = "linux")]
    {
        crate::containment::cgroup_leaf(unit_hint, pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        cap_unit_name(unit_hint, pid)
    }
}

/// Windows has no resident-memory ceiling that kills: a Job Object limits COMMITTED memory, which
/// for a CUDA process is no measure of what it holds (see the module docs), so a cap sized from RAM
/// could kill a proof that fits. Until one is measured against real provers there is none, and
/// admission control is the layer that keeps workers from summing past RAM.
#[cfg(windows)]
pub fn cap_process_memory(_pid: u32, _unit_hint: &str, _max_bytes: u64) -> Result<String, String> {
    Err("no per-worker memory ceiling on Windows".to_string())
}

#[cfg(not(windows))]
pub fn cap_process_memory(pid: u32, unit_hint: &str, max_bytes: u64) -> Result<String, String> {
    let unit = cap_unit_name(unit_hint, pid);
    let mut cmd = std::process::Command::new("busctl");
    cmd.args([
        "--user",
        "call",
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "StartTransientUnit",
        "ssa(sv)a(sa(sv))",
        &unit,
        "fail",
        // FOUR properties. `CollectMode` is the fourth and it is not optional: systemd's default
        // (`inactive`) unloads a transient unit when it goes inactive but NOT when it FAILS, and a
        // worker that is SIGKILLed — by its own ceiling, by the 20-proof recycle, by a timeout, by
        // shutdown phase 3 — leaves a failed unit behind every single time (a scope can sit
        // `loaded failed` long after its process is gone). Nothing here ever calls StopUnit or
        // ResetFailed, so a long run accumulates one per spawn. Worse, the unit name embeds the pid
        // and the mode is `fail`, so a lingering unit whose pid gets reused makes StartTransientUnit
        // fail and that worker runs UNCAPPED, reported only as a warning.
        "4",
        "CollectMode",
        "s",
        "inactive-or-failed",
        "PIDs",
        "au",
        "1",
        &pid.to_string(),
        "MemoryMax",
        "t",
        &max_bytes.to_string(),
        "MemorySwapMax",
        "t",
        "0",
        "0",
    ]);
    match zkminer_prover_protocol::proc::output_with_timeout(&mut cmd, CAP_TIMEOUT, 16 * 1024) {
        // The exit status is the answer: nothing reads busctl's output, whole or not.
        zkminer_prover_protocol::proc::Outcome::Ran { success: true, .. }
        | zkminer_prover_protocol::proc::Outcome::Incomplete { success: true, .. } => Ok(unit),
        other => Err(other.describe()),
    }
}

/// systemd unit names accept a restricted character set; anything else must be replaced rather than
/// producing an unusable name (backend keys contain `:`, as in `risc0:cuda:0`).
pub(crate) fn sanitize_unit(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

/// Peak memory of a pid's whole cgroup SUBTREE, in bytes.
///
/// `memory.peak` is the right source and the only cheap one: it is a true high-water mark, it needs
/// no sampling, and it covers DESCENDANTS — verified at 319 MB while a grandchild held 300 MB, which
/// is what makes `sp1-gpu-server` (forked by the SDK, two levels down) visible at all.
///
/// Two caveats, both load-bearing:
///
/// * It must be read while the worker is ALIVE. A transient scope is destroyed with its last
///   process, taking the counter with it (verified). So the benchmark reads this before shutting a
///   worker down, not after.
/// * cgroup v2 does NOT migrate existing charges when a pid is adopted, so this counts only what was
///   allocated after the move. Workers are adopted within milliseconds of `spawn`, having allocated
///   almost nothing, so the undercount is negligible — but it is also why `cap_process_memory`'s
///   ceiling is not retroactive.
#[cfg(not(windows))]
pub fn peak_memory_of_pid(pid: u32, expected_unit: Option<&str>) -> Option<u64> {
    let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let rel = cg.lines().next()?.rsplit_once("::").map(|(_, p)| p)?.trim();

    // ONLY the cgroup we created for THIS worker, matched by its exact unit name. Without a
    // provenance check the function silently measures whatever cgroup the pid happens to sit in, and
    // when the cap did not apply — a supported state, since it is best effort — that is the MINER'S
    // OWN cgroup. On this host the session scope's `memory.peak` reads 16.7 GB and the enclosing
    // `app.slice` 25.8 GB, both lifetime subtree high-water marks having nothing to do with one
    // proof. Such a figure would be persisted as the backend's expected peak and refuse every job
    // from then on.
    //
    // A prefix check like `leaf.starts_with("zkminer-")` is a NAME, not provenance, and is not
    // enough: a leftover `zkminer-gputest.scope` can be sitting in the hierarchy, and the natural
    // way to run a miner under a limit is `systemd-run --user --unit=zkminer-soak --scope`. In
    // either case a worker whose cap failed sits in a cgroup whose leaf matches the prefix, and a
    // prefix guard would wave through exactly the lifetime figure it is meant to reject. An exact
    // match against the unit `cap_process_memory` reported cannot be satisfied by an ancestor.
    let unit = expected_unit?;
    if rel.rsplit('/').next() != Some(unit) {
        return None;
    }

    let path = std::path::PathBuf::from("/sys/fs/cgroup")
        .join(rel.trim_start_matches('/'))
        .join("memory.peak");
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Windows has no cgroups: not measured. (A path rooted at `/` there names a folder at the current
/// drive's root, which any local account may create.)
#[cfg(windows)]
pub fn peak_memory_of_pid(_pid: u32, _expected_unit: Option<&str>) -> Option<u64> {
    None
}

/// Bytes this worker's cgroup holds in ANONYMOUS memory right now.
///
/// Anonymous, not `memory.current`, and the distinction is the whole correctness of the credit this
/// feeds. `memory.current` charges the page cache too, and `MemAvailable` ALREADY counts reclaimable
/// page cache as available — so crediting `memory.current` against a proof's expected peak counts
/// those pages twice: once as headroom and once as a discount. On this box a single user slice
/// reads `anon 465 MiB` against `file 18.3 GiB`, so the over-credit is not marginal, it is most of
/// the number.
///
/// Left uncorrected, that compounds with an unfloored subtraction into the original freeze: once the
/// credit exceeds the expected peak the increment is zero, `fits_now` reduces to "is the host reserve
/// free", and four concurrent provers are admitted onto a box with 4 GiB left — the exact freeze
/// this guards against — and `can_admit` documents on `fits_now` why anon, unlike `memory.current`,
/// is safe to credit in full.
///
/// Anonymous pages are the right quantity on two counts: they are what a prover actually holds, and
/// with `MemorySwapMax=0` on the worker's scope they cannot be reclaimed, so `MemAvailable` genuinely
/// excludes them.
///
/// `None` on the same terms as `peak_memory_of_pid`, and for the same reason: a figure from a cgroup
/// we did not create describes something other than this worker.
#[cfg(all(unix, not(target_os = "macos")))]
pub fn anon_memory_of_pid(pid: u32, expected_unit: Option<&str>) -> Option<u64> {
    let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let rel = cg.lines().next()?.rsplit_once("::").map(|(_, p)| p)?.trim();
    // Exact unit, for the reason given on `peak_memory_of_pid`.
    let unit = expected_unit?;
    if rel.rsplit('/').next() != Some(unit) {
        return None;
    }
    let path = std::path::PathBuf::from("/sys/fs/cgroup")
        .join(rel.trim_start_matches('/'))
        .join("memory.stat");
    parse_memory_stat_anon(&std::fs::read_to_string(path).ok()?)
}

/// macOS: what a worker (and anything it forked into its process group) holds right now, as the
/// kernel's `phys_footprint`, the figure Activity Monitor calls "Memory" and the one jetsam acts on.
/// On unified memory it includes the GPU allocations the process made (IOAccelerator memory), which
/// is right here: they come out of the same RAM that `mem_available_bytes` counts. `pid` is the
/// group leader (every worker leads its own group). There are no cgroups, so `_expected_unit` has
/// nothing to match; a pid that is not a live group leader answers `None`.
#[cfg(target_os = "macos")]
pub fn anon_memory_of_pid(pid: u32, _expected_unit: Option<&str>) -> Option<u64> {
    let id = proc_identity(pid)?;
    if id.pgid != pid as i32 {
        return None;
    }
    macos_group_footprint(pid as i32).map(|f| f.current)
}

/// Sum of `phys_footprint` now, and of each member's lifetime peak, across a process group.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Footprint {
    pub current: u64,
    /// Over-counts like the Linux `VmHWM` sum (members' peaks need not coincide): the safe direction.
    pub peak: u64,
}

/// `Footprint` of process group `pgid` from `proc_listpids(PROC_PGRP_ONLY)` and
/// `proc_pid_rusage(RUSAGE_INFO_V4)`, or `None` if no member could be read.
#[cfg(target_os = "macos")]
pub fn macos_group_footprint(pgid: i32) -> Option<Footprint> {
    if pgid <= 0 {
        return None;
    }
    const PROC_PGRP_ONLY: u32 = 2; // <sys/proc_info.h>
    let mut buf = vec![0 as libc::pid_t; 256];
    let bytes = (buf.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
    // SAFETY: the buffer holds `bytes` bytes and the call writes at most that many.
    let n =
        unsafe { libc::proc_listpids(PROC_PGRP_ONLY, pgid as u32, buf.as_mut_ptr().cast(), bytes) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize / std::mem::size_of::<libc::pid_t>());
    let mut total = Footprint {
        current: 0,
        peak: 0,
    };
    let mut found = false;
    for pid in buf.into_iter().filter(|&p| p > 0) {
        if let Some(f) = macos_pid_footprint(pid as u32) {
            total.current = total.current.saturating_add(f.current);
            total.peak = total.peak.saturating_add(f.peak);
            found = true;
        }
    }
    found.then_some(total)
}

/// `phys_footprint` and its lifetime maximum for one process (our own children need no privilege).
#[cfg(target_os = "macos")]
pub fn macos_pid_footprint(pid: u32) -> Option<Footprint> {
    // SAFETY: plain old data; `proc_pid_rusage` fills at most one `rusage_info_v4`.
    let mut ri: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid as libc::c_int,
            libc::RUSAGE_INFO_V4,
            (&mut ri as *mut libc::rusage_info_v4).cast(),
        )
    };
    (rc == 0).then_some(Footprint {
        current: ri.ri_phys_footprint,
        peak: ri.ri_lifetime_max_phys_footprint.max(ri.ri_phys_footprint),
    })
}

/// The `anon` line of a cgroup v2 `memory.stat`, in bytes.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn parse_memory_stat_anon(text: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("anon ") {
            return rest.trim().parse().ok();
        }
    }
    None
}

/// Prefix of every transient scope this module creates, and the marker that tells a cgroup of ours
/// from one we merely happen to be sitting in.
pub(crate) const CAP_UNIT_PREFIX: &str = "zkminer-";

/// Fallback peak for a worker with no cgroup of its own: the sum of `VmHWM` across its process group.
///
/// Over-counts, because the members' peaks need not be simultaneous — which is the safe direction
/// for an admission decision. `proc_root` is a parameter so the arithmetic is testable against a
/// synthetic tree.
pub fn process_group_peak_bytes(proc_root: &std::path::Path, pgid: i32) -> Option<u64> {
    // macOS has no `/proc`: the real tree is asked of libproc (M6). A synthetic root (tests) still
    // goes through the parser below.
    #[cfg(target_os = "macos")]
    if proc_root == std::path::Path::new("/proc") {
        return macos_group_footprint(pgid).map(|f| f.peak);
    }
    let entries = std::fs::read_dir(proc_root).ok()?;
    let mut total = 0u64;
    let mut found = false;
    for e in entries.flatten() {
        if e.file_name()
            .to_str()
            .and_then(|n| n.parse::<i32>().ok())
            .is_none()
        {
            continue;
        }
        // Group membership FIRST: `stat` is one short line, `status` is ~60, and on a busy host
        // most of `/proc` is not ours. Reading `status` for every pid and then discarding it would
        // be the wrong order.
        // As bytes: both files carry the process's name, which it sets itself and need not be
        // UTF-8 (see `identity_of_stat`); read as text, such a process would be left out of the sum.
        let Ok(stat) = std::fs::read(e.path().join("stat")) else {
            continue;
        };
        if group_of_stat(&String::from_utf8_lossy(&stat)) != Some(pgid) {
            continue;
        }
        let Ok(status) = std::fs::read(e.path().join("status")) else {
            continue;
        };
        if let Some(kb) = parse_status_kb(&String::from_utf8_lossy(&status), "VmHWM") {
            total = total.saturating_add(kb);
            found = true;
        }
    }
    found.then_some(total)
}

/// Parent pid from a `/proc/<pid>/stat` line.
///
/// Field 4, read past the last `)` so a `comm` containing spaces and parentheses cannot shift the
/// offsets. Same technique as `group_of_stat`, which reads field 5 two positions further on.
#[cfg_attr(windows, allow(dead_code))] // Windows reads parents from a snapshot: `parent_pid`
pub(crate) fn parent_of_stat(stat: &str) -> Option<i32> {
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// Kernel start time of a process, from field 22 of `/proc/<pid>/stat`, in clock ticks since boot.
///
/// The one field that makes a pid an identity rather than a number. Read past the last `)` so a
/// `comm` containing spaces and parentheses cannot shift the offsets.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn starttime_of_stat(stat: &str) -> Option<u64> {
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// `(pid, starttime)` for a live process, or `None` if it is gone.
///
/// Captured at spawn and re-checked before any signal: see `pid_is_our_worker`.
///
/// The unit is the platform's own and only ever compared for equality with another reading of the
/// same process: clock ticks since boot on Linux (`/proc/<pid>/stat` field 22), microseconds since
/// the epoch on macOS (`proc_bsdinfo.pbi_start_tv*`). Never 0 for a live process on either.
#[cfg(unix)]
pub fn pid_starttime(pid: u32) -> Option<u64> {
    Some(proc_identity(pid)?.start)
}

/// What the kernel says about a live process: enough to tell OUR worker from a stranger.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProcIdentity {
    pub(crate) ppid: i32,
    pub(crate) pgid: i32,
    /// See `pid_starttime` for the unit.
    pub(crate) start: u64,
}

/// `ProcIdentity` from one short read of `/proc/<pid>/stat`, `None` if the process is gone.
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn proc_identity(pid: u32) -> Option<ProcIdentity> {
    if pid == 0 {
        return None;
    }
    let (ppid, pgid, start) = identity_of_stat(&std::fs::read(format!("/proc/{pid}/stat")).ok()?)?;
    Some(ProcIdentity { ppid, pgid, start })
}

/// `(parent pid, process group, start time)` from the bytes of a `/proc/<pid>/stat` line.
///
/// Bytes, not text. The line's second field is the thread's name, which the process sets itself
/// (`prctl(PR_SET_NAME)`, which the workers' confinement allows) and which need not be UTF-8. Read
/// with `read_to_string`, one byte `0xff` in it made the whole file unreadable, the process "gone",
/// and every check built on this answer "not ours": a worker that a guest took over could make
/// itself unfindable that way. The numbers are read past the last `)`, so nothing the name holds
/// (spaces, parentheses, bytes that are not text) moves them.
#[cfg_attr(not(all(unix, not(target_os = "macos"))), allow(dead_code))]
pub(crate) fn identity_of_stat(stat: &[u8]) -> Option<(i32, i32, u64)> {
    let stat = String::from_utf8_lossy(stat);
    Some((
        parent_of_stat(&stat)?,
        group_of_stat(&stat)?,
        starttime_of_stat(&stat)?,
    ))
}

/// `ProcIdentity` from `proc_pidinfo(PROC_PIDTBSDINFO)`, `None` if the process is gone (or reaped:
/// the kernel then answers ESRCH, the same as for a pid that never existed).
///
/// macOS has no `/proc`. Before this existed every identity check answered "not ours", so the proving
/// watchdog, `close` and preemption could never signal a Metal worker: a timed-out benchmark ran on to
/// completion and the tests that time a worker out hung (M6). `proc_pidinfo` is the libproc call
/// `ps` itself uses; it needs no privilege for our own children.
#[cfg(target_os = "macos")]
pub(crate) fn proc_identity(pid: u32) -> Option<ProcIdentity> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    // SAFETY: `proc_bsdinfo` is plain old data, so all-zero is a valid value; `proc_pidinfo` writes
    // at most `size` bytes into it and returns how many it wrote.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let n = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    if n != size || info.pbi_pid != pid {
        return None;
    }
    let start = info
        .pbi_start_tvsec
        .saturating_mul(1_000_000)
        .saturating_add(info.pbi_start_tvusec);
    Some(ProcIdentity {
        ppid: i32::try_from(info.pbi_ppid).ok()?,
        pgid: i32::try_from(info.pbi_pgid).ok()?,
        start: start.max(1),
    })
}

/// Is this pid still OUR worker, rather than a stranger that inherited the number?
///
/// The guard on every `kill` issued from a pid held in an `AtomicU32`. Loading that atomic and
/// signalling are not atomic with respect to the reap, and the existing design — zero the atomic
/// before every reap — only protects a signaller that loads AFTER the store. One that already
/// loaded is unprotected, and the window is as long as whatever runs in between: at the proving
/// watchdog's site that includes a `tracing::error!`, which under a contended file appender is
/// milliseconds. After the reap the kernel may hand the number to anything, and the next statement
/// is `kill(-pid, SIGKILL)` — a signal to an entire unrelated process GROUP, which on a developer's
/// box could be their login session. `may_signal_group`'s own-pgid refusal does not help: it screens
/// our group, not a stranger's.
///
/// Two facts settle it, both from one short read of `/proc/<pid>/stat` (on macOS, one
/// `proc_pidinfo(PROC_PIDTBSDINFO)`; see `proc_identity`):
///
/// * **Parent.** Every worker is a direct child of this process. A recycled pid belongs to something
///   the kernel gave the number to, whose parent is not us. (An unreaped zombie of ours still reads
///   as our child, and signalling a zombie is a no-op — the safe direction.)
/// * **Group leader.** `pre_exec` calls `setpgid(0, 0)`, so a worker's pgid equals its pid. This is
///   what makes `kill(-pid, ..)` meaningful at all, and it rules out signalling the group of a
///   process that merely happens to be our child.
///
/// Cheaper than `pidfd_open` plumbing and needs no extra per-worker state, which matters because the
/// pid atomic is written from sixteen places. Unreadable `/proc` answers `false`: not signalling a
/// worker leaks a process, while signalling a stranger's group can take down the machine.
#[cfg(unix)]
pub fn pid_is_our_worker(pid: u32, expected_starttime: Option<u64>) -> bool {
    if pid == 0 {
        return false;
    }
    let Some(id) = proc_identity(pid) else {
        return false;
    };
    let ours = std::process::id() as i32;
    if id.ppid != ours || id.pgid != pid as i32 {
        return false;
    }
    // The decisive check when we have it. Parent-and-group alone cannot distinguish our worker from
    // our NEXT worker: the likeliest recipient of a pid this process just freed is another worker
    // this same process forks seconds later, which satisfies both conditions — so the guard would
    // pass and the kill would land on a different, healthy, mid-proof worker's group. A start time
    // cannot be inherited, so pid plus start time is an identity.
    //
    // `None` means the caller never captured one, in which case parent-and-group is all we have; that
    // is still far better than the bare number, and it is the safe direction (we may fail to signal
    // a worker, rather than signal a stranger).
    match expected_starttime {
        Some(expected) => id.start == expected,
        None => true,
    }
}

/// Windows: pid plus creation time is the identity, as pid plus start time is on Linux (Windows
/// has no process groups, and a worker's parent is not cheaply readable). Without a captured
/// creation time the answer is `false`: the safe direction, as on Linux.
#[cfg(windows)]
pub fn pid_is_our_worker(pid: u32, expected_starttime: Option<u64>) -> bool {
    match (pid, expected_starttime) {
        (0, _) | (_, None) => false,
        (pid, Some(expected)) => {
            win32::open(pid, win32::PROCESS_QUERY_LIMITED_INFORMATION)
                .and_then(|process| process.creation_time())
                == Some(expected)
        }
    }
}

/// Windows: the process's creation time (a FILETIME), which a recycled pid cannot share.
#[cfg(windows)]
pub fn pid_starttime(pid: u32) -> Option<u64> {
    win32::open(pid, win32::PROCESS_QUERY_LIMITED_INFORMATION)?.creation_time()
}

/// Windows: [`pid_starttime`] of the process `handle` is open on, for a caller that holds one
/// already (a worker's, from its creation): no `OpenProcess` by pid, which the process's own access
/// list can refuse.
#[cfg(windows)]
pub(crate) fn handle_starttime(handle: std::os::windows::io::RawHandle) -> Option<u64> {
    win32::creation_time_of(handle)
}

/// Windows: terminate `pid` if it is still our worker, which Unix does with `kill(-pid, SIGKILL)`
/// after `pid_is_our_worker`. One handle serves both the identity check and the kill, and an open
/// handle keeps its process's pid from being reused, so no other process can be hit in between.
/// Returns whether it was terminated.
#[cfg(windows)]
pub fn terminate_if_our_worker(pid: u32, expected_starttime: Option<u64>) -> bool {
    let Some(expected) = expected_starttime.filter(|_| pid != 0) else {
        return false;
    };
    let Some(process) = win32::open(
        pid,
        win32::PROCESS_QUERY_LIMITED_INFORMATION | win32::PROCESS_TERMINATE,
    ) else {
        return false;
    };
    process.creation_time() == Some(expected) && process.terminate()
}

/// Windows: `root` and every process it started, directly or not, each with its creation time:
/// what Linux finds by process group, which Windows does not have. A process counts as a child only
/// if it started after its recorded parent (a recorded parent pid may since belong to another
/// process), and one whose creation time cannot be read is left out, with what it started.
///
/// `root_started` is the root's own start time, when known: a live process with another start time
/// is a stranger given the number, and yields nothing. A root that has already exited is still the
/// parent its children recorded, so they are found from that start time.
#[cfg(windows)]
pub fn process_tree(root: u32, root_started: Option<u64>) -> Vec<(u32, u64)> {
    let Some(root_started) = tree_root_started(pid_starttime(root), root_started) else {
        return Vec::new();
    };
    tree_from(
        root,
        root_started,
        &win32::recorded_parents(),
        pid_starttime,
    )
}

/// The start time `process_tree` walks a tree from: the live root's (`now`), unless it is not the
/// `expected` one (a stranger given the number: no tree); else the expected one, for a root that
/// has exited; `None` when neither is known.
#[cfg_attr(not(windows), allow(dead_code))]
fn tree_root_started(now: Option<u64>, expected: Option<u64>) -> Option<u64> {
    match (now, expected) {
        (Some(now), Some(expected)) if now != expected => None,
        (Some(now), _) => Some(now),
        (None, Some(expected)) => Some(expected),
        (None, None) => None,
    }
}

/// `process_tree`'s walk: from `root`, started at `root_started`, every process whose recorded
/// parent (`parents`: pid, recorded parent pid) is in the tree and that started no earlier than
/// that parent (`starttime`), with its start time.
#[cfg_attr(not(windows), allow(dead_code))]
fn tree_from(
    root: u32,
    root_started: u64,
    parents: &[(u32, u32)],
    starttime: impl Fn(u32) -> Option<u64>,
) -> Vec<(u32, u64)> {
    let mut tree = vec![(root, root_started)];
    let mut next = 0;
    while next < tree.len() {
        let (parent, parent_started) = tree[next];
        next += 1;
        for &(pid, recorded) in parents {
            if recorded != parent || pid == parent || tree.iter().any(|(p, _)| *p == pid) {
                continue;
            }
            if let Some(started) = starttime(pid).filter(|s| *s >= parent_started) {
                tree.push((pid, started));
            }
        }
    }
    tree
}

/// Windows: the process that started `pid`, which Linux reads from `/proc/<pid>/stat`.
///
/// Windows records the parent's pid at creation and keeps it after the parent exits, by which time
/// the number may belong to another process. One that started after `pid` cannot be its parent, so
/// it is not returned; nor is one whose start time cannot be read, so a walk up the tree stops there
/// rather than guessing.
#[cfg(windows)]
pub fn parent_pid(pid: u32) -> Option<u32> {
    let parent = win32::recorded_parent(pid)?;
    let started = pid_starttime(pid)?;
    (parent != 0 && pid_starttime(parent)? <= started).then_some(parent)
}

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;

    pub const PROCESS_TERMINATE: u32 = 0x0001;
    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }

    /// Physical memory and commit, in bytes.
    pub fn memory_status() -> Option<super::WindowsMemoryStatus> {
        let mut status = MemoryStatusEx {
            length: std::mem::size_of::<MemoryStatusEx>() as u32,
            memory_load: 0,
            total_phys: 0,
            avail_phys: 0,
            total_page_file: 0,
            avail_page_file: 0,
            total_virtual: 0,
            avail_virtual: 0,
            avail_extended_virtual: 0,
        };
        let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
        (ok != 0).then_some(super::WindowsMemoryStatus {
            total_phys: status.total_phys,
            avail_phys: status.avail_phys,
            // `ullTotalPageFile`/`ullAvailPageFile` are, despite their names, the commit limit and
            // what is left of it.
            commit_limit: status.total_page_file,
            commit_free: status.avail_page_file,
            // Read only where it is needed (`memory_status_with_growth`): it asks for every page
            // file and the free space of its disk, and this runs every `LOW_WATER_SAMPLE`.
            commit_growth: 0,
        })
    }

    /// `memory_status`, with how far the page files can grow (`super::page_file_growth`). The
    /// growth is read at most every `GROWTH_REFRESH`: the claim gate asks per candidate job, and
    /// a page file's maximum and its disk's free space move slowly.
    pub fn memory_status_with_growth() -> Option<super::WindowsMemoryStatus> {
        const GROWTH_REFRESH: std::time::Duration = std::time::Duration::from_secs(2);
        let mut status = memory_status()?;
        let mut cached = GROWTH.lock().unwrap_or_else(|e| e.into_inner());
        status.commit_growth = match *cached {
            Some((at, growth)) if at.elapsed() < GROWTH_REFRESH => growth,
            _ => {
                let growth = super::page_file_growth(&page_files());
                *cached = Some((std::time::Instant::now(), growth));
                growth
            }
        };
        Some(status)
    }

    /// The last page-file growth read, and when (`memory_status_with_growth`).
    static GROWTH: std::sync::Mutex<Option<(std::time::Instant, u64)>> =
        std::sync::Mutex::new(None);

    /// `memory_status`, with how far the page files can grow into disk space the miner has not
    /// promised to a proof's files (`super::page_file_growth_beside`), for a claim
    /// (`super::claim_commit_figures`). Read at most every `GROWTH_REFRESH`, and again at once
    /// after the promised space changed (`forget_claim_growth`) or a page file grew.
    pub fn memory_status_with_claim_growth() -> Option<super::WindowsMemoryStatus> {
        const GROWTH_REFRESH: std::time::Duration = std::time::Duration::from_secs(2);
        let mut status = memory_status()?;
        let mut cached = CLAIM_GROWTH.lock().unwrap_or_else(|e| e.into_inner());
        status.commit_growth = match *cached {
            Some((at, growth)) if at.elapsed() < GROWTH_REFRESH => growth,
            _ => {
                let growth =
                    super::page_file_growth_beside(&page_files_by_drive(), &super::disk_held());
                *cached = Some((std::time::Instant::now(), growth));
                growth
            }
        };
        Some(status)
    }

    /// The last claim growth read, and when (`memory_status_with_claim_growth`).
    static CLAIM_GROWTH: std::sync::Mutex<Option<(std::time::Instant, u64)>> =
        std::sync::Mutex::new(None);

    /// The disk space promised to proofs changed: the claim growth is read again.
    pub fn forget_claim_growth() {
        *CLAIM_GROWTH.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;

    /// Commit `bytes` (untouched) and release them; whether the commit succeeded.
    pub fn commit_and_release(bytes: usize) -> bool {
        let p = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                bytes,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if p.is_null() {
            return false;
        }
        unsafe { VirtualFree(p, 0, MEM_RELEASE) };
        // The page file just grew: the growth left is less than the cached figure.
        *GROWTH.lock().unwrap_or_else(|e| e.into_inner()) = None;
        forget_claim_growth();
        true
    }

    /// `SystemPageFileInformationEx`: one `SYSTEM_PAGEFILE_INFORMATION_EX` per page file.
    const SYSTEM_PAGE_FILE_INFORMATION_EX: u32 = 144;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    /// The sizes `SYSTEM_PAGEFILE_INFORMATION_EX` reports are in pages of this size.
    const PAGE_FILE_PAGE: u64 = 4096;

    /// Every page file's (current size, maximum size, free space on its disk), in bytes, from
    /// `NtQuerySystemInformation(SystemPageFileInformationEx)`, which needs no privilege. Empty when
    /// it cannot be read: the page files are then not counted on to grow.
    pub fn page_files() -> Vec<(u64, u64, Option<u64>)> {
        page_files_by_drive()
            .into_iter()
            .map(|(_, current, maximum, disk)| (current, maximum, disk))
            .collect()
    }

    /// `page_files`, each with the drive it is on (`C:`) where its name gives one.
    pub fn page_files_by_drive() -> Vec<(Option<String>, u64, u64, Option<u64>)> {
        // The layout read below is the 64-bit one.
        if cfg!(not(target_pointer_width = "64")) {
            return Vec::new();
        }
        let mut buf: Vec<u64> = vec![0; 512];
        let mut status = STATUS_INFO_LENGTH_MISMATCH;
        for _ in 0..4 {
            let mut returned = 0u32;
            status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_PAGE_FILE_INFORMATION_EX,
                    buf.as_mut_ptr().cast(),
                    (buf.len() * 8) as u32,
                    &mut returned,
                )
            };
            if status != STATUS_INFO_LENGTH_MISMATCH {
                break;
            }
            let len = buf.len() * 2;
            buf.resize(len, 0);
        }
        if status != 0 {
            return Vec::new();
        }
        let bytes: &[u8] =
            unsafe { std::slice::from_raw_parts(buf.as_ptr().cast(), buf.len() * 8) };
        let base = bytes.as_ptr() as usize;
        let u32_at = |off: usize| -> Option<u32> {
            Some(u32::from_ne_bytes(
                bytes.get(off..off + 4)?.try_into().ok()?,
            ))
        };
        let mut out = Vec::new();
        let mut seen: Vec<Option<String>> = Vec::new();
        let mut at = 0usize;
        // x64 `SYSTEM_PAGEFILE_INFORMATION_EX`: NextEntryOffset @0, TotalSize @4, TotalInUse @8,
        // PeakUsage @12, PageFileName (UNICODE_STRING: Length u16 @16, Buffer @24), MinimumSize
        // @32, MaximumSize @36; sizes in pages. An entry with TotalSize 0 means there is none.
        for _ in 0..64 {
            let (Some(next), Some(total), Some(maximum), Some(name_len)) = (
                u32_at(at),
                u32_at(at + 4),
                u32_at(at + 36),
                bytes
                    .get(at + 16..at + 18)
                    .map(|b| u16::from_ne_bytes([b[0], b[1]])),
            ) else {
                break;
            };
            if total == 0 {
                break;
            }
            let name_ptr = bytes
                .get(at + 24..at + 32)
                .map(|b| u64::from_ne_bytes(b.try_into().unwrap_or([0; 8])) as usize)
                .unwrap_or(0);
            // The name's buffer lies in the same output buffer; read it only from there.
            let name = name_ptr
                .checked_sub(base)
                .and_then(|off| bytes.get(off..off.checked_add(name_len as usize)?))
                .map(|b| {
                    String::from_utf16_lossy(
                        &b.chunks_exact(2)
                            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
                            .collect::<Vec<_>>(),
                    )
                })
                .unwrap_or_default();
            // One disk's free space can be grown into once: a second page file on the same disk is
            // not counted on to grow.
            let drive = name
                .trim_start_matches(r"\??\")
                .get(..2)
                .map(str::to_ascii_uppercase);
            let disk = if drive.is_some() && seen.contains(&drive) {
                Some(0)
            } else {
                seen.push(drive.clone());
                disk_free_of(&name)
            };
            out.push((
                drive,
                u64::from(total) * PAGE_FILE_PAGE,
                u64::from(maximum) * PAGE_FILE_PAGE,
                disk,
            ));
            if next == 0 {
                break;
            }
            at += next as usize;
        }
        out
    }

    /// Free space on the disk a page file named like `\??\C:\pagefile.sys` is on.
    fn disk_free_of(name: &str) -> Option<u64> {
        let drive = name.trim_start_matches(r"\??\");
        let root: Vec<u16> = drive
            .get(..3)
            .filter(|r| r.as_bytes().get(1) == Some(&b':'))?
            .encode_utf16()
            .chain([0])
            .collect();
        let mut free = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                root.as_ptr(),
                &mut free,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then_some(free)
    }

    /// `PROCESS_MEMORY_COUNTERS_EX2` (Windows 10 1809 and later).
    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCountersEx2 {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
        private_working_set_size: usize,
        shared_commit_usage: u64,
    }

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;

    #[repr(C)]
    struct ProcessEntry32W {
        size: u32,
        usage: u32,
        process_id: u32,
        default_heap_id: usize,
        module_id: u32,
        threads: u32,
        parent_process_id: u32,
        pri_class_base: i32,
        flags: u32,
        exe_file: [u16; 260],
    }

    /// Every process's `(pid, recorded parent pid)`, from one snapshot.
    pub fn recorded_parents() -> Vec<(u32, u32)> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot.is_null() || snapshot as isize == -1 {
            return Vec::new();
        }
        let snapshot = Process(snapshot);
        let mut entry = ProcessEntry32W {
            size: std::mem::size_of::<ProcessEntry32W>() as u32,
            usage: 0,
            process_id: 0,
            default_heap_id: 0,
            module_id: 0,
            threads: 0,
            parent_process_id: 0,
            pri_class_base: 0,
            flags: 0,
            exe_file: [0; 260],
        };
        let mut all = Vec::new();
        let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0;
        while more {
            all.push((entry.process_id, entry.parent_process_id));
            more = unsafe { Process32NextW(snapshot.0, &mut entry) } != 0;
        }
        all
    }

    /// The parent pid Windows recorded when `pid` was created, from a process snapshot.
    pub fn recorded_parent(pid: u32) -> Option<u32> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot.is_null() || snapshot as isize == -1 {
            return None;
        }
        let snapshot = Process(snapshot); // closed on drop, like a process handle
        let mut entry = ProcessEntry32W {
            size: std::mem::size_of::<ProcessEntry32W>() as u32,
            usage: 0,
            process_id: 0,
            default_heap_id: 0,
            module_id: 0,
            threads: 0,
            parent_process_id: 0,
            pri_class_base: 0,
            flags: 0,
            exe_file: [0; 260],
        };
        let mut more = unsafe { Process32FirstW(snapshot.0, &mut entry) } != 0;
        while more {
            if entry.process_id == pid {
                return Some(entry.parent_process_id);
            }
            more = unsafe { Process32NextW(snapshot.0, &mut entry) } != 0;
        }
        None
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        fn Process32FirstW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: *mut c_void, entry: *mut ProcessEntry32W) -> i32;
        fn GlobalMemoryStatusEx(status: *mut MemoryStatusEx) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn TerminateProcess(handle: *mut c_void, exit_code: u32) -> i32;
        fn K32GetProcessMemoryInfo(
            handle: *mut c_void,
            counters: *mut ProcessMemoryCountersEx2,
            cb: u32,
        ) -> i32;
        fn VirtualAlloc(
            address: *mut c_void,
            size: usize,
            allocation_type: u32,
            protect: u32,
        ) -> *mut c_void;
        fn VirtualFree(address: *mut c_void, size: usize, free_type: u32) -> i32;
        fn GetDiskFreeSpaceExW(
            root: *const u16,
            free_to_caller: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
        fn GetProcessTimes(
            handle: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn IsProcessInJob(process: *mut c_void, job: *mut c_void, result: *mut i32) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(
            class: u32,
            info: *mut c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
    }

    /// An open process handle, closed on drop.
    pub struct Process(*mut c_void);

    pub fn open(pid: u32, access: u32) -> Option<Process> {
        let handle = unsafe { OpenProcess(access, 0, pid) };
        (!handle.is_null()).then_some(Process(handle))
    }

    /// When the process `handle` is open on was created (a FILETIME).
    pub fn creation_time_of(handle: *mut c_void) -> Option<u64> {
        let mut times: [FileTime; 4] = Default::default();
        let [creation, exit, kernel, user] = &mut times;
        let ok = unsafe { GetProcessTimes(handle, creation, exit, kernel, user) };
        (ok != 0).then(|| (u64::from(times[0].high) << 32) | u64::from(times[0].low))
    }

    impl Process {
        pub fn creation_time(&self) -> Option<u64> {
            creation_time_of(self.0)
        }

        pub fn terminate(&self) -> bool {
            unsafe { TerminateProcess(self.0, 1) != 0 }
        }

        /// What the process holds now (`super::TreeMemory`): its private commit charge with the
        /// kernel pool charged to it, and its private working set, in bytes. Needs
        /// `PROCESS_QUERY_LIMITED_INFORMATION` only, though the documentation also names
        /// `PROCESS_VM_READ` (`K32GetProcessMemoryInfo` reads counters the kernel keeps for the
        /// process, for which the query right is enough: measured on Windows 11). The rest is never asked for: a process
        /// a Low worker starts (SP1's `sp1-gpu-server`) grants this user no more
        /// (`windows_sandbox::LOW_CHILD_USER_RIGHTS`), and an open asking for `PROCESS_VM_READ` too
        /// was refused, so an idle server's 37 GB read as nobody's: its slot's next SP1 proof was
        /// charged for the memory it would reuse, and refused for as long as the server stayed warm.
        pub fn memory(&self) -> Option<super::TreeMemory> {
            let mut counters = ProcessMemoryCountersEx2 {
                cb: std::mem::size_of::<ProcessMemoryCountersEx2>() as u32,
                ..Default::default()
            };
            let ok = unsafe { K32GetProcessMemoryInfo(self.0, &mut counters, counters.cb) };
            // Before Windows 10 1809 the private working set reads 0: the whole one stands in, which
            // also counts shared pages, the safe direction for a charge.
            let ram = match counters.private_working_set_size {
                0 => counters.working_set_size,
                private => private,
            };
            // Kernel pool takes system commit as private commit does (unread pipe writes hold it,
            // for one), and no private figure shows it.
            let pools = counters
                .quota_paged_pool_usage
                .saturating_add(counters.quota_non_paged_pool_usage);
            (ok != 0).then_some(super::TreeMemory {
                commit: (counters.pagefile_usage as u64).saturating_add(pools as u64),
                ram: ram as u64,
            })
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    /// What the process `handle` is open on holds (`super::CommitHeld`), and its `PagefileUsage`
    /// apart. Not complete when it cannot be read, or this Windows does not report shared commit
    /// (`PROCESS_MEMORY_COUNTERS_EX2` written back shorter, the field left as it was).
    fn held_by(handle: *mut c_void) -> (super::CommitHeld, u64) {
        const UNTOUCHED: u64 = u64::MAX;
        let size = std::mem::size_of::<ProcessMemoryCountersEx2>() as u32;
        let mut counters = ProcessMemoryCountersEx2 {
            cb: size,
            shared_commit_usage: UNTOUCHED,
            ..Default::default()
        };
        // SAFETY: a valid process handle; `counters` is sized by `cb`.
        if unsafe { K32GetProcessMemoryInfo(handle, &mut counters, size) } == 0 {
            return (super::CommitHeld::default(), 0);
        }
        let shared = (counters.cb >= size && counters.shared_commit_usage != UNTOUCHED)
            .then_some(counters.shared_commit_usage);
        let ram = match counters.private_working_set_size {
            0 => counters.working_set_size,
            private => private,
        };
        let pools = counters
            .quota_paged_pool_usage
            .saturating_add(counters.quota_non_paged_pool_usage);
        (
            super::CommitHeld {
                private: (counters.pagefile_usage as u64).saturating_add(pools as u64),
                shared: shared.unwrap_or(0),
                ram: ram as u64,
                complete: shared.is_some(),
            },
            counters.pagefile_usage as u64,
        )
    }

    /// What this process (the miner) holds now.
    pub fn own_held() -> super::CommitHeld {
        // SAFETY: the pseudo-handle of this process needs no closing.
        held_by(unsafe { GetCurrentProcess() }).0
    }

    /// What every process in `job` and its nested jobs holds now (`super::CommitHeld`). Private
    /// commit by the job's own accounting where it answers (`windows_job::job_private_commit`, which
    /// counts a process that refuses to be opened too), else by its processes; the rest by its
    /// processes, each checked to be in the job still (a number from the job's list may be another
    /// process's by the time it is opened). A process that exited meanwhile holds nothing; one that
    /// refuses to be opened, or a list that cannot be read, makes the figure incomplete.
    pub fn job_held(job: &std::os::windows::io::OwnedHandle) -> super::CommitHeld {
        use std::os::windows::io::AsRawHandle;
        const ERROR_INVALID_PARAMETER: i32 = 87;
        let Ok(pids) = crate::netwatch::job_pids(job) else {
            return super::CommitHeld::default();
        };
        let mut held = super::CommitHeld {
            complete: true,
            ..Default::default()
        };
        let mut pagefile = 0u64;
        for pid in pids {
            let Some(process) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
                // Gone: it holds nothing. Refused: what it holds is not known.
                if std::io::Error::last_os_error().raw_os_error() != Some(ERROR_INVALID_PARAMETER) {
                    held.complete = false;
                }
                continue;
            };
            let mut member = 0i32;
            // SAFETY: valid process and job handles; `member` is this call's own.
            if unsafe { IsProcessInJob(process.0, job.as_raw_handle(), &mut member) } == 0 {
                held.complete = false;
                continue;
            }
            if member == 0 {
                continue;
            }
            let (one, one_pagefile) = held_by(process.0);
            held.add(one);
            pagefile = pagefile.saturating_add(one_pagefile);
        }
        // Its pool quotas stay as read; its private commit is the job's, when the job answers.
        if let Some((now, _)) = crate::windows_job::job_private_commit(job) {
            let pools = held.private.saturating_sub(pagefile);
            held.private = now.max(pagefile).saturating_add(pools);
        }
        held
    }
}

/// Neither Unix nor Windows: no identity to prove, so nothing is signalled.
#[cfg(not(any(unix, windows)))]
pub fn pid_is_our_worker(_pid: u32, _expected_starttime: Option<u64>) -> bool {
    false
}

#[cfg(not(any(unix, windows)))]
pub fn pid_starttime(_pid: u32) -> Option<u64> {
    None
}

pub(crate) fn group_of_stat(stat: &str) -> Option<i32> {
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    rest.split_whitespace().nth(2)?.parse().ok()
}

pub(crate) fn parse_status_kb(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        if name != key {
            continue;
        }
        return rest
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?
            .checked_mul(1024);
    }
    None
}

/// Is there room to start a proof expected to peak at `expected_peak`?
///
/// The whole point of this layer, and the reason a per-worker ceiling is not enough on its own: a
/// ceiling stops ONE worker from taking the host down, but two workers each under their ceiling can
/// still sum past RAM. That is what froze this box — four concurrent provers, none of them
/// individually enormous.
///
/// `reserved` is what in-flight proofs have already claimed, so the decision accounts for work that
/// has started but not yet peaked. `reserve` is the slice kept for the OS. All in bytes; saturating
/// arithmetic so a pathological input refuses rather than wrapping into a yes.
pub fn can_admit(
    expected_peak: u64,
    resident: u64,
    reserved: u64,
    available: u64,
    total: u64,
    reserve: u64,
) -> bool {
    // TWO independent conditions, both of which must hold. Adding `reserved` to a figure already
    // net of it would be wrong — once an in-flight proof has actually allocated its pages, that
    // memory is both absent from `available` AND still counted in `reserved`, so every proof in
    // flight would shrink the apparent headroom twice. On this box that admits 2 proofs where 4
    // genuinely fit, quietly defeating the concurrency the rest of the design assumes.
    //
    // 1. LIVE headroom must cover the INCREMENT this proof adds: what is free right now, minus
    //    the OS slice. The increment, not the peak, because `resident` — what this slot's worker
    //    is already holding — has ALREADY been subtracted from `available`. Charging the full peak
    //    on top of it counts those pages twice.
    //
    //    Charging the full peak here wedges the miner permanently, and silently. The SP1 worker caches
    //    `CudaProver` and its proving keys deliberately, so after proof #1 `sp1-gpu-server` sits
    //    resident at ~17.6 GiB. Proof #2 on that same slot then asked for `18 + 3 <= 8.2` and was
    //    refused — and so was every risc0 proof, because the headroom really was gone. The result
    //    was a miner that earned nothing while `reserved_bytes()` read 0, PSI read 0.00%, and every
    //    slot and backend reported healthy. `resident` is 0 whenever we cannot read it, so an
    //    unreadable cgroup simply disables the credit, which is the conservative direction.
    //    The credit is NOT artificially capped, and that is a deliberate answer to a real
    //    objection: once the credit reaches the peak, `fits_now` reduces to "is the host reserve
    //    free", which sounds like no test at all. Two things make it sound anyway.
    //
    //    First, `resident` is ANONYMOUS memory only (`anon_memory_of_pid`), not `memory.current`.
    //    Crediting the page cache instead would be dangerous: `MemAvailable` already counts it as
    //    available — double-counting pages that are reclaimable anyway, and on
    //    this box that is most of the number (`anon 465 MiB` against `file 18.3 GiB` in one slice).
    //    With anon, every credited byte is a page the worker really holds, really cannot have
    //    reclaimed (its scope sets `MemorySwapMax=0`), and will really reuse. Crediting it in full
    //    is not optimism, it is arithmetic: `expected_peak` is a TOTAL footprint, so a worker
    //    already holding that footprint needs nothing more.
    //
    //    Second, concurrency is bounded by `fits_committed` below, which uses the ABSOLUTE peak and
    //    ignores the credit entirely. So the credit can only ever help the sequential case — the
    //    next proof on an already-warm slot — and can never wave through a second concurrent proof.
    //    Capping it at half would refuse exactly the case it exists for: a warm SP1 slot
    //    holding 17.6 GiB, where proof #2 genuinely needs 0.4 GiB more and a half-cap would demand 7.5.
    let fits_now = expected_peak
        .saturating_sub(resident)
        .saturating_add(reserve)
        <= available;
    // 2. TOTAL commitments must fit the machine: every outstanding claim plus this one. This is the
    //    condition that stops proofs being admitted one at a time, each fitting on its own, their
    //    sum exceeding RAM — the shape that froze this host.
    //
    //    The ABSOLUTE peak here, deliberately, not the increment: `resident` is a saving against
    //    live headroom only. Two SP1 workers each resident at 17.6 GiB must still be told that
    //    `18 + 18 + 3` does not fit in 28 GiB, and netting out `resident` here would wave them
    //    through one at a time — the exact failure this condition exists to catch.
    let fits_committed = reserved
        .saturating_add(expected_peak)
        .saturating_add(reserve)
        <= total;
    fits_now && fits_committed
}

/// Which IDLE workers of other backends to recycle so a proof `can_admit` refuses would fit; `None`
/// when recycling all of them would still not be enough, and empty when it fits already.
///
/// The case it exists for is this host's: `sp1-gpu-server` stays resident at ~23 GB between proofs,
/// deliberately, so the next SP1 proof is cheap. On a 28 GB box that leaves no room for a risc0 proof
/// on the other card, and nothing gives it back until SP1's worker is recycled for some other reason —
/// so risc0 jobs were neither claimed nor proved while SP1 sat warm. Recycling the idle SP1 worker
/// costs it a respawn and a cold proving-key cache on its next job; the alternative was a card idle.
///
/// What a recycle gives back is what the worker holds as anonymous memory (`anon_memory_of_pid`).
/// Those pages are all resident — the worker's scope sets `MemorySwapMax=0` — so `MemAvailable` gains
/// them when it exits. Largest first, so as few warm workers as possible are destroyed, and none
/// holding less than `min_holding`: a respawn is not worth that little.
///
/// `None` also when the refusal is not about live headroom at all: `fits_committed` does not depend
/// on `available`, so when every outstanding claim plus this one exceeds the machine, no recycle helps
/// and none is planned. Destroying a warm worker for a proof that is refused anyway is the outcome to
/// avoid.
#[allow(clippy::too_many_arguments)]
pub fn plan_host_room(
    expected_peak: u64,
    resident: u64,
    reserved: u64,
    available: u64,
    total: u64,
    reserve: u64,
    idle_others: &[(String, u64)],
    min_holding: u64,
) -> Option<Vec<String>> {
    let fits = |available| can_admit(expected_peak, resident, reserved, available, total, reserve);
    if fits(available) {
        return Some(Vec::new());
    }
    let mut candidates: Vec<&(String, u64)> = idle_others
        .iter()
        .filter(|(_, held)| *held >= min_holding)
        .collect();
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut freed = 0u64;
    let mut chosen = Vec::new();
    for (key, held) in candidates {
        freed = freed.saturating_add(*held);
        chosen.push(key.clone());
        if fits(available.saturating_add(freed)) {
            return Some(chosen);
        }
    }
    None
}

/// Choose the minimal set of in-flight pre-claim MEASUREMENTS to preempt so a COMMITTED proof of
/// `want` fits host RAM, biggest-first (fewest kills). The planner for `WorkerPool::
/// preempt_measures_for_host` (residual A), kept pure so the admission algebra is unit-testable
/// without live `/proc` readings — the same split as `plan_host_room`.
///
/// Returns:
///  - `Some(vec![])` — it already fits, kill nothing (room appeared since the caller's refusal);
///  - `Some(victims)` — the minimal biggest-first set whose preemption makes it fit;
///  - `None` — preempting EVERY measurement still would not fit, so the blocker is another bonded
///    PROOF, which must never be preempted; the caller refuses.
///
/// Unlike `plan_host_room`'s idle workers (whose charge was already released, so freeing them only
/// raises `available`), a live measurement HOLDS a ledger reservation — so killing it returns its
/// charge to BOTH `reserved` (its `MemoryReservation` drops) and `available` (its resident pages come
/// back). The credit to `available` is an upper bound (a CPU executor may hold less than its charge),
/// which is why the caller re-tests the real reservation after reclaim: an optimistic plan can only
/// under-reclaim and refuse, never over-admit.
pub fn plan_measure_preemption(
    want: u64,
    resident: u64,
    reserved: u64,
    available: u64,
    total: u64,
    reserve: u64,
    // (identifier, host_bytes reserved) per in-flight measurement, any order.
    measures: &[(String, u64)],
) -> Option<Vec<String>> {
    let fits = |reserved: u64, available: u64| {
        can_admit(want, resident, reserved, available, total, reserve)
    };
    if fits(reserved, available) {
        return Some(Vec::new());
    }
    let mut candidates: Vec<&(String, u64)> =
        measures.iter().filter(|(_, held)| *held > 0).collect();
    // Biggest-first, ties broken by key for a deterministic plan.
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut freed = 0u64;
    let mut chosen = Vec::new();
    for (key, held) in candidates {
        freed = freed.saturating_add(*held);
        chosen.push(key.clone());
        if fits(
            reserved.saturating_sub(freed),
            available.saturating_add(freed),
        ) {
            return Some(chosen);
        }
    }
    None
}

/// risc0's switch for a page-locked host copy of the Groth16 proving key (hemilabs/risc0
/// `groth16-sys/kernels/cuda/pinned_file.cuh`, Windows only). On a card that releases the key after
/// every proof (`RELEASE_GROTH16_CACHE_BELOW_BYTES` in the risc0 worker), each wrap reads the key
/// again, from the pageable file; from the pinned copy the upload is DMA. The HIP build makes the
/// copy by default, the CUDA build only when this is `1` (from the key's second load, so a card that
/// keeps the key never makes one) or `first`.
pub const RISC0_PINNED_KEY_ENV: &str = "RISC0_GROTH16_PINNED_KEY";

/// Hosts with less RAM than this leave the pinned Groth16 key off: the copy holds ~5 GB of
/// page-locked memory per risc0 worker for the life of the worker, which a smaller host needs for
/// the proofs themselves.
pub const RISC0_PINNED_KEY_MIN_HOST_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// What a risc0 CUDA worker gets for [`RISC0_PINNED_KEY_ENV`]: `1` under Windows on a host with at
/// least [`RISC0_PINNED_KEY_MIN_HOST_BYTES`] of RAM, nothing elsewhere, on a smaller or unreadable
/// host, or when the operator set it (inherited from this process, it wins).
///
/// Measured with `zkminer benchmark` (median wrap of 5 programs, 3 rounds each way): on an RTX 5080
/// the wrap ran 1.94 s with the key read from the file and 0.79 s from the pinned copy, on a TITAN V
/// 3.12 s and 2.30 s; the STARK rates were unchanged and every proof verified. Each worker held ~5 GB
/// more: private bytes 17.3 -> 22.4 GiB and 14.5 -> 19.8 GiB, inside the commit an unmeasured risc0
/// proof is charged ([`unmeasured_commit_for`]), and working set 3.5-5.1 -> 8.5-8.7 GiB, just
/// above the 8 GiB of RAM it was charged: [`unmeasured_peak_for`] charges 10 GiB where the workers
/// keep the copy ([`risc0_pins_groth16_key`]), until a proof on the card has been measured.
pub fn risc0_pinned_key_env(
    windows: bool,
    operator_set: bool,
    host_total: Option<u64>,
) -> Option<&'static str> {
    (windows && !operator_set && host_total.is_some_and(|t| t >= RISC0_PINNED_KEY_MIN_HOST_BYTES))
        .then_some("1")
}

/// Whether this host's risc0 CUDA workers keep the pinned Groth16 key: by the miner's default
/// ([`risc0_pinned_key_env`]), or by the operator's own `1` or `first`. Windows only.
pub fn risc0_pins_groth16_key() -> bool {
    risc0_pins_key(
        cfg!(windows),
        std::env::var(RISC0_PINNED_KEY_ENV).ok().as_deref(),
        mem_total_bytes(),
    )
}

/// [`risc0_pins_groth16_key`] from its inputs: the operator's setting (`None` when unset) and the
/// host's RAM.
fn risc0_pins_key(windows: bool, operator: Option<&str>, host_total: Option<u64>) -> bool {
    windows
        && match operator {
            Some(v) => matches!(v.trim(), "1" | "first"),
            None => risc0_pinned_key_env(windows, false, host_total).is_some(),
        }
}

/// What to assume a proof costs in host RAM when nothing has measured it, PER BACKEND.
///
/// An unmeasured backend must look expensive, because assuming it is free is what permits the
/// unlimited concurrency that froze this box. But one blunt figure for every backend is its own
/// failure: charging risc0 the SP1 number means a host with less than ~21 GiB free admits nothing at
/// all and the miner silently stops mining, which is an availability outage dressed as safety.
///
/// Grounded in what this host has actually been observed to do, not invented:
/// * SP1 — `sp1-gpu-server` was OOM-killed at **17.6 GB** anon RSS.
/// * risc0 — the four provers that froze the box had 2-11 MB anon RSS EACH; their cost is driver,
///   pinned and file-backed pages, not heap. 6 GiB is well above anything observed per prover while
///   still letting a 28 GiB box run two of them.
/// * openvm — never observed here. It shares risc0's shape (a RISC-V zkVM with a modest memory
///   multiplier in `BACKEND_PROFILES`), so it gets risc0's figure rather than a guess of its own.
///
/// An UNKNOWN name is the one case that gets the expensive figure. It is not a backend we have
/// characterised, it could be any of them, and it is also what a malformed slot key degrades to —
/// in which case refusing work is the right failure.
///
/// Windows' figures are what was measured there, on an RTX 5090: a RISC Zero proof at po2 20 keeps
/// 2-6 GB in RAM, and an SP1 proof 37 GB at once (its server proves with the portable executor,
/// which runs inside it, and the Groth16 helper on the CPU took 12-16 GB of it). Until a proof on a
/// card has been measured (`learned_host_peak`), its backend is charged these. Commit is charged
/// separately (`unmeasured_commit_for`).
pub fn unmeasured_peak_for(backend: &str) -> u64 {
    const GIB: u64 = 1024 * 1024 * 1024;
    if cfg!(windows) {
        return match backend {
            // ~5 GB more in RAM where the workers keep the Groth16 key pinned (measured 8.5-8.7 GiB
            // against 3.5-5.1 GiB without the copy; `risc0_pinned_key_env`).
            "risc0" if risc0_pins_groth16_key() => 10 * GIB,
            "risc0" | "openvm" => 8 * GIB,
            "mock" => 64 * 1024 * 1024,
            _ => 40 * GIB,
        };
    }
    match backend {
        "risc0" | "openvm" => 6 * GIB,
        // `mock_worker` speaks the protocol and allocates nothing; `crates/zkminer-prover/src/bin/`
        // builds it and the integration tests register it as a backend. Charging it the
        // unknown-backend figure would make every such test demand more RAM than a standard CI runner
        // has (18 GiB committed on a 7-16 GB box), so the benchmark and prove paths would return
        // `HostMemoryShortage` and the tests would fail for a reason that had nothing to do with them.
        "mock" => 64 * 1024 * 1024,
        // SP1 and anything we do not recognise.
        _ => 18 * GIB,
    }
}

/// What to assume a proof COMMITS when nothing has measured it (Windows; `CommitFigures`), in bytes:
/// measured on an RTX 5090, a RISC Zero proof at po2 20 committed 28.4 GB, and an SP1 proof 63 GB at
/// once (server and Groth16 helper; 22 GB of it VRAM). Elsewhere commit is not admitted, and this is
/// `unmeasured_peak_for`.
pub fn unmeasured_commit_for(backend: &str) -> u64 {
    const GIB: u64 = 1024 * 1024 * 1024;
    if !cfg!(windows) {
        return unmeasured_peak_for(backend);
    }
    match backend {
        "risc0" | "openvm" => 30 * GIB,
        "mock" => 64 * 1024 * 1024,
        _ => 64 * GIB,
    }
}

/// Multiplier applied to a MEASURED peak before trusting it as a budget.
///
/// The measurement is taken on a strictly cheaper workload than the one it predicts, in two
/// independent ways:
///
/// * **Receipt kind.** The benchmark calls `prover.prove(..)` — the default COMPOSITE receipt. A
///   real proof calls `prove_with_opts(.., ProverOpts::groth16())`, adding lift/join and a Groth16
///   wrap. `zkminer-prove-risc0`'s own calibration comment says it plainly: *"It also under-reports
///   MEMORY pressure: po2=21 completes composite-only but OOMs on the real groth16 path, so a
///   composite-derived max_feasible_po2 is too optimistic."*
/// * **Segment size.** A figure is held at `BASELINE_PO2` (one measured at a card's smaller
///   benchmark size is scaled up to it, `peak_at_baseline`); a card proves jobs at its own po2, and
///   this project's own model has memory DOUBLING per po2 step.
///
/// So a measured figure is a lower bound, and using it raw is worse than using no measurement at
/// all: it REPLACES the conservative default and would license several times the real concurrency.
/// 2x does not close the gap in theory — nothing short of measuring the production workload does —
/// but it stops a single optimistic reading from authorising a freeze, and it is paired with
/// `MIN_TRUSTED_PEAK_BYTES` below.
pub const MEASUREMENT_SAFETY_FACTOR: u64 = 2;

/// A measured peak below this is not believed.
///
/// A GPU proof that appears to cost less than this did not measure the production workload — most
/// likely it measured a composite receipt at a small segment size, or the window before the cgroup
/// cap applied (charges made then stay with the miner's cgroup and never appear in the worker's
/// counter). Treating such a figure as the budget is how an accurate-looking number licenses
/// unlimited concurrency.
pub const MIN_TRUSTED_PEAK_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// The largest budget that can REALISTICALLY be admitted on a host with `total` bytes of RAM.
///
/// Two conditions have to be satisfiable, and they bind differently:
///
/// * `fits_committed` compares against `total`, a constant, so `total - reserve` is its hard bound.
///   A budget above that can never be admitted at any level of free memory — the permanent brick.
/// * `fits_now` compares against `MemAvailable`, which is never `total`: the kernel, the desktop and
///   everything else take their share. On this box an idle `MemAvailable` is ~92% of `MemTotal`. So a
///   budget of `total - reserve` satisfies the committed test and still fails the live one forever,
///   which is the same silent refusal wearing a different hat.
///
/// Hence the three-quarters bound as well. It says: one proof may budget at most three quarters of
/// the machine, because beyond that there is no realistic state in which the host admits it, and
/// reporting "cannot fit it right now" in perpetuity is worse than saying the box is too small.
pub fn max_admissible_budget(total: u64) -> u64 {
    // Both terms must leave room for the reserve ON TOP of the budget, because that is what
    // `can_admit` tests. Returning `min(¾·total, total − reserve)` and adding the reserve afterwards
    // would make the bound satisfiable only where `0.75·T + reserve <= 0.92·T`, i.e. `T >= 18 GiB` —
    // reintroducing the permanent silent refusal for every host smaller than this one. Subtracting
    // the reserve from both terms avoids that: a 16 GiB box bounds a budget at 9 GiB, which an idle
    // 14.7 GiB of `MemAvailable` can admit.
    let headroom = total.saturating_sub(DEFAULT_HOST_RESERVE_BYTES);
    let bound = (total / 4 * 3)
        .saturating_sub(DEFAULT_HOST_RESERVE_BYTES)
        .min(headroom.saturating_sub(DEFAULT_HOST_RESERVE_BYTES));
    // Never ZERO. A zero budget is not maximally safe, it is maximally unsafe: `can_admit`'s
    // committed term becomes `reserved + 0 + reserve <= total`, independent of the proof, so a host
    // too small to run anything would admit without limit. Floor it at the trust threshold, which is
    // the smallest figure anything else in this module is willing to believe — a host that cannot
    // satisfy even that will refuse on `fits_now` instead, which is the honest answer.
    bound.max(MIN_TRUSTED_PEAK_BYTES)
}

/// Baseline po2 that `unmeasured_peak_for` and every recorded benchmark measurement are held at.
///
/// `RISC0_DEFAULT_JOB_PO2`, which a benchmark proves at on every card of 14 GiB or more. A smaller
/// CUDA card's benchmark proves at its own smaller size (`benchmark::risc0_benchmark_po2`), and its
/// figure is scaled up to this one when recorded (`peak_at_baseline`). A card proves jobs at its
/// own po2, so any budget compared against a different po2 has to be scaled from here; below it
/// nothing is credited.
pub const BASELINE_PO2: u8 = zkminer_prover_protocol::RISC0_DEFAULT_JOB_PO2;

/// A host-memory figure measured at `measured_po2` (`None` = `BASELINE_PO2`), held at
/// `BASELINE_PO2`: doubled per step below it, as `peak_for_po2` doubles per step above. Never
/// lowered: a figure measured above the baseline stays as measured.
pub fn peak_at_baseline(peak: u64, measured_po2: Option<u8>) -> u64 {
    let steps = BASELINE_PO2.saturating_sub(measured_po2.unwrap_or(BASELINE_PO2));
    peak.saturating_mul(
        1u64.checked_shl(u32::from(steps.min(16)))
            .unwrap_or(u64::MAX),
    )
}

/// Scale a host-memory figure measured at `BASELINE_PO2` to the cost at `po2`.
///
/// Memory DOUBLES per po2 step in this project's own model (`estimate_po2_memory`), and every
/// host-memory budget in this module is keyed on the backend alone — not the segment size. So an
/// operator raising po2 from 20 to 22 in the TUI multiplies the real cost roughly fourfold while
/// every admission figure stays identical, and the `Critical` log line even advises lowering po2 as
/// the remedy for a number po2 does not affect.
///
/// Saturating, and clamped below at the baseline: a SMALLER po2 is cheaper, but a budget is not a
/// place to be optimistic, so going down buys nothing.
pub fn peak_for_po2(baseline_peak: u64, po2: u8) -> u64 {
    let steps = po2.saturating_sub(BASELINE_PO2);
    baseline_peak.saturating_mul(1u64.checked_shl(steps.min(16) as u32).unwrap_or(u64::MAX))
}

/// What the set of proofs a claim implies may need at once, in bytes: this one (`want`) and the
/// largest `slots - 1` of those outstanding (`same` of its own backend at `want` each, `other` of
/// other backends at `other_peak` each). `slots` is how many proofs can run at once: no more than
/// there are cards, nor than the miner's concurrency limit. Charging every outstanding job this
/// backend's peak, as the claim check did, refused an SP1 claim behind two RISC Zero jobs on a
/// two-card machine as 3 x 42 GiB, and charged a RISC Zero claim behind an SP1 job only its own
/// 5 GiB twice.
pub fn claim_set_bytes(want: u64, same: usize, other: usize, other_peak: u64, slots: usize) -> u64 {
    let mut peaks: Vec<u64> = std::iter::repeat_n(want, same)
        .chain(std::iter::repeat_n(other_peak, other))
        .collect();
    peaks.sort_unstable_by(|a, b| b.cmp(a));
    peaks
        .iter()
        .take(slots.max(1) - 1)
        .fold(want, |sum, p| sum.saturating_add(*p))
}

/// Whether a claim that will WAIT for a card fits (see `claim_set_bytes`): every card already has a
/// job ahead of it, so it starts only once one of those is done, and does not need room beside
/// the proofs running now. What it needs is that the set it will run in (`set`), with the OS slice
/// (`reserve`), fits what is free now (`available`) plus what our own proofs, idle workers and
/// measurements will have handed back by then (`returning`). That still counts memory held by
/// anything else, which the set's test against the total cannot see. Requiring the job to fit on
/// top of the running proofs instead refused a queued RISC Zero claim behind a running SP1 proof
/// it would never run beside.
pub fn queued_claim_fits(set: u64, reserve: u64, available: u64, returning: u64) -> bool {
    set.saturating_add(reserve) <= available.saturating_add(returning)
}

/// What a queued claim may count on getting back from the proofs of ours running now, as a term
/// of [`queued_claim_fits`]'s `returning`: `charged` is what they are charged on the ledger (each
/// one's whole expected peak), `held` what their workers hold now.
///
/// A proof gives back what it holds. Its charge is that plus what it has still to allocate, and
/// that part will first come out of the very free memory the gate adds this term to. So the
/// charge is the right term only where free memory is already taken net of the growth to come
/// (`available_net_of_growth`: Windows, `WorkerPool::admission_available`); elsewhere it is what
/// the workers hold, and never more than the charge.
///
/// Counting the charge there passed claims that could never run. 40 GiB free when idle, an SP1
/// job that needs 39.9 GiB and the 3 GiB reserve: refused, rightly, while idle. Beside a RISC
/// Zero proof charged 32 GiB and holding 12, the gate read 28 GiB free and 32 coming back,
/// claimed the job, and its proof then waited, did not fit, and was released at the penalty.
pub fn returning_from_proofs(charged: u64, held: u64, available_net_of_growth: bool) -> u64 {
    if available_net_of_growth {
        charged
    } else {
        held.min(charged)
    }
}

/// The host memory one card's real proofs have reached, by the po2 they proved at (`BASELINE_PO2`
/// for a proof given none), in bytes. Windows only: see `learned_host_peak`.
pub type LearnedPeaks = std::collections::BTreeMap<u8, u64>;

/// A learned peak is charged at this many eighths of itself: jobs differ, and the next one may
/// reach a little further than any so far.
pub const LEARNED_PEAK_MARGIN_EIGHTHS: u64 = 9;

/// Note that a proof at `po2` on a card peaked at `peak`; whether the card's figure for that po2
/// rose. The higher figure stands. What a settled proof teaches a card goes through
/// [`learn_peak`] instead.
pub fn note_learned_peak(learned: &mut LearnedPeaks, po2: Option<u8>, peak: u64) -> bool {
    let slot = learned.entry(po2.unwrap_or(BASELINE_PO2)).or_insert(0);
    let rose = peak > *slot;
    *slot = (*slot).max(peak);
    rose
}

/// What one settled proof at `po2` that peaked at `peak` teaches a card (`learned`), whose figure
/// without any is `published` (the default, or its benchmark's), in the units `learned` keeps (a
/// raw peak: the charge adds [`LEARNED_PEAK_MARGIN_EIGHTHS`]); whether the figure changed. A card's
/// figure follows its proofs, not one job's:
/// * the first is never below what charges `published`: one proof whose worker kept part of what it
///   held out of the samples does not lower the default;
/// * one proof raises it by an eighth at most over the larger of that and what it was, so a job that
///   held more than its card needs (a guest's own buffers, which it can make as large as it likes)
///   does not set every later job's charge for good;
/// * a proof that peaked below it lowers it by an eighth of the difference, so a raise is undone
///   over a few dozen ordinary proofs, as is a default above what the card's proofs take.
pub fn learn_peak(learned: &mut LearnedPeaks, po2: Option<u8>, peak: u64, published: u64) -> bool {
    let at = po2.unwrap_or(BASELINE_PO2);
    // The raw figure whose charge is `published`.
    let base = published / LEARNED_PEAK_MARGIN_EIGHTHS * 8;
    let capped = |from: u64| from.max(base) / 8 * 9;
    let old = learned.get(&at).copied();
    let new = match old {
        // An eighth above `base` is `published` itself.
        None => peak.clamp(base, published.max(base)),
        Some(figure) if peak > figure => peak.min(capped(figure)),
        Some(figure) => figure - (figure - peak) / 8,
    };
    learned.insert(at, new);
    old != Some(new)
}

/// What a proof at `po2` is charged on a card whose real proofs reached `learned`, or `None` when
/// none of them says (no proof there yet at this po2 or above). A peak is what the worker and every
/// process it started held AT ONCE (`LowWater::tree_peak`), which is what the host must hold. It is
/// sampled, so a spike shorter than `LOW_WATER_SAMPLE` can be missed; the margin covers some of
/// that, and a proof that runs the host out raises the card's figure
/// (`WorkerPool::raise_learned_after_shortage`).
/// The sum of each process's lifetime peak is no floor for it: SP1's Groth16 helper exits, taking
/// its peak along, and the sampled figure came in above that sum.
///
/// The figure of the smallest po2 at or above this one: a proof at a larger segment size bounds a
/// smaller one, while one at a smaller size says nothing about a larger. With the margin
/// (`LEARNED_PEAK_MARGIN_EIGHTHS`), never below what is believed at all (`MIN_TRUSTED_PEAK_BYTES`)
/// and never above what the host can admit (`max_admissible_budget`).
///
/// Unlike a benchmark measurement, this one may come in BELOW the blind default
/// (`unmeasured_peak_for`). The safety factor and the floor in `budget_from_measurement` exist
/// because a benchmark proves a cheaper workload than a job: a composite receipt, sometimes at a
/// smaller po2. This is the job itself, Groth16 wrap included, at the po2 it is charged for, on the
/// card it is charged on, in RAM or in commit as the caller learned it. Per card, because cards
/// of one backend differ: an RTX 4070 at po2 19 and an RTX 5090 at po2 20 are not one figure.
pub fn learned_host_peak(learned: &LearnedPeaks, po2: Option<u8>, host_total: u64) -> Option<u64> {
    let (_, &peak) = learned.range(po2.unwrap_or(BASELINE_PO2)..).next()?;
    Some(
        (peak / 8)
            .saturating_mul(LEARNED_PEAK_MARGIN_EIGHTHS)
            .max(MIN_TRUSTED_PEAK_BYTES)
            .min(max_admissible_budget(host_total)),
    )
}

/// The unmeasured default for `backend`, clamped to what this host can admit.
///
/// The clamp has to apply to the FALLBACK too, not only to the measured path. `budget_from_measurement`
/// clamps; `unmeasured_peak_for` does not, and `expected_host_peak_bytes` returns it raw on both of
/// its early returns. So on any host where `unmeasured_peak_for(backend) + reserve > total` — a 20 GiB
/// box with SP1's 18 GiB default, or any unrecognised backend name anywhere under ~24 GiB — the
/// committed condition would be unsatisfiable at every level of free memory, for the life of the
/// install: the same permanent silent refusal the measured path clamps to avoid.
///
/// It is worse than a proving outage, because the benchmark is charged the same figure: the one thing
/// that could lower it was refused using the number only it could lower. A deadlock, with no log line
/// to distinguish it from "not benchmarked yet".
pub fn admissible_unmeasured_peak_for(backend: &str, host_total: u64) -> u64 {
    unmeasured_peak_for(backend).min(max_admissible_budget(host_total))
}

/// A card's raw learned figure (`LearnedPeaks`) after a proof ran the host short of it
/// (`WorkerPool::raise_learned_after_shortage`): an eighth above `old`, and no less than
/// `published`, but never past what charges `ceiling` (`learned_host_peak` charges a raw figure an
/// eighth more): a shortage alone must not take a figure to where the host can never admit the
/// proof (`ram_never_admitted`, `commit_never_admitted`). A shortage says the figure fell short; it
/// does not say the host is too small, and with no proof admitted nothing would lower it again.
/// Never below `old`, which settled proofs taught.
pub fn raised_after_shortage(old: u64, published: u64, ceiling: u64) -> u64 {
    let raised = (old / 8)
        .saturating_mul(LEARNED_PEAK_MARGIN_EIGHTHS)
        .max(published);
    raised
        .min(ceiling / LEARNED_PEAK_MARGIN_EIGHTHS * 8)
        .max(old)
}

/// Cap every raw figure in `learned` so that what it charges (an eighth more, `learned_host_peak`)
/// is no more than `ceiling`, the same bound a raise after a shortage keeps to
/// (`raised_after_shortage`); whether any was lowered. For figures read from disk: an older build
/// raised them without a bound, and one past what the host can admit would refuse its zkVM here
/// for good (`WorkerPool::host_never_holds`).
pub fn cap_learned(learned: &mut LearnedPeaks, ceiling: u64) -> bool {
    let cap = ceiling / LEARNED_PEAK_MARGIN_EIGHTHS * 8;
    let mut lowered = false;
    for figure in learned.values_mut() {
        if *figure > cap {
            *figure = cap;
            lowered = true;
        }
    }
    lowered
}

/// Why a proof can never be admitted on this host (`WorkerPool::host_never_holds`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostTooSmall {
    /// RAM, or commit.
    pub kind: zkminer_prover_protocol::types::HostMemoryKind,
    /// What the proof takes of it at its peak, by its card's figure, in bytes.
    pub need: u64,
    /// The most of it this host has: its RAM, or what it can ever commit (`CommitFigures::total`).
    pub total: u64,
    /// Whether `need` is a figure this card learned here (`host_peaks.json`), not the default.
    pub learned: bool,
}

/// Windows: whether a proof that takes `need` bytes of RAM at its peak is past what a host with
/// `total` bytes of RAM can realistically admit (`max_admissible_budget`), where its charge would be
/// cut. On Linux a ceiling stands behind a cut charge (the worker's cgroup ends a proof that takes
/// more, and the attempt says so); on Windows nothing does: the proof takes its real figure and
/// the PC pages, the proof's working set and the desktop's trimmed, rather than the proof failing.
/// So there such a proof is not admitted at all.
pub fn ram_never_admitted(need: u64, total: u64) -> bool {
    need > max_admissible_budget(total)
}

/// Windows: whether a proof that commits `need` bytes at its peak can never be admitted on a host
/// that can commit `total` bytes at most (`CommitFigures::total`: RAM and the page files at their
/// largest, within their disks' free space), with the reserve kept for Windows. However long it
/// waited, it would fail at the commit limit.
pub fn commit_never_admitted(need: u64, total: u64) -> bool {
    need.saturating_add(DEFAULT_HOST_RESERVE_BYTES) > total
}

/// The page file, in bytes, that a host with `ram` bytes of RAM needs for a proof that commits
/// `need` beside the `others` bytes its other programs commit, with the reserve kept for Windows:
/// 0 when RAM alone holds it.
pub fn page_file_to_hold(need: u64, others: u64, ram: u64) -> u64 {
    need.saturating_add(others)
        .saturating_add(DEFAULT_HOST_RESERVE_BYTES)
        .saturating_sub(ram)
}

/// Turn a raw measurement into a budget.
///
/// Three rules, each guarding a specific way of getting the budget wrong:
///
/// 1. **Refuse an implausibly small figure.** Below `MIN_TRUSTED_PEAK_BYTES` the benchmark did not
///    measure the production workload, and a believable-looking small number is how unlimited
///    concurrency gets authorised.
/// 2. **Never undercut the blind default.** Returning `measured * FACTOR` outright would let a
///    3 GiB SP1 reading — entirely plausible given the composite-receipt caveat above — produce a
///    6 GiB budget where knowing nothing would charge 18 GiB, licensing three concurrent
///    proofs of a workload observed at 17.6 GB each. It would also make the function non-monotonic
///    across the trust floor: 1.9 GiB gives 18 GiB and 2.0 GiB gives 4 GiB, so a SMALLER measurement
///    produces a LARGER charge. Taking the max prevents both.
/// 3. **Never exceed what the host can admit.** Unclamped, `measured * 2` above
///    `max_admissible_budget` permanently disables the backend — and on a 28 GiB box that threshold
///    is an 11.4 GiB measurement, below the 16.4 GiB SP1 figure observed on this hardware.
///    So the single act of running an ACCURATE benchmark would turn a working miner into one that
///    never claims again, silently, with no way back but deleting the cache. Clamping instead yields
///    one-proof-at-a-time, which is the truth about such a host, and leaves the per-worker ceiling
///    and `oom_score_adj` standing behind it. The caller logs when the clamp bites, because a
///    backend whose honest requirement exceeds the machine is something the operator must be told.
pub fn budget_from_measurement(measured: u64, backend: &str, host_total: u64) -> u64 {
    let base = if measured < MIN_TRUSTED_PEAK_BYTES {
        unmeasured_peak_for(backend)
    } else {
        scaled_measurement(measured, backend).max(unmeasured_peak_for(backend))
    };
    base.min(max_admissible_budget(host_total))
}

/// SP1's own safety factor over its measured host peak, in percent, instead of
/// [`MEASUREMENT_SAFETY_FACTOR`].
///
/// The doubling answers a measurement that can under-state a job: a smaller workload, a different
/// segment size. Neither holds for SP1, whose host memory follows its shard tier (which the benchmark
/// runs at, on the same host) rather than the job: measured in each worker's cgroup (worker, server and
/// their memfd staging) on an RTX 4090 (2026-11-24), a 4.3M-cycle job peaked at 24.7 GiB, a 170M one at
/// 29.4 and a 1.7e9-cycle one at 30.6, against 31.9 GiB the benchmark measured on that card; 1.7e9-cycle
/// jobs peaked at 36.4 GiB on an RX 7900 XTX (benchmark 37.7) and 30.5 on an Arc Pro B70 (benchmark
/// 30.2, the one job above its card's figure, by 1%: the quarter covers that). Doubled, the worst card's
/// 37.7 charged every SP1 proof 75 GiB, so on a 158 GiB host the fastest card's SP1 slot never fit
/// beside two other SP1 proofs: 0 of its proofs in two mining runs, every one "waiting for host RAM"
/// with 42-51 GiB available.
pub const SP1_MEASUREMENT_SAFETY_PERCENT: u64 = 125;

/// A measured host peak with its backend's safety factor applied (see [`budget_from_measurement`]).
pub fn scaled_measurement(measured: u64, backend: &str) -> u64 {
    if backend == zkminer_prover_protocol::BACKEND_SP1 {
        measured.saturating_mul(SP1_MEASUREMENT_SAFETY_PERCENT) / 100
    } else {
        measured.saturating_mul(MEASUREMENT_SAFETY_FACTOR)
    }
}

/// Running total of host memory that in-flight proofs have laid claim to.
///
/// Mirrors the collateral `in_flight` reservation the chain side already uses, and for the same
/// reason: a decision made against a free-memory reading alone double-spends, because a proof that
/// has started but not yet peaked is invisible in `MemAvailable`. Four such invisible proofs is
/// exactly what froze this host.
#[derive(Debug, Default)]
pub struct MemoryLedger {
    reserved: std::sync::atomic::AtomicU64,
    /// Admissions whose growth is tracked (`try_reserve_tracked`): id -> what was admitted.
    tracked: std::sync::Mutex<std::collections::HashMap<u64, Tracked>>,
    next_id: std::sync::atomic::AtomicU64,
}

/// One tracked admission: on `slot`, `increment` bytes beyond the `resident_at` its worker held
/// when admitted, of a reservation of `bytes`.
#[derive(Debug, Clone)]
struct Tracked {
    slot: String,
    increment: u64,
    resident_at: u64,
    bytes: u64,
}

/// What admitted proofs have still to allocate: each one's increment, less what its worker has grown
/// by since (`holding_now` less `resident_at`; all of it when unreadable). Live headroom does not
/// show an allocation not made yet, so two proofs admitted a moment apart would otherwise each see
/// the other's share as free.
pub fn pending_growth(admitted: impl IntoIterator<Item = (u64, u64, Option<u64>)>) -> u64 {
    admitted
        .into_iter()
        .fold(0u64, |sum, (increment, resident_at, holding_now)| {
            let grown = holding_now.map_or(0, |h| h.saturating_sub(resident_at));
            sum.saturating_add(increment.saturating_sub(grown))
        })
}

/// A reservation held for as long as a proof is running. Releases on drop, including on panic or an
/// early return, so a failed proof cannot leak its claim and starve every later one.
pub struct MemoryReservation<'a> {
    ledger: &'a MemoryLedger,
    bytes: u64,
    /// Its entry in the ledger's tracked admissions, if it has one.
    tracked: Option<u64>,
    /// A reservation on another ledger held with this one (`pair`): Windows' commit beside RAM.
    paired: Option<Box<MemoryReservation<'a>>>,
    /// Released without waking the waiters (`release_quietly`).
    quiet: bool,
}

impl<'a> MemoryReservation<'a> {
    /// How many bytes this reservation holds against its ledger. Used by the dispatcher to record a
    /// measurement's charge so a committed proof's preemption knows how much each in-flight
    /// measurement would free.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Hold `other` (a reservation on another ledger) for as long as this one, and release both
    /// together.
    pub fn pair(mut self, other: MemoryReservation<'a>) -> Self {
        self.paired = Some(Box::new(other));
        self
    }

    /// Give the memory back without waking the proofs waiting for memory (`MEMORY_RELEASED`): for a
    /// reservation that never ran a proof, as when the commit beside its RAM was refused. Nothing
    /// the waiters were short of was freed, and waking them on it burned their waits in
    /// milliseconds, each one refused again by the same shortage.
    pub fn release_quietly(mut self) {
        self.quiet = true;
        if let Some(paired) = self.paired.as_mut() {
            paired.quiet = true;
        }
    }
}

impl Drop for MemoryReservation<'_> {
    fn drop(&mut self) {
        // The paired reservation first, so that the wake-up below finds both released: a waiter
        // woken while the other is still held would retry, fail, and sleep out its backoff.
        drop(self.paired.take());
        // SATURATING, to match the add. A plain `fetch_sub` that underflows wraps the counter to
        // ~u64::MAX, and `can_admit`'s committed term then refuses every proof for the life of the
        // process — a miner that never mines again, silently, from a single arithmetic mismatch.
        // Unreachable today (`try_reserve` refuses a reservation that would clamp the add), but the
        // failure mode is terminal and guarding against it costs nothing.
        let _ = self.ledger.reserved.fetch_update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |v| Some(v.saturating_sub(self.bytes)),
        );
        if let Some(id) = self.tracked {
            self.ledger
                .tracked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
        }
        if !self.quiet {
            MEMORY_RELEASED.notify_waiters();
        }
    }
}

/// Signalled whenever any reservation (host RAM) is given back, so a proof waiting for
/// memory can retry the moment some frees instead of on its next poll. A wake-up only: the waiter
/// still has to win the reservation, and waits with a timeout, since a release between its refusal
/// and its wait is not remembered.
pub static MEMORY_RELEASED: std::sync::LazyLock<tokio::sync::Notify> =
    std::sync::LazyLock::new(tokio::sync::Notify::new);

impl MemoryLedger {
    pub fn reserved_bytes(&self) -> u64 {
        self.reserved.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Reserve `bytes` if the host can take it, else `None`.
    ///
    /// The check and the reservation are one atomic step (compare-and-swap, not read-then-add):
    /// two slots deciding concurrently would otherwise both see room and both take it, which is
    /// precisely the over-commit this is here to prevent.
    /// `resident` is what the slot's own worker is already holding and which `available` therefore
    /// already excludes — see `can_admit`. Pass 0 when it is unknown; that is the conservative
    /// reading, not a cheat.
    pub fn try_reserve(
        &self,
        bytes: u64,
        resident: u64,
        available: u64,
        total: u64,
        reserve: u64,
    ) -> Option<MemoryReservation<'_>> {
        let mut current = self.reserved_bytes();
        loop {
            if !can_admit(bytes, resident, current, available, total, reserve) {
                return None;
            }
            // Never let the add CLAMP. A clamped add paired with the release's subtraction would
            // leave the counter permanently wrong, so refuse instead — and a host with u64::MAX
            // bytes of outstanding claims has no business admitting another proof anyway.
            let next = current.checked_add(bytes)?;
            match self.reserved.compare_exchange_weak(
                current,
                next,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(MemoryReservation {
                        ledger: self,
                        bytes,
                        tracked: None,
                        paired: None,
                        quiet: false,
                    })
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Whether an admission on `slot` is tracked.
    pub fn tracks(&self, slot: &str) -> bool {
        self.tracked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|t| t.slot == slot)
    }

    /// How many tracked admissions are held: proofs in flight, on Windows.
    pub fn tracked_count(&self) -> usize {
        self.tracked.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// What the tracked admissions reserve in all, in bytes: on Windows, the proofs in flight.
    pub fn tracked_bytes(&self) -> u64 {
        self.tracked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .fold(0u64, |sum, t| sum.saturating_add(t.bytes))
    }

    /// What the tracked admissions have still to allocate (`pending_growth`), with `holding` reading
    /// what a slot's worker holds now.
    pub fn pending_growth(&self, holding: impl Fn(&str) -> Option<u64>) -> u64 {
        let tracked = self.tracked.lock().unwrap_or_else(|e| e.into_inner());
        pending_growth(
            tracked
                .values()
                .map(|t| (t.increment, t.resident_at, holding(&t.slot))),
        )
    }

    /// As `try_reserve`, for a proof on `slot` whose worker allocates as it goes: live headroom is
    /// taken net of what admissions already in flight have still to allocate (`pending_growth`),
    /// and this one is tracked until its reservation drops. Admissions through here are serialised,
    /// so two cannot each count the other's share as free.
    #[allow(clippy::too_many_arguments)]
    pub fn try_reserve_tracked(
        &self,
        bytes: u64,
        resident: u64,
        available: u64,
        total: u64,
        reserve: u64,
        slot: &str,
        holding: impl Fn(&str) -> Option<u64>,
    ) -> Option<MemoryReservation<'_>> {
        let mut tracked = self.tracked.lock().unwrap_or_else(|e| e.into_inner());
        let pending = pending_growth(
            tracked
                .values()
                .map(|t| (t.increment, t.resident_at, holding(&t.slot))),
        );
        let mut reservation = self.try_reserve(
            bytes,
            resident,
            available.saturating_sub(pending),
            total,
            reserve,
        )?;
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tracked.insert(
            id,
            Tracked {
                slot: slot.to_string(),
                increment: bytes.saturating_sub(resident),
                resident_at: resident,
                bytes,
            },
        );
        reservation.tracked = Some(id);
        Some(reservation)
    }
}

/// How hard the host is struggling, and what to do about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressureState {
    /// Normal: admit work.
    Ok,
    /// Stop admitting new work, but let what is running finish.
    Brake,
    /// The host is losing real time to reclaim. Stop admitting, and say so loudly.
    ///
    /// NOTE, deliberately: nothing here automatically gives running work back. This differs from
    /// `Brake` in severity and in what it tells the operator, not yet in action. Releasing an
    /// in-flight job needs the deadline and collateral context that lives in the brain, and
    /// choosing the wrong victim strands collateral — so the selection is left to be designed
    /// rather than guessed at. Calling this `Sacrifice` would imply an action the system does not take.
    Critical,
}

/// Classify host memory pressure.
///
/// PSI is the primary signal because it measures the SYMPTOM — time the machine actually lost to
/// reclaim — rather than a proxy for it. A free-memory threshold cannot distinguish "26 GB of
/// reclaimable page cache" from "26 GB of headroom", and this box reads 9 GB "free" with 26 GB
/// available.
///
/// The free-memory floor is a backstop for hosts without PSI (`CONFIG_PSI=n`), where absence of a
/// reading must NOT be read as absence of pressure — the direction that froze the box.
pub fn classify_pressure(stall_pct: Option<f64>, available: u64, total: u64) -> PressureState {
    // A floor proportional to the machine, so it scales from this 28 GB box to a 512 GB one, with an
    // absolute minimum for small hosts.
    //
    // That minimum is `1.5 x` the admission reserve, not `0.5 x`. The brake is supposed to fire
    // BEFORE the gate starts refusing, so the operator sees the host struggling rather than a stream
    // of per-job refusals; a half-reserve minimum would let the free-memory backstop trigger only
    // once `available` was already well below the 3 GiB that admission insists on, i.e. after
    // everything had been silently refused. On a kernel without PSI — the only case this backstop
    // exists for — that would make this backstop effectively dead.
    let floor = (total / 10).max(DEFAULT_HOST_RESERVE_BYTES * 3 / 2);
    if let Some(p) = stall_pct {
        if p >= STALL_CRITICAL_PERCENT {
            return PressureState::Critical;
        }
        if p >= STALL_BRAKE_PERCENT {
            return PressureState::Brake;
        }
    }
    // Either PSI is quiet, or this kernel has none. Fall through to the free-memory floor in BOTH
    // cases: quiet-but-nearly-full means pressure has not been FELT yet only because nothing has
    // tried to allocate, and the next proof is what would; and a missing reading must never be
    // read as an absence of pressure, which is the direction that froze this box.
    // Critical at the reserve itself: below that, admission refuses everything anyway, so the host
    // is past braking and into losing time.
    if available <= DEFAULT_HOST_RESERVE_BYTES.max(floor / 2) {
        PressureState::Critical
    } else if available <= floor {
        PressureState::Brake
    } else {
        PressureState::Ok
    }
}

/// Free commit (`commit_bytes`) when it started, and the least while it was held, sampled every
/// `LOW_WATER_SAMPLE` on a thread of its own, plus whenever `sample` is called. Windows only, where
/// there is no OOM-kill counter to ask how a proof died (`windows_failure_is_host_shortage`);
/// elsewhere it samples nothing and answers `None`.
///
/// Commit, not `mem_available_bytes`: free physical memory running low makes Windows page, which
/// fails no allocation, so it says nothing about why a proof failed.
///
/// Given a worker (`tree`: its pid and start time), it also samples what the worker and every
/// process it started hold AT ONCE, committed and in RAM (`tree_peak`, `tree_ram_peak`): the
/// proof's real peaks. A process's own lifetime peaks are no substitute: SP1's Groth16 helper exits
/// with its own, and the processes' peaks need not coincide. Read by the worker's job
/// (`job_commit_of`), which holds whatever the worker started, the pagefile-backed sections they hold
/// counted as commit (SP1's executor maps its trace chunks so); by the parent walk only for a worker
/// the miner holds no job of, which is then not a complete reading (`tree_complete`).
///
/// And at each sample with free commit at the low-water mark, how far the host's commit had grown
/// since the start for something other than the miner's own processes (`foreign_shortage`).
pub struct LowWater {
    start: Option<u64>,
    samples: std::sync::Arc<Samples>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// What a `LowWater` has seen, shared with its sampling thread.
struct Samples {
    tree: Option<(u32, u64)>,
    /// The commit limit less free commit, and what the miner's own processes held (`ours_now`), at
    /// the start: what `foreign_commit_growth` measures from. Windows only.
    committed_start: Option<u64>,
    ours_start: Option<CommitHeld>,
    lowest: std::sync::atomic::AtomicU64,
    /// The least physical memory seen free (Windows `ullAvailPhys`).
    ram_lowest: std::sync::atomic::AtomicU64,
    tree_peak: std::sync::atomic::AtomicU64,
    tree_ram_peak: std::sync::atomic::AtomicU64,
    /// A reading of the worker's processes missed one of them, or had no job to go by.
    tree_incomplete: std::sync::atomic::AtomicBool,
    /// The most the host's commit had grown for something other than the miner's own processes, at
    /// a sample where free commit was at the low-water mark (`foreign_commit_growth`)...
    foreign: std::sync::atomic::AtomicU64,
    /// ... and whether such a sample could not tell.
    foreign_unknown: std::sync::atomic::AtomicBool,
}

impl Samples {
    /// Read the host's commit and the worker's processes once, and keep what matters. Windows only:
    /// elsewhere there is no commit limit to read.
    fn take(&self) {
        #[cfg(windows)]
        {
            use std::sync::atomic::Ordering;
            if let Some(status) = win32::memory_status() {
                self.lowest.fetch_min(status.commit_free, Ordering::AcqRel);
                self.ram_lowest
                    .fetch_min(status.avail_phys, Ordering::AcqRel);
                if status.commit_free <= HOST_SHORT_LOW_WATER_BYTES {
                    let foreign = self
                        .committed_start
                        .zip(self.ours_start)
                        .and_then(|(c, o)| {
                            foreign_commit_growth(
                                c,
                                o,
                                status.commit_limit.saturating_sub(status.commit_free),
                                ours_now(),
                            )
                        });
                    match foreign {
                        Some(f) => {
                            self.foreign.fetch_max(f, Ordering::AcqRel);
                        }
                        None => self.foreign_unknown.store(true, Ordering::Release),
                    }
                }
            }
            if let Some((pid, started)) = self.tree {
                let held = job_commit_of(pid).unwrap_or_else(|| {
                    let tree = tree_memory(pid, Some(started)).unwrap_or_default();
                    CommitHeld {
                        private: tree.commit,
                        shared: 0,
                        ram: tree.ram,
                        complete: false,
                    }
                });
                self.tree_peak.fetch_max(held.commit(), Ordering::AcqRel);
                self.tree_ram_peak.fetch_max(held.ram, Ordering::AcqRel);
                if !held.complete {
                    self.tree_incomplete.store(true, Ordering::Release);
                }
            }
        }
        #[cfg(not(windows))]
        let _ = (self.tree, self.committed_start, self.ours_start);
    }
}

/// How often `LowWater` samples. Commit runs out over seconds as a proof allocates, not in one step.
pub const LOW_WATER_SAMPLE: Duration = Duration::from_millis(250);

impl LowWater {
    pub fn start(tree: Option<(u32, u64)>) -> Self {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::sync::Arc;
        let tree = tree.filter(|(pid, started)| *pid != 0 && *started != 0);
        #[cfg(windows)]
        let (start, committed_start, ours_start) = match win32::memory_status() {
            Some(s) => (
                Some(s.commit_free),
                Some(s.commit_limit.saturating_sub(s.commit_free)),
                Some(ours_now()),
            ),
            None => (None, None, None),
        };
        #[cfg(not(windows))]
        let (start, committed_start, ours_start) = (None, None, None);
        let watch = Self {
            start,
            samples: Arc::new(Samples {
                tree,
                committed_start,
                ours_start,
                lowest: AtomicU64::new(u64::MAX),
                ram_lowest: AtomicU64::new(u64::MAX),
                tree_peak: AtomicU64::new(0),
                tree_ram_peak: AtomicU64::new(0),
                tree_incomplete: AtomicBool::new(false),
                foreign: AtomicU64::new(0),
                foreign_unknown: AtomicBool::new(false),
            }),
            stop: Arc::new(AtomicBool::new(false)),
        };
        if cfg!(windows) {
            watch.sample();
            let (samples, stop) = (watch.samples.clone(), watch.stop.clone());
            let spawned = std::thread::Builder::new()
                .name("host-low-water".into())
                .spawn(move || {
                    while !stop.load(Ordering::Acquire) {
                        std::thread::sleep(LOW_WATER_SAMPLE);
                        samples.take();
                    }
                });
            if let Err(e) = spawned {
                tracing::debug!("host low-water sampler not started: {e}");
            }
        }
        watch
    }

    /// Sample now, as well as on the thread's schedule.
    pub fn sample(&self) {
        self.samples.take();
    }

    /// The most the worker's processes COMMITTED at once, of the samples (section commit
    /// included), or `None` if none was read.
    pub fn tree_peak(&self) -> Option<u64> {
        Some(
            self.samples
                .tree_peak
                .load(std::sync::atomic::Ordering::Acquire),
        )
        .filter(|v| *v != 0)
    }

    /// The most the worker's processes held in RAM at once, of the samples, or `None` if none was
    /// read.
    pub fn tree_ram_peak(&self) -> Option<u64> {
        Some(
            self.samples
                .tree_ram_peak
                .load(std::sync::atomic::Ordering::Acquire),
        )
        .filter(|v| *v != 0)
    }

    /// Whether every sample read all of the worker's processes, by its job: the peaks are then the
    /// processes' whole, not a floor.
    pub fn tree_complete(&self) -> bool {
        self.tree_peak().is_some()
            && !self
                .samples
                .tree_incomplete
                .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether, by the miner's own reading, the host's commit ran short while the proof ran for
    /// something other than its own processes: at a sample with free commit at the low-water mark
    /// (`HOST_SHORT_LOW_WATER_BYTES`), it had grown since the start by `HOST_SHORT_FALL_BYTES` or more
    /// that every worker's job and the miner do not hold (`foreign_commit_growth`), with every one of
    /// those processes read at both ends. A best reading: commit a worker leaves outside every
    /// process the miner reads is not seen (`foreign_commit_growth`).
    pub fn foreign_shortage(&self) -> bool {
        use std::sync::atomic::Ordering;
        !self.samples.foreign_unknown.load(Ordering::Acquire)
            && self.samples.foreign.load(Ordering::Acquire) >= HOST_SHORT_FALL_BYTES
    }

    /// Whether free physical memory stayed above [`ram_trim_margin`] of `total` at every sample,
    /// so Windows had no cause to trim working sets: only then is `tree_ram_peak` what the proof
    /// needs, rather than what was left of it in RAM (trimmed or compressed pages are not in a
    /// working set). `false` when nothing was read.
    pub fn ram_stayed_clear(&self, total: u64) -> bool {
        let lowest = self
            .samples
            .ram_lowest
            .load(std::sync::atomic::Ordering::Acquire);
        lowest != u64::MAX && lowest > ram_trim_margin(total)
    }

    /// Free commit when it started, or `None` if it was not read.
    pub fn started_at(&self) -> Option<u64> {
        self.start
    }

    /// The least seen, or `None` if nothing was read.
    pub fn lowest(&self) -> Option<u64> {
        Some(
            self.samples
                .lowest
                .load(std::sync::atomic::Ordering::Acquire),
        )
        .filter(|v| *v != u64::MAX)
    }
}

impl Drop for LowWater {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
    }
}

/// Free RAM below which a proof's working set may have been trimmed (`LowWater::ram_stayed_clear`):
/// an eighth of RAM, at least 4 GiB. Windows' own trimming thresholds are not documented; this is a
/// margin chosen well above where it is believed to start, so a reading taken while RAM was short
/// teaches nothing rather than lowering a card's figure.
pub fn ram_trim_margin(total: u64) -> u64 {
    (total / 8).max(4 * 1024 * 1024 * 1024)
}

/// A proof that failed while no more than this much commit was free (`LowWater`) may have failed
/// for want of it, by `windows_failure_is_host_shortage`: the pinned margin. Above it, a page file
/// that can grow covers what is asked (only pinned memory does not wait for it), and Windows grows
/// it well before; free commit falling below it means the page file could not keep up, or is fixed.
pub const HOST_SHORT_LOW_WATER_BYTES: u64 = PINNED_COMMIT_MARGIN_BYTES;

/// ... and only if free commit FELL at least this much during the proof. A host that merely sits
/// low (idle workers keep what they committed, and admission lets a warm worker start with little
/// to spare) has not run out because of anything the proof did; a GPU out of memory there is the
/// card's.
pub const HOST_SHORT_FALL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Windows: did a proof fail because the HOST ran short of memory, rather than the card or the
/// prover? Then it is not the card's fault, and a retry should neither avoid the card nor shrink
/// what it proves at.
///
/// Linux reads its OOM-kill counter for this (`WorkerHandle::died_of_host_oom`). Windows kills
/// nothing: an allocation past the commit limit fails, and the process that asked dies of it or
/// reports it. A CUDA host allocation that fails says `cudaErrorMemoryAllocation: out of memory`,
/// word for word what a card out of memory says, so the text cannot tell them apart, and it may in
/// any case come from a job's guest program. What can is what the miner measured itself, free
/// commit while the proof ran, which every verdict here needs to have been at
/// `HOST_SHORT_LOW_WATER_BYTES` or below at some sample (`lowest`):
///
/// * with that, the worker's exit code (`exit_code`, `None` while it lives) being one Windows gives
///   a process that could not get memory: `STATUS_COMMITMENT_LIMIT`, `STATUS_NO_MEMORY`,
///   `STATUS_INSUFFICIENT_RESOURCES`, or `ERROR_COMMITMENT_LIMIT` as a plain code;
/// * or free commit having fallen there during the proof, by `HOST_SHORT_FALL_BYTES` or more from
///   where it started (`start`).
///
/// Never the exit code by itself. A worker runs a requester's guest, and one the guest took over
/// exits with any code it likes: taken at its word, it had its failure read as the host's, which
/// spares its slot and its card (the attempt counts against the job either way).
///
/// Not everything is caught: a Rust allocation failure aborts with `0xC0000409`, which other
/// aborts share. Those read as the worker's failure. The other error, a card out of memory while another proof
/// drained commit, costs the attempt and goes back to the same card at the same size (for SP1,
/// lowered on the next out-of-memory there); a host shortage read as the card's excludes a healthy
/// card from the job and, for SP1, lowers what the card proves at for good.
pub fn windows_failure_is_host_shortage(
    exit_code: Option<i32>,
    start: Option<u64>,
    lowest: Option<u64>,
) -> bool {
    windows_failure_is_host_shortage_needing(exit_code, start, lowest, 0)
}

/// Windows: did a measurement whose worker died without answering die of the HOST's commit
/// shortage, rather than of its own doing? Only if the host ran short while it ran
/// (`windows_failure_is_host_shortage`, the miner's own samples), and its worker's job, read whole at
/// the start (`held_at_start`) and at every sample (`job_peak`, `job_complete`), never held more
/// than it held at the start plus what the measurement was charged (`charge`): it then took no
/// commit it had not been set aside, so what ran the host short was something else.
///
/// A measurement that took more than its charge, whose job could not be read whole, or whose job
/// limit refused it (asked by the caller) caused the shortage or may have: its own failure, struck
/// as any death is. A guest that runs the host short within its charge is not told apart from an
/// honest heavy one; the caller gives such a death a verdict that ends (`run.rs`), never a
/// permanent one, nor one free of strikes.
pub fn measure_death_is_the_hosts(
    exit_code: Option<i32>,
    start: Option<u64>,
    lowest: Option<u64>,
    held_at_start: Option<CommitHeld>,
    job_peak: Option<u64>,
    job_complete: bool,
    charge: u64,
) -> bool {
    let Some(held) = held_at_start.filter(|h| h.complete) else {
        return false;
    };
    let Some(peak) = job_peak.filter(|_| job_complete) else {
        return false;
    };
    peak <= held.commit().saturating_add(charge)
        && windows_failure_is_host_shortage(exit_code, start, lowest)
}

/// Windows: did a measurement whose worker ANSWERED that the host refused it a resource (a thread
/// at the commit limit) fail for the host's state? Only if free commit was at the low-water mark
/// while it ran (`lowest`, `HOST_SHORT_LOW_WATER_BYTES`: at the limit a thread is refused while
/// small allocations still succeed, so no fall need precede it) and its job, read whole, never held
/// more than at the start (`held_at_start`) plus its `charge`: as
/// [`measure_death_is_the_hosts`], the miner's reading decides, not the worker's word.
pub fn measure_answer_is_the_hosts(
    lowest: Option<u64>,
    held_at_start: Option<CommitHeld>,
    job_peak: Option<u64>,
    job_complete: bool,
    charge: u64,
) -> bool {
    let Some(held) = held_at_start.filter(|h| h.complete) else {
        return false;
    };
    let Some(peak) = job_peak.filter(|_| job_complete) else {
        return false;
    };
    peak <= held.commit().saturating_add(charge)
        && lowest.is_some_and(|l| l <= HOST_SHORT_LOW_WATER_BYTES)
}

/// [`windows_failure_is_host_shortage`] for a proof that had `still_to_take` bytes of its commit
/// charge still to take (its charge less what its worker was seen to commit at most): an exit code
/// that says it could not get memory counts while free commit was below that too, not only at the
/// low-water mark. A single large request that fails at the commit limit leaves free commit where
/// it was, above the mark while under what the proof was about to ask for: the host's, not the
/// card's.
pub fn windows_failure_is_host_shortage_needing(
    exit_code: Option<i32>,
    start: Option<u64>,
    lowest: Option<u64>,
    still_to_take: u64,
) -> bool {
    const STATUS_NO_MEMORY: u32 = 0xC000_0017;
    const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
    const STATUS_COMMITMENT_LIMIT: u32 = 0xC000_012D;
    const ERROR_COMMITMENT_LIMIT: u32 = 1455;
    // The miner's own measurement, which no worker chooses: commit was that short while it ran.
    let at_low_water = lowest.is_some_and(|l| l <= HOST_SHORT_LOW_WATER_BYTES);
    let short_of_its_need =
        lowest.is_some_and(|l| l <= HOST_SHORT_LOW_WATER_BYTES.max(still_to_take));
    let by_code = short_of_its_need
        && exit_code.is_some_and(|c| {
            matches!(
                c as u32,
                STATUS_NO_MEMORY
                    | STATUS_INSUFFICIENT_RESOURCES
                    | STATUS_COMMITMENT_LIMIT
                    | ERROR_COMMITMENT_LIMIT
            )
        });
    let by_fall = match (start, lowest) {
        (Some(start), Some(lowest)) => {
            lowest <= HOST_SHORT_LOW_WATER_BYTES
                && start.saturating_sub(lowest) >= HOST_SHORT_FALL_BYTES
        }
        _ => false,
    };
    // `STATUS_IN_PAGE_ERROR`: a page could not be brought in, which is what a process gets when the
    // page file cannot back it. A host shortage when commit was at the low-water mark during the
    // proof, even if it started there (no fall to see): 9 of 9 such deaths on a 5090 came seconds
    // after a sibling worker was recycled with commit near the limit, and each excluded the card.
    const STATUS_IN_PAGE_ERROR: u32 = 0xC000_0006;
    let in_page = at_low_water && exit_code.is_some_and(|c| c as u32 == STATUS_IN_PAGE_ERROR);
    by_code || by_fall || in_page
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A process's `/proc/<pid>/stat` is read as bytes: a thread name that is not UTF-8, or that
    /// holds spaces, parentheses or what looks like the fields after it, moves none of the numbers.
    /// (Read as text, the first of these made the process unreadable, and so "not our worker".)
    #[test]
    fn a_stat_line_names_its_process_whatever_the_thread_is_called() {
        let line = |name: &[u8]| {
            let mut l = b"4242 (".to_vec();
            l.extend_from_slice(name);
            l.extend_from_slice(
                b") S 77 4242 4242 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 987654 1 2 3\n",
            );
            l
        };
        let names: [&[u8]; 5] = [
            b"zkminer-prove",
            b"\xff",
            b"\xff\xfe) R 1 1 1",
            b"a b (c)",
            b"",
        ];
        for name in names {
            assert_eq!(
                identity_of_stat(&line(name)),
                Some((77, 4242, 987_654)),
                "{name:?}"
            );
        }
        assert_eq!(identity_of_stat(b"4242 (x"), None);
        assert_eq!(identity_of_stat(b""), None);
    }

    #[test]
    fn risc0_cuda_workers_pin_the_groth16_key_on_large_windows_hosts() {
        const GIB: u64 = 1024 * 1024 * 1024;
        // This repo's measurement host (93.6 GiB) and the threshold itself: on.
        assert_eq!(risc0_pinned_key_env(true, false, Some(94 * GIB)), Some("1"));
        assert_eq!(
            risc0_pinned_key_env(true, false, Some(RISC0_PINNED_KEY_MIN_HOST_BYTES)),
            Some("1")
        );
        // A smaller or unreadable host, an operator's own setting, or not Windows: left alone.
        assert_eq!(risc0_pinned_key_env(true, false, Some(32 * GIB)), None);
        assert_eq!(risc0_pinned_key_env(true, false, None), None);
        assert_eq!(risc0_pinned_key_env(true, true, Some(94 * GIB)), None);
        assert_eq!(risc0_pinned_key_env(false, false, Some(94 * GIB)), None);
    }

    #[test]
    fn the_pinned_key_is_kept_by_the_default_or_the_operators_own_switch() {
        const GIB: u64 = 1024 * 1024 * 1024;
        // The miner's default, on a large host only.
        assert!(risc0_pins_key(true, None, Some(94 * GIB)));
        assert!(!risc0_pins_key(true, None, Some(32 * GIB)));
        // The operator's setting decides either way, whatever the host.
        assert!(risc0_pins_key(true, Some("1"), Some(32 * GIB)));
        assert!(risc0_pins_key(true, Some("first"), None));
        assert!(!risc0_pins_key(true, Some("0"), Some(94 * GIB)));
        assert!(!risc0_pins_key(true, Some("yes"), Some(94 * GIB)));
        // Only Windows' builds make the copy.
        assert!(!risc0_pins_key(false, Some("1"), Some(94 * GIB)));
    }

    #[cfg(windows)]
    #[test]
    fn an_unmeasured_risc0_proof_is_charged_the_pinned_key_where_it_is_kept() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let want = if risc0_pins_groth16_key() {
            10 * GIB
        } else {
            8 * GIB
        };
        assert_eq!(unmeasured_peak_for("risc0"), want);
        // openvm never runs risc0's Groth16 wrap.
        assert_eq!(unmeasured_peak_for("openvm"), 8 * GIB);
    }

    #[test]
    fn sp1_measure_cap_is_the_default_within_the_budget() {
        // Off macOS: cap = min(SP1's 24 GiB default, admissible budget): no term for `/dev/shm`,
        // whose size no longer bounds what SP1's executor can share, so it is the same on any host of
        // that RAM.
        for t in [8u64, 16, 24, 28, 36, 64, 256] {
            let total = t * 1024 * 1024 * 1024;
            let cap = sp1_measure_cap_for(total, false, None);
            assert!(cap > 0, "cap must be positive at {t} GiB");
            assert_eq!(
                cap,
                SP1_DEFAULT_MEMORY_LIMIT_BYTES.min(max_admissible_budget(total)),
                "at {t} GiB"
            );
        }
    }

    /// Windows: what a measurement is charged in commit: what its job's limit lets it take beyond
    /// what its worker holds when it starts (the CPU prover, once built), and for SP1 its trace
    /// chunks' sections, which the limit does not count.
    #[test]
    fn a_measurement_is_charged_the_commit_its_limit_and_sections_allow() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let total = 64 * GIB;
        let sp1 = zkminer_prover_protocol::BACKEND_SP1;
        let limit = measure_job_commit_limit(sp1, total);
        let prover =
            crate::sp1_metal_sizing::WORKER_BYTES + crate::sp1_metal_sizing::CPU_PROVER_BYTES;
        assert_eq!(
            measure_commit_charge(sp1, total, true),
            limit - prover + SP1_MEASURE_TRACE_SECTIONS_BYTES
        );
        assert_eq!(
            measure_commit_charge(sp1, total, false),
            limit + SP1_MEASURE_TRACE_SECTIONS_BYTES
        );
        let risc0 = zkminer_prover_protocol::BACKEND_RISC0;
        for set_up in [false, true] {
            assert_eq!(
                measure_commit_charge(risc0, total, set_up),
                measure_job_commit_limit(risc0, total)
            );
        }
    }

    /// A measured SP1 execute peak is weighed as reported; a 0 is no reading on Windows (a measure
    /// worker there reports at least a byte for a guest it ran) and weighs the most a measurement may
    /// grow by under its job's limit; elsewhere a 0 is not weighed, as before.
    #[test]
    fn a_zero_sp1_peak_weighs_the_most_a_measurement_may_take_on_windows() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let total = 64 * GIB;
        let most = sp1_measure_cap_bytes(total) + WINDOWS_MEASURE_COMMIT_SLACK_BYTES;
        assert_eq!(sp1_execute_peak_to_gate(0, true, total), Some(most));
        assert_eq!(sp1_execute_peak_to_gate(0, false, total), None);
        for windows in [true, false] {
            assert_eq!(sp1_execute_peak_to_gate(7, windows, total), Some(7));
            assert_eq!(
                sp1_execute_peak_to_gate(30 * GIB, windows, total),
                Some(30 * GIB)
            );
        }
    }

    /// An SP1 measurement is charged its guest and the measurement's layers of the check, no longer
    /// room for the deeper ones (which a deep check is charged for itself): with nothing else on the
    /// ledger, two fit a 64 GiB host (one did with 12 GiB of check room on each), three a 96 GiB
    /// one (two), and one a 32 GiB one either way (its charge is the host's admissible budget).
    #[test]
    fn sp1_measurements_fit_the_ledger_by_their_cheap_layers() {
        const GIB: u64 = 1024 * 1024 * 1024;
        for (t, now, before) in [(32u64, 1u64, 1u64), (64, 2, 1), (96, 3, 2)] {
            let total = t * GIB;
            let guest =
                sp1_measure_charge_for(sp1_measure_cap_for(total, false, None), false, true);
            let charge = |check: u64| {
                guest
                    .saturating_add(check)
                    .min(max_admissible_budget(total).max(guest))
            };
            let fit = |c: u64| (total - DEFAULT_HOST_RESERVE_BYTES) / c;
            assert_eq!(fit(charge(SP1_MEASURE_CHECK_BYTES)), now, "at {t} GiB");
            assert_eq!(fit(charge(12 * GIB)), before, "at {t} GiB, before");
        }
        // A deep check is charged its prediction and half a GiB.
        assert_eq!(sp1_deep_check_bytes(GIB), GIB + GIB / 2);
        assert_eq!(sp1_deep_check_bytes(8 * GIB), 8 * GIB + GIB / 2);
    }

    /// Windows: a measure worker's job may commit what an honest measurement holds (for SP1 the
    /// worker, its CPU prover, the guest's pages up to the cap the executor enforces and the
    /// measurement's layers of the pre-claim check, `SP1_MEASURE_CHECK_BYTES`; for risc0
    /// its measure charge, which its own guard enforces) and the slack, and no more: a bound far under
    /// the host's commit, and never below what the executor itself lets a guest have.
    #[test]
    fn a_measure_workers_job_limit_covers_an_honest_measurement_and_little_more() {
        const GIB: u64 = 1024 * 1024 * 1024;
        for t in [16u64, 32, 64, 128] {
            let total = t * GIB;
            let sp1 = measure_job_commit_limit(zkminer_prover_protocol::BACKEND_SP1, total);
            let honest = crate::sp1_metal_sizing::WORKER_BYTES
                + crate::sp1_metal_sizing::CPU_PROVER_BYTES
                + sp1_measure_cap_bytes(total)
                + SP1_MEASURE_CHECK_BYTES;
            assert_eq!(
                sp1,
                honest + WINDOWS_MEASURE_COMMIT_SLACK_BYTES,
                "at {t} GiB"
            );
            assert!(sp1 > sp1_measure_charge_bytes(total, false), "at {t} GiB");
            let risc0 = measure_job_commit_limit(zkminer_prover_protocol::BACKEND_RISC0, total);
            assert_eq!(
                risc0,
                RISC0_EXECUTE_PEAK_BYTES.min(max_admissible_budget(total))
                    + WINDOWS_MEASURE_COMMIT_SLACK_BYTES,
                "at {t} GiB"
            );
        }
        // The SP1 limit on a 64 GiB host: 40.5 GiB, a fixed figure, not the host's commit (51.5 GiB
        // while every measurement held room for the deeper layers of the check).
        assert_eq!(
            measure_job_commit_limit(zkminer_prover_protocol::BACKEND_SP1, 64 * GIB),
            sp1_measure_cap_bytes(64 * GIB) + 31 * GIB / 2 + GIB
        );
    }

    /// macOS (A-2): what idle workers and running proofs hold counts as available to the pressure
    /// check, up to the RAM there is.
    #[cfg(target_os = "macos")]
    #[test]
    fn idle_worker_memory_counts_as_available_on_a_mac() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let base = pressure_available_bytes(0, 0).unwrap();
        let with_idle = pressure_available_bytes(6 * GIB, 0).unwrap();
        let total = mem_total_bytes().unwrap();
        // Two readings of free memory: allow for it moving in between.
        let want = (base + 6 * GIB).min(total);
        assert!(with_idle.abs_diff(want) < GIB / 2, "{with_idle} vs {want}");
        assert_eq!(pressure_available_bytes(u64::MAX / 2, 0).unwrap(), total);
    }

    /// macOS (G-2): an SP1 measure worker's ceiling is what a cold measurement holds plus the slack,
    /// far under the generic RAM-less-3-GiB one, and never above it.
    #[cfg(target_os = "macos")]
    #[test]
    fn sp1_measure_worker_ceiling_is_its_charge_plus_slack() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let total = 36 * GIB;
        let ceiling = sp1_metal_measure_ceiling_bytes(total);
        let need = crate::sp1_metal_sizing::WORKER_BYTES
            + sp1_measure_charge_bytes(total, false)
            + SP1_MEASURE_CHECK_BYTES;
        assert_eq!(ceiling, need + SP1_MEASURE_CEILING_SLACK_BYTES);
        assert!(ceiling < total - DEFAULT_HOST_RESERVE_BYTES, "{ceiling}");
        // A host too small for the charge keeps the generic ceiling.
        assert_eq!(
            sp1_metal_measure_ceiling_bytes(8 * GIB),
            8 * GIB - DEFAULT_HOST_RESERVE_BYTES
        );
    }

    /// ZS13 (F1): on a Mac the cap is 4 GiB on every Mac the SP1 port runs on (24 GB and up),
    /// whatever the RAM, and never above the budget's figure on a smaller one.
    #[test]
    fn sp1_measure_cap_is_4_gib_on_every_mac() {
        const GIB: u64 = 1024 * 1024 * 1024;
        assert_eq!(SP1_METAL_MEASURE_CAP_BYTES, 4 * GIB);
        for t in [24u64, 32, 36, 48, 64, 96, 128, 192, 256, 512] {
            assert_eq!(
                sp1_measure_cap_for(t * GIB, true, None),
                4 * GIB,
                "at {t} GiB"
            );
        }
        for t in [8u64, 16, 18] {
            let total = t * GIB;
            assert_eq!(
                sp1_measure_cap_for(total, true, None),
                (4 * GIB).min(max_admissible_budget(total)),
                "at {t} GiB"
            );
        }
    }

    /// The operator's `ZKMINER_SP1_MEASURE_PEAK_BYTES` can only LOWER the cap, on a Mac (owner
    /// decision 1: never above 4 GiB) and elsewhere; zero or garbage is ignored.
    #[test]
    fn the_operator_can_only_lower_the_sp1_measure_cap() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let total = 36 * GIB;
        let two = (2 * GIB).to_string();
        let eight = (8 * GIB).to_string();
        let thirty = (30 * GIB).to_string();
        assert_eq!(sp1_measure_cap_for(total, true, Some(&two)), 2 * GIB);
        assert_eq!(sp1_measure_cap_for(total, true, Some(&eight)), 4 * GIB);
        assert_eq!(sp1_measure_cap_for(total, true, Some(" 0 ")), 4 * GIB);
        assert_eq!(sp1_measure_cap_for(total, true, Some("lots")), 4 * GIB);
        let linux = SP1_DEFAULT_MEMORY_LIMIT_BYTES.min(max_admissible_budget(total));
        assert_eq!(sp1_measure_cap_for(total, false, Some(&eight)), 8 * GIB);
        assert_eq!(sp1_measure_cap_for(total, false, Some(&thirty)), linux);
        assert_eq!(sp1_measure_cap_for(total, false, None), linux);
    }

    /// The public cap is the pure rule of THIS platform: 4 GiB at most on macOS, unchanged elsewhere.
    #[test]
    fn the_platform_cap_follows_its_own_rule() {
        const GIB: u64 = 1024 * 1024 * 1024;
        if std::env::var_os("ZKMINER_SP1_MEASURE_PEAK_BYTES").is_some() {
            return; // an operator setting would lower it; the pure rule is tested above
        }
        // `sp1_measure_cap_bytes` bounds `total` by this host's physical RAM before the rule (an RSS
        // ceiling): a host with less than `t` GiB (a 16 GiB CI runner) is taken at its own size.
        let physical = physical_total_bytes().unwrap_or(u64::MAX);
        for t in [24u64, 36, 64] {
            let total = t * GIB;
            let cap = sp1_measure_cap_bytes(total);
            if cfg!(target_os = "macos") {
                assert_eq!(cap, 4 * GIB, "at {t} GiB");
            } else {
                assert_eq!(
                    cap,
                    sp1_measure_cap_for(total.min(physical), false, None),
                    "at {t} GiB"
                );
            }
            assert_eq!(sp1_measure_charge_bytes(total, true), cap);
            let cold = sp1_measure_charge_bytes(total, false);
            if cfg!(target_os = "macos") {
                assert_eq!(cold, cap + crate::sp1_metal_sizing::CPU_PROVER_BYTES);
            } else {
                assert_eq!(cold, cap, "off macOS the charge is the cap alone");
            }
        }
    }

    /// ZS13 (F1): the charge is the cap, plus the CPU prover (7.25 GiB) on a Mac whose measure
    /// worker has not built it yet; off macOS always the cap (unchanged).
    #[test]
    fn the_sp1_measure_charge_adds_the_cpu_prover_only_on_a_cold_mac_worker() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let cpu = crate::sp1_metal_sizing::CPU_PROVER_BYTES;
        assert_eq!(cpu, 29 * GIB / 4);
        assert_eq!(sp1_measure_charge_for(4 * GIB, true, true), 4 * GIB);
        assert_eq!(sp1_measure_charge_for(4 * GIB, true, false), 4 * GIB + cpu);
        // 4 + 7.25 = 11.25 GiB cold, 4 warm (the figures the claim-sim log names).
        assert_eq!(sp1_measure_charge_for(4 * GIB, true, false), 45 * GIB / 4);
        for set_up in [true, false] {
            assert_eq!(sp1_measure_charge_for(24 * GIB, false, set_up), 24 * GIB);
        }
        assert_eq!(sp1_measure_charge_for(u64::MAX, true, false), u64::MAX);
    }

    /// ZS13b (owner option (c)): a guest's pages live in the `sp1-gpu-server` during its proof's core
    /// phase, on top of what the trace takes there, and an SP1 proof on a Mac is charged the guest
    /// on top of ZS3's table figure (`sp1_proof_guest_bytes`: the measurement, else the 4 GiB cap).
    /// So "the server group's peak with the guest is within the proof's charge" holds by
    /// construction for every guest up to the cap, measured or not, as long as the guest-free peak
    /// is within the table figure: checked here with the heaviest trace measured at 2^28
    /// (ecdsa-verify, 21.21 GiB, which left only 0.79 GiB of room under the old charge: ZS13 fix
    /// round 1) and with zkop-mix on the 24 GB tier, through the charge's own rule
    /// (`dispatcher::sp1_charge_with_guest`, never clamped since fix round 2). A 24 GB Mac admits
    /// only guests of up to 1.75 GiB (the committed term: 19.25 + guest + 3 <= 24 GiB), and so does
    /// the SP1 worker (`dispatcher::sp1_proof_charge_tests::the_dispatcher_admits_only_what_the_worker_starts`).
    /// A change in the table, the cap or the measured peaks (the SP1 fork's BASELINES / PLAN
    /// errata, SP1-ZS13.md, SP1-ZS13b.md) has to pass it again.
    ///
    /// That condition is a measured one, not a proof: the guest-free peaks below come from guests of
    /// at most about 50 MiB. A guest that really uses close to 4 GiB also writes a larger memory
    /// trace, which no run has measured; heavy traces on the 24 GB tier are not measured either
    /// (zkop-mix only); SP1-ZS13b.md's owner steps cover both. Nor does it cover the 2^27 fallback
    /// on a 36 GB Mac, whose Groth16 phase can pass 2^27's 28 GiB-budget figure whatever the guest
    /// (see [`SP1_METAL_MEASURE_CAP_BYTES`]).
    #[test]
    #[cfg(target_os = "macos")]
    fn the_mac_measure_cap_room_under_the_proof_charge() {
        use crate::sp1_metal_adapt::Level;
        use crate::sp1_metal_sizing::{Setting, GIB};
        let hundredths = |b: u64| (b as f64 / GIB as f64 * 100.0).round() as u64;
        // The server group's `phys_footprint` max over a compressed proof at 2^28 with the allocator
        // arena (the default on 32 GB+ Macs, fork E-W6b-9), rounded up to a hundredth of a GiB:
        // zkop-mix(3202) 16.05 GiB (fork PLAN E-W6b-3); ecdsa-verify 21.21 GiB ("lifetime max", ZS13
        // bench-both-1/2 and the review's bench1 on the zkminer/metal server acde45312), the
        // heaviest trace measured.
        const ZKOP_MIX_2P28_PEAK: u64 = 1605 * GIB / 100;
        const ECDSA_2P28_PEAK: u64 = 2121 * GIB / 100;
        // At a 16 GiB working set (the 24 GB tier, arena off there, E-W6b-10), zkop-mix:
        // 14.61-15.12 GiB (fork PLAN E-W6b-2, P4; measured on this M5 Max at that budget, not on a
        // 24 GB Mac). The heavy guests are not measured there.
        const ZKOP_MIX_24GB_PEAK: u64 = 1512 * GIB / 100;
        let ws36 = 30_150_672_384; // this M5 Max's recommendedMaxWorkingSetSize
        let table_2p28 =
            crate::dispatcher::sp1_metal_floor_bytes(Some(Level::Run(Setting::Pow28)), None, ws36);
        assert_eq!(table_2p28, 22 * GIB);
        let table_24gb = crate::dispatcher::sp1_metal_floor_bytes(
            Some(Level::Run(Setting::Pow27)),
            None,
            16 * GIB,
        );
        assert_eq!(table_24gb, 77 * GIB / 4);
        // The guest-free peaks are within the table figures: 0.79 GiB under at 2^28 for the
        // heaviest trace, 4.13 GiB on the 24 GB tier.
        assert_eq!(hundredths(table_2p28 - ECDSA_2P28_PEAK), 79);
        assert_eq!(hundredths(table_2p28 - ZKOP_MIX_2P28_PEAK), 595);
        assert_eq!(hundredths(table_24gb - ZKOP_MIX_24GB_PEAK), 413);
        // So any guest up to the cap fits under its charge, whichever trace it has: a measured one
        // (charged its measurement) and an unmeasured one (charged the cap, whatever it uses up to
        // it). Before ZS13b a 4 GiB guest with ecdsa-verify's trace overshot the 22.0 GiB charge
        // by 3.21 GiB, past the 3 GiB host reserve.
        let cap = SP1_METAL_MEASURE_CAP_BYTES;
        // The charge as the dispatcher computes it, from the table figure and the guest part.
        let charged = |table: u64, measured: u64| {
            crate::dispatcher::sp1_charge_with_guest(
                table,
                None,
                sp1_proof_guest_for(measured, true),
            )
            .want
        };
        // Whether a 24 GB Mac's committed term (nothing else held) can ever admit `charge`.
        let admissible_24 = |charge: u64| charge + DEFAULT_HOST_RESERVE_BYTES <= 24 * GIB;
        for (table, peak, mac_24) in [
            (table_2p28, ECDSA_2P28_PEAK, false),
            (table_2p28, ZKOP_MIX_2P28_PEAK, false),
            (table_24gb, ZKOP_MIX_24GB_PEAK, true),
        ] {
            for guest in [32 << 10, 42 << 20, GIB, 7 * GIB / 4, 3 * GIB, cap] {
                let charge = charged(table, guest);
                assert!(peak + guest <= charge, "measured guest {guest}");
                let unmeasured = charged(table, 0);
                assert!(peak + guest <= unmeasured, "unmeasured guest {guest}");
                if mac_24 {
                    // Admitted only up to 1.75 GiB of guest, and never unmeasured.
                    assert_eq!(admissible_24(charge), guest <= 7 * GIB / 4, "{guest}");
                    assert!(!admissible_24(unmeasured));
                }
            }
        }
        assert_eq!(
            hundredths(charged(table_2p28, 0) - (ECDSA_2P28_PEAK + cap)),
            79
        );
        // On a 24 GB Mac the largest admitted guest leaves 4.13 GiB above zkop-mix's peak with it.
        assert_eq!(charged(table_24gb, 7 * GIB / 4), 21 * GIB);
        assert_eq!(
            hundredths(charged(table_24gb, 7 * GIB / 4) - (ZKOP_MIX_24GB_PEAK + 7 * GIB / 4)),
            413
        );
        // And the cap a 36 GiB Mac actually uses is that figure.
        assert_eq!(sp1_measure_cap_for(36 * GIB, true, None), cap);
    }

    /// ZS13b: the guest part of an SP1 proof's charge, per platform: on a Mac the claim-time
    /// measurement, else the 4 GiB measurement cap (not lowered by the operator's measure cap,
    /// which bounds measurements only); off macOS nothing (the charge there is unchanged).
    #[test]
    fn the_sp1_proof_guest_charge_per_platform() {
        const GIB: u64 = 1024 * 1024 * 1024;
        assert_eq!(sp1_proof_guest_for(32 << 10, true), 32 << 10);
        assert_eq!(sp1_proof_guest_for(3 * GIB, true), 3 * GIB);
        assert_eq!(sp1_proof_guest_for(5 * GIB, true), 5 * GIB);
        assert_eq!(sp1_proof_guest_for(0, true), 4 * GIB);
        for measured in [0, 32 << 10, 3 * GIB, 5 * GIB] {
            assert_eq!(sp1_proof_guest_for(measured, false), 0);
        }
        // The public one is this platform's rule.
        for measured in [0, 32 << 10, 3 * GIB] {
            assert_eq!(
                sp1_proof_guest_bytes(measured),
                sp1_proof_guest_for(measured, cfg!(target_os = "macos"))
            );
        }
    }

    /// A test's RAM (`with_mem_total`) is what every RAM reading of this thread sees, available
    /// included, until its closure ends (nested: the outer size; panicking: the real one), and no
    /// other thread sees it.
    #[test]
    fn a_tests_ram_is_read_on_its_thread_only() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let real = mem_total_bytes();
        let real_physical = physical_total_bytes();
        with_mem_total(14 * GIB, || {
            assert_eq!(mem_total_bytes(), Some(14 * GIB));
            assert_eq!(physical_total_bytes(), Some(14 * GIB));
            if let Some(available) = mem_available_bytes() {
                assert!(available <= 14 * GIB, "{available}");
            }
            with_mem_total(64 * GIB, || {
                assert_eq!(mem_total_bytes(), Some(64 * GIB));
                assert_eq!(physical_total_bytes(), Some(64 * GIB));
            });
            assert_eq!(mem_total_bytes(), Some(14 * GIB));
            let other = std::thread::spawn(|| (mem_total_bytes(), physical_total_bytes()));
            assert_eq!(other.join().unwrap(), (real, real_physical));
        });
        assert_eq!(mem_total_bytes(), real);
        let unwound = std::panic::catch_unwind(|| with_mem_total(24 * GIB, || panic!("in f")));
        assert!(unwound.is_err());
        assert_eq!(mem_total_bytes(), real);
        assert_eq!(physical_total_bytes(), real_physical);
    }

    #[test]
    fn meminfo_is_parsed_in_bytes_and_by_exact_key() {
        let text = "MemTotal:       29493776 kB\nMemFree:         9000000 kB\n\
                    MemAvailable:   27184512 kB\nBuffers:          100 kB\n";
        assert_eq!(parse_meminfo_kb(text, "MemTotal"), Some(29_493_776 * 1024));
        assert_eq!(
            parse_meminfo_kb(text, "MemAvailable"),
            Some(27_184_512 * 1024)
        );
        // Exact key, not a prefix: `MemFree` must never answer a request for `MemAvailable`, and
        // `MemAvailable` must not be satisfied by `Mem`.
        assert_eq!(parse_meminfo_kb(text, "Mem"), None);
        // A kernel too old to report MemAvailable must yield None, not a wrong number.
        let old = "MemTotal:       29493776 kB\nMemFree:         9000000 kB\n";
        assert_eq!(parse_meminfo_kb(old, "MemAvailable"), None);
    }

    #[test]
    fn pressure_reads_full_not_some() {
        // `some` is any task stalled; `full` is ALL of them. Reading `some` would brake on a host
        // that is merely busy.
        let text = "some avg10=42.00 avg60=10.00 avg300=1.00 total=168325865\n\
                    full avg10=7.25 avg60=2.00 avg300=0.50 total=166823663\n";
        assert_eq!(parse_pressure_full_avg10(text), Some(7.25));
        assert_eq!(
            parse_pressure_full_avg10("some avg10=99.00 total=1\n"),
            None
        );
        assert_eq!(parse_pressure_full_avg10(""), None);
    }

    #[test]
    fn oom_kill_is_read_from_the_events_file() {
        let text = "low 0\nhigh 0\nmax 4\noom 2\noom_kill 3\noom_group_kill 0\n";
        assert_eq!(parse_oom_kill(text), Some(3));
        // `oom` and `oom_kill` are different counters; matching the wrong one under-reports.
        assert_eq!(parse_oom_kill("low 0\nhigh 0\noom 7\n"), None);
    }

    #[test]
    fn a_unit_name_survives_a_backend_key() {
        // Slot keys look like `risc0:cuda:0`, and `:` is not legal in a unit name.
        assert_eq!(sanitize_unit("risc0:cuda:0"), "risc0-cuda-0");
        assert_eq!(sanitize_unit("sp1:generic"), "sp1-generic");
    }

    #[test]
    fn the_ceiling_leaves_the_reserve_and_refuses_an_impossible_one() {
        // A reserve larger than the machine must yield None rather than a tiny or wrapped ceiling.
        // Physical memory (on Windows `mem_total_bytes` is the commit limit).
        let total = physical_total_bytes().expect("this host reports MemTotal");
        assert!(worker_memory_ceiling_bytes(total + 1).is_none());
        let c = worker_memory_ceiling_bytes(DEFAULT_HOST_RESERVE_BYTES)
            .expect("a 3 GiB reserve fits on any host that can prove");
        assert_eq!(c, total - DEFAULT_HOST_RESERVE_BYTES);
    }

    #[test]
    fn admission_accounts_for_work_already_in_flight() {
        let gib = 1024 * 1024 * 1024;
        let total = 28 * gib;
        let reserve = 3 * gib;

        // Nothing in flight, 26 GiB free: a 17 GiB proof fits on both tests.
        assert!(can_admit(17 * gib, 0, 0, 26 * gib, total, reserve));

        // One 17 GiB proof already running, so it is BOTH reserved and absent from `available`.
        // A second must be refused — this is the sum that froze the host.
        assert!(!can_admit(17 * gib, 0, 17 * gib, 9 * gib, total, reserve));

        // The double-count case. Two 6 GiB proofs in flight on a 28 GiB box: 12 GiB
        // reserved, ~13 GiB still free. A third genuinely fits and must be admitted. Adding
        // `reserved` to a figure already net of it would make this refuse, halving real concurrency
        // and quietly defeating the look-ahead the rest of the design assumes.
        assert!(can_admit(6 * gib, 0, 12 * gib, 13 * gib, total, reserve));

        // Four in flight: live headroom is gone, so refuse even though the committed total still
        // looks survivable. Either test failing is enough to refuse.
        assert!(!can_admit(6 * gib, 0, 24 * gib, gib, total, reserve));

        // And the committed test bites on its own: plenty free right now, but the outstanding
        // claims plus this one exceed the machine, so the proofs in flight would collide as they
        // grow into their peaks.
        assert!(!can_admit(6 * gib, 0, 22 * gib, 26 * gib, total, reserve));

        // Saturating, so an absurd expectation refuses rather than wrapping into a yes.
        assert!(!can_admit(u64::MAX, 0, u64::MAX, 26 * gib, total, reserve));
    }

    #[test]
    fn the_ledger_refuses_an_over_commit_and_releases_on_drop() {
        let gib = 1024 * 1024 * 1024;
        let ledger = MemoryLedger::default();
        let avail = 26 * gib;
        let reserve = 3 * gib;

        let total = 28 * gib;
        let first = ledger
            .try_reserve(17 * gib, 0, avail, total, reserve)
            .expect("the first proof fits");
        assert_eq!(ledger.reserved_bytes(), 17 * gib);

        // THE case that froze the box: the second proof also "fits" against free memory alone, and
        // must be refused because the first one's claim is already outstanding.
        assert!(
            ledger
                .try_reserve(17 * gib, 0, avail, total, reserve)
                .is_none(),
            "two 17 GiB proofs must not both be admitted on a 26 GiB host"
        );

        // A small one still fits alongside.
        let second = ledger
            .try_reserve(2 * gib, 0, avail, total, reserve)
            .expect("2 GiB fits");
        assert_eq!(ledger.reserved_bytes(), 19 * gib);
        drop(second);
        assert_eq!(ledger.reserved_bytes(), 17 * gib);

        // Dropping the first frees the whole claim, so a big proof is admissible again — the
        // property that stops a failed proof from starving every later one.
        drop(first);
        assert_eq!(ledger.reserved_bytes(), 0);
        assert!(ledger
            .try_reserve(17 * gib, 0, avail, total, reserve)
            .is_some());
    }

    #[test]
    fn concurrent_reservations_cannot_both_win() {
        // A BARRIER, so the threads genuinely collide. Without one they serialise — thread 1
        // reserves and holds before thread 8 is even spawned — and the test then passes against a
        // read-then-add ledger with no atomicity at all (verified: it did).
        //
        // Repeated, because losing a race is probabilistic: one round might not expose a
        // non-atomic implementation, twenty will.
        let gib = 1024 * 1024 * 1024;
        const THREADS: usize = 8;
        for round in 0..20 {
            let ledger = std::sync::Arc::new(MemoryLedger::default());
            let winners = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
            let mut hs = Vec::new();
            for _ in 0..THREADS {
                let l = ledger.clone();
                let w = winners.clone();
                let b = barrier.clone();
                hs.push(std::thread::spawn(move || {
                    b.wait();
                    // BIND the reservation: testing `.is_some()` in an `if` condition drops the
                    // temporary before the body, which would release every claim instantly and let
                    // all eight "win" regardless of the ledger's behaviour.
                    // Room for exactly ONE: 10 GiB each, 1 GiB OS reserve, 20 GiB total. The first
                    // leaves 10+10+1 = 21 > 20 committed for any second, so the committed-total test
                    // is what binds. `available` is a fixed fixture figure here — the live-headroom
                    // test is covered by `admission_accounts_for_work_already_in_flight`.
                    let held = l.try_reserve(10 * gib, 0, 13 * gib, 20 * gib, gib);
                    if held.is_some() {
                        w.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                        // Hold it long enough that the others must contend, not reuse a freed slot.
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    drop(held);
                }));
            }
            for h in hs {
                h.join().unwrap();
            }
            assert_eq!(
                winners.load(std::sync::atomic::Ordering::Acquire),
                1,
                "round {round}: exactly one reservation may win when there is room for one. More \
                 than one means the check and the add are not a single atomic step, which is the \
                 over-commit this ledger exists to prevent."
            );
            assert_eq!(ledger.reserved_bytes(), 0, "round {round}: a claim leaked");
        }
    }

    #[test]
    fn pressure_brakes_on_stall_before_memory_runs_out() {
        let gib = 1024 * 1024 * 1024;
        let total = 28 * gib;
        // Quiet and roomy.
        assert_eq!(
            classify_pressure(Some(0.0), 26 * gib, total),
            PressureState::Ok
        );
        // Stalling, but memory still looks fine — PSI is why this is caught at all, because a
        // free-memory threshold would see nothing wrong here.
        assert_eq!(
            classify_pressure(Some(12.0), 26 * gib, total),
            PressureState::Brake
        );
        assert_eq!(
            classify_pressure(Some(45.0), 26 * gib, total),
            PressureState::Critical
        );
        // No PSI on this kernel: absence of a reading must not read as absence of pressure, so the
        // free-memory floor still brakes.
        assert_eq!(classify_pressure(None, 26 * gib, total), PressureState::Ok);
        // The floor now sits ABOVE the admission reserve, so the brake fires while the gate would
        // still admit — which is the point of a brake. 4 GiB free on a 28 GiB box: floor is 4.5 GiB.
        assert_eq!(
            classify_pressure(None, 4 * gib, total),
            PressureState::Brake
        );
        // And at or below the reserve itself the host is past braking: admission refuses everything
        // there anyway, so calling it Brake understated it.
        assert_eq!(
            classify_pressure(None, 2 * gib, total),
            PressureState::Critical
        );
        assert_eq!(
            classify_pressure(None, 512 * 1024 * 1024, total),
            PressureState::Critical
        );
        // What the free-memory arm is and is NOT. It cannot "fire before the gate refuses": the gate
        // refuses at `peak + reserve > available`, which for a 6 GiB risc0 proof means below 9 GiB
        // free — far above any sane floor. So on a PSI-capable kernel the gate always speaks first,
        // and this arm exists for the two cases the gate cannot cover: a kernel with no PSI at all,
        // and a host so short that even admission's own reserve is gone.
        let brake_floor = (total / 10).max(DEFAULT_HOST_RESERVE_BYTES * 3 / 2);
        assert!(
            !can_admit(
                unmeasured_peak_for("risc0"),
                0,
                0,
                brake_floor,
                total,
                DEFAULT_HOST_RESERVE_BYTES
            ),
            "the gate is expected to have refused long before the free-memory arm trips; if this \
             ever passes, the arm has become the primary signal and its thresholds need rethinking"
        );
        // PSI quiet but memory nearly gone: do not report Ok anyway. Nothing has stalled yet only
        // because nothing has tried to allocate; the next proof is what would. At 2 GiB — under
        // admission's own 3 GiB reserve — that is Critical, not merely Brake.
        assert_eq!(
            classify_pressure(Some(0.0), 2 * gib, total),
            PressureState::Critical
        );
        assert_eq!(
            classify_pressure(Some(0.0), 4 * gib, total),
            PressureState::Brake
        );
    }

    #[test]
    fn the_pressure_floor_scales_with_the_machine() {
        let gib = 1024 * 1024 * 1024;
        // On a big host the floor is PROPORTIONAL: 51.2 GiB on a 512 GiB box. So 60 GiB free is
        // fine, 30 GiB brakes, and 10 GiB — 2% of the machine — is already a sacrifice, even
        // though in absolute terms it would be comfortable on a small host.
        assert_eq!(
            classify_pressure(Some(0.0), 60 * gib, 512 * gib),
            PressureState::Ok
        );
        assert_eq!(
            classify_pressure(Some(0.0), 30 * gib, 512 * gib),
            PressureState::Brake
        );
        assert_eq!(
            classify_pressure(Some(0.0), 10 * gib, 512 * gib),
            PressureState::Critical
        );
        // On a small host the absolute minimum applies rather than a derisory 10%.
        assert_eq!(
            classify_pressure(Some(0.0), 8 * gib, 8 * gib),
            PressureState::Ok
        );
    }

    #[test]
    fn status_and_group_parsing_match_the_real_formats() {
        let status = "Name:\tpython3\nVmPeak:\t  400000 kB\nVmHWM:\t  307200 kB\n\
                      VmRSS:\t  307200 kB\n";
        assert_eq!(parse_status_kb(status, "VmHWM"), Some(307_200 * 1024));
        // Exact key: VmRSS must not answer a request for VmHWM, nor VmPeak (virtual, meaningless
        // for a CUDA process).
        assert_eq!(parse_status_kb(status, "VmHWMX"), None);
        assert_eq!(parse_status_kb("Name:\tx\n", "VmHWM"), None);
        // pgid is field 5, read past a comm that may contain spaces and parens.
        assert_eq!(
            group_of_stat("101 (sp1 gpu (server)) S 100 4242 4242 0 -1\n"),
            Some(4242)
        );
        assert_eq!(group_of_stat("garbage"), None);
    }

    /// The live signals must actually be present here, because every layer above depends on them.
    #[test]
    fn this_host_reports_the_signals_we_depend_on() {
        let total = mem_total_bytes().expect("MemTotal");
        let avail = mem_available_bytes().expect("MemAvailable");
        assert!(total > 1 << 30, "implausible MemTotal: {total}");
        assert!(
            avail <= total,
            "MemAvailable {avail} exceeds MemTotal {total}"
        );
        // PSI and the cgroup counter are optional by design; assert only that reading them does not
        // panic and that, when present, the values are sane.
        if let Some(p) = memory_stall_percent() {
            assert!((0.0..=100.0).contains(&p), "implausible PSI: {p}");
        }
        if let Some(k) = oom_kill_count() {
            // Cumulative counter; it can legitimately be any value including 0.
            assert!(k < u64::MAX);
        }
    }
}

/// Volunteer the CURRENT process as the kernel's first OOM victim.
///
/// `+800` of the `-1000..=1000` range, added to the heuristic score, makes a prover the first
/// choice essentially always. Raising is unprivileged; only lowering needs `CAP_SYS_RESOURCE`.
/// The value is INHERITED across `fork` and preserved across `exec`, which is the property that
/// really matters here: the SP1 SDK forks `sp1-gpu-server` itself, so we cannot set it on that
/// process directly, and inheritance is the only way it gets covered.
///
/// # Safety and placement
///
/// Written with raw syscalls, and deliberately so: this is called from a `pre_exec` closure,
/// between `fork` and `exec`, where only async-signal-safe calls are legal. `std::fs` allocates;
/// `open`/`write`/`close` do not. Nothing here allocates, locks, or panics.
///
/// Failure is ignored on purpose. A container with a read-only `/proc/self` must not be a reason
/// to refuse to prove — the host simply loses this one layer of the defence.
///
/// Lives here, rather than inline in `worker::spawn_on_this_thread`, so the test that checks the
/// value actually reaches the kernel exercises THIS code instead of a copy of it.
#[cfg(unix)]
#[cfg(target_os = "linux")]
pub(crate) fn volunteer_as_oom_victim() {
    const PATH: &[u8] = b"/proc/self/oom_score_adj\0";
    const VALUE: &[u8] = b"800\n";
    // SAFETY: `PATH` is a NUL-terminated literal; `write` is given a valid pointer and its own
    // length; the fd is closed on every path where it was opened. All three are
    // async-signal-safe, which is the requirement for running between fork and exec.
    unsafe {
        let fd = libc::open(PATH.as_ptr() as *const libc::c_char, libc::O_WRONLY);
        if fd >= 0 {
            let _ = libc::write(fd, VALUE.as_ptr() as *const libc::c_void, VALUE.len());
            libc::close(fd);
        }
    }
}

/// The macOS figures the host-memory ledger runs on (`sysctl`, since there is no `/proc`).
#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    /// M6: a worker's memory is readable on macOS (it was `None`, so admission charged a Mac
    /// worker's resident memory as 0 and benchmarks never recorded a host peak). A child that leads
    /// its own group and touches 256 MiB must show at least that, now and at peak.
    #[test]
    fn a_workers_footprint_is_read_from_its_process_group() {
        use std::os::unix::process::CommandExt;
        // Python-free: `dd` into a shell variable would not stay resident; `perl` holds it.
        let mut child = std::process::Command::new("/usr/bin/perl")
            .args(["-e", "my $x = 'a' x (256*1024*1024); sleep 30;"])
            .process_group(0)
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn perl");
        let pid = child.id();
        let mut seen = None;
        for _ in 0..200 {
            seen = super::anon_memory_of_pid(pid, None).filter(|&b| b >= 256 << 20);
            if seen.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let peak = super::process_group_peak_bytes(std::path::Path::new("/proc"), pid as i32);
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            seen.is_some(),
            "footprint of a 256 MiB child: {:?}",
            super::anon_memory_of_pid(pid, None)
        );
        assert!(peak.is_some_and(|p| p >= 256 << 20), "{peak:?}");
        // Not a group leader (our own pid leads no group of its own here): no answer.
        assert_eq!(
            super::anon_memory_of_pid(std::process::id(), None).is_some(),
            super::proc_identity(std::process::id())
                .is_some_and(|i| i.pgid == std::process::id() as i32)
        );
    }

    use super::*;

    #[test]
    fn sysctl_reads_integers_and_strings() {
        let total = sysctl_u64("hw.memsize").expect("hw.memsize");
        assert!(total > 1 << 30, "implausible hw.memsize: {total}");
        let page = sysctl_u64("vm.pagesize").expect("vm.pagesize");
        assert!(page.is_power_of_two() && page >= 4096, "{page}");
        // A 32-bit sysctl (`unsigned int` in the kernel) reads as well as the 64-bit `hw.memsize`.
        let free = sysctl_u64("vm.page_free_count").expect("vm.page_free_count");
        assert!(free.saturating_mul(page) <= total);
        assert!(sysctl_string("machdep.cpu.brand_string").is_some_and(|b| !b.is_empty()));
        assert_eq!(sysctl_u64("no.such.sysctl"), None);
        assert_eq!(sysctl_string("no.such.sysctl"), None);
    }

    #[test]
    fn memory_is_known_and_the_ledger_is_active() {
        let total = mem_total_bytes().expect("hw.memsize");
        assert_eq!(Some(total), sysctl_u64("hw.memsize"));
        let avail = mem_available_bytes().expect("available estimate");
        assert!(avail > 0 && avail <= total, "{avail} of {total}");
        // The per-worker ceiling follows from a known total, as on Linux.
        assert_eq!(
            worker_memory_ceiling_bytes(DEFAULT_HOST_RESERVE_BYTES),
            Some(total - DEFAULT_HOST_RESERVE_BYTES)
        );
        // With both figures known, the ledger admits a small proof and refuses one larger than the
        // machine, instead of failing open on an unreadable host.
        let ledger = MemoryLedger::default();
        assert!(ledger
            .try_reserve(1 << 20, 0, avail, total, DEFAULT_HOST_RESERVE_BYTES)
            .is_some());
        let ledger = MemoryLedger::default();
        assert!(ledger
            .try_reserve(total, 0, avail, total, DEFAULT_HOST_RESERVE_BYTES)
            .is_none());
    }
}

/// Does the protection actually reach the kernel? These spawn real processes and read `/proc`.
#[cfg(all(test, unix))]
mod live_tests {
    use super::*;

    /// A worker must volunteer as the OOM victim, and its CHILDREN must inherit that — the latter is
    /// the point, because `sp1-gpu-server` is forked by the SDK where we cannot reach it.
    #[test]
    // Linux only: `oom_score_adj` and `/proc/self` do not exist on macOS, whose memory killer
    // (jetsam) has no per-process knob an unprivileged parent can raise (M6).
    #[cfg(target_os = "linux")]
    fn oom_score_adj_is_raised_and_inherited() {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            // Print our own, then a CHILD's, so inheritance is observable.
            .arg("cat /proc/self/oom_score_adj; sh -c 'cat /proc/self/oom_score_adj'")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // The PRODUCTION call, not a copy of it. Re-implementing the `pre_exec` body here would let
        // deleting the real one leave the test green.
        unsafe {
            cmd.pre_exec(|| {
                volunteer_as_oom_victim();
                Ok(())
            });
        }
        let out = cmd.output().expect("spawn /bin/sh");
        let text = String::from_utf8_lossy(&out.stdout);
        let vals: Vec<&str> = text.split_whitespace().collect();
        assert_eq!(
            vals.len(),
            2,
            "expected the worker's value and its child's, got {text:?}"
        );
        assert_eq!(
            vals[0], "800",
            "the worker did not raise its own oom_score_adj"
        );
        assert_eq!(
            vals[1], "800",
            "a forked child did not INHERIT it — that inheritance is the only way the SDK's \
             sp1-gpu-server gets covered"
        );
    }

    /// The pid guard every group kill passes through. Verified against real processes, because
    /// the whole point is that `/proc` agrees with us about who owns a number.
    #[test]
    fn only_our_own_group_leading_children_may_be_signalled() {
        use std::process::{Command, Stdio};

        // Our own pid: we are a child of the test harness, not of ourselves.
        assert!(
            !pid_is_our_worker(std::process::id(), None),
            "this process is not its own child"
        );
        // pid 1 is nobody's child here.
        assert!(!pid_is_our_worker(1, None));
        assert!(
            !pid_is_our_worker(0, None),
            "0 means no worker, and kill(0) is us"
        );

        // A child that does NOT lead its own group: our child, but signalling its group would
        // signal OURS. `may_signal_group` catches that case by pgid; this must too.
        let mut plain = Command::new("/bin/sh")
            .arg("-c")
            .arg("sleep 10")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        assert!(
            !pid_is_our_worker(plain.id(), None),
            "a child that shares our process group must not be group-signalled"
        );
        let _ = plain.kill();
        let _ = plain.wait();

        // A child that leads its own group, exactly as `pre_exec`'s `setpgid(0, 0)` arranges.
        use std::os::unix::process::CommandExt;
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("sleep 10")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut leader = cmd.spawn().expect("spawn group leader");
        let leader_pid = leader.id();
        let start = pid_starttime(leader_pid).expect("live child has a start time");
        assert!(
            pid_is_our_worker(leader_pid, Some(start)),
            "our own group-leading child IS signallable"
        );

        // The START TIME is what makes the pid an identity. Parent-and-group alone cannot tell this
        // worker from the NEXT worker this same process forks into the same recycled number — which
        // would satisfy both conditions and send SIGKILL to a healthy, mid-proof worker's group.
        assert!(
            !pid_is_our_worker(leader_pid, Some(start.wrapping_add(1))),
            "a different start time means a different process, whatever the pid says"
        );

        // And after the reap the number must stop being signallable — the whole hazard.
        let _ = leader.kill();
        let _ = leader.wait();
        assert!(
            !pid_is_our_worker(leader_pid, Some(start)),
            "a reaped pid must never be group-signalled: the kernel may have reused it"
        );
    }

    /// The call above proves the MECHANISM works. It cannot prove the mechanism is still WIRED IN,
    /// because it builds its own `Command` — delete the call from `worker::spawn_on_this_thread`
    /// and that test stays green.
    ///
    /// Reaching the real path means spawning a real worker binary that completes a handshake,
    /// which is not available in a unit test. So this checks the wiring the only other way
    /// available: in the source. A source assertion is a blunt instrument and normally the wrong
    /// one, but the alternative here is no coverage at all of the single line that stands between
    /// an OOM storm and the host's own processes, and that line is deletable in one keystroke.
    #[test]
    fn the_spawn_path_still_volunteers_the_worker() {
        let src = include_str!("worker.rs");
        let pre_exec = src
            .split_once("cmd.pre_exec(")
            .expect("worker spawn no longer installs a pre_exec hook")
            .1;
        assert!(
            pre_exec.contains("volunteer_as_oom_victim()"),
            "the worker spawn path no longer raises oom_score_adj. If this moved deliberately, \
             move this assertion with it — do not delete it: without that call the kernel picks \
             its OOM victim by size, and on this workload the biggest process is as likely to be \
             the user's desktop as the prover."
        );
    }

    /// The cap must land on the pid we already own, leaving its identity alone. If this ever starts
    /// reporting a different pid, every pid-keyed path in `worker.rs` is compromised.
    #[test]
    // Linux only: the cap is a systemd transient scope's `MemoryMax`; macOS has neither systemd nor
    // cgroups (`cap_process_memory` is a no-op there, see M6 note) (M6).
    #[cfg(target_os = "linux")]
    fn capping_preserves_pid_identity_and_applies_a_real_limit() {
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("sleep 120")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn");
        let pid = child.id();

        let applied = cap_process_memory(pid, "livetest:cuda:0", 2 * 1024 * 1024 * 1024);

        // The pid must not have changed, and it must still be OUR child.
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        assert!(
            !stat.is_empty(),
            "pid {pid} vanished — identity was not preserved"
        );
        let ppid: i32 = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
            .unwrap_or(-1);
        assert_eq!(
            ppid,
            std::process::id() as i32,
            "the capped process must still be a direct child of ours"
        );

        match applied {
            Ok(unit) => {
                // WAIT for it. `StartTransientUnit` returns a job, so the move is asynchronous —
                // reading the cgroup immediately is a race, and losing that race makes the read
                // fail intermittently. This is the same window the production code documents, and
                // is why `oom_score_adj` is the layer that has no window. A busy user manager takes
                // its time: with the whole suite starting scopes, it started this one 29 s after
                // the request (val-cpu-c2, 2026-11-25), so the wait is a minute (and the child
                // sleeps longer than that).
                let deadline = std::time::Instant::now() + Duration::from_secs(60);
                let mut max = String::new();
                let mut swap = String::new();
                let mut rel = String::new();
                while std::time::Instant::now() < deadline {
                    let cg =
                        std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
                    rel = cg
                        .lines()
                        .next()
                        .and_then(|l| l.rsplit_once("::").map(|(_, p)| p.to_string()))
                        .unwrap_or_default();
                    max = std::fs::read_to_string(format!("/sys/fs/cgroup{rel}/memory.max"))
                        .unwrap_or_default();
                    swap = std::fs::read_to_string(format!("/sys/fs/cgroup{rel}/memory.swap.max"))
                        .unwrap_or_default();
                    if max.trim() == "2147483648" {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                assert_eq!(
                    max.trim(),
                    "2147483648",
                    "memory.max never took effect for unit {unit} (pid {pid} in cgroup {rel:?}, \
                     read {max:?})"
                );
                assert_eq!(
                    swap.trim(),
                    "0",
                    "swap must be disabled: swap turns a kill into a stall, and a stalling host is \
                     the failure this is preventing (unit {unit}, cgroup {rel:?})"
                );
            }
            Err(why) => {
                // No systemd user bus (CI, a container, a non-systemd init) is a supported state:
                // the cap is best effort and `oom_score_adj` still protects the host.
                eprintln!("cap unavailable here, which is allowed: {why}");
            }
        }

        let _ = child.kill();
        let _ = child.wait();
    }
}

/// Windows' identity check and terminate, against a real process.
#[cfg(all(test, windows))]
mod windows_pid_tests {
    use super::*;

    #[test]
    fn terminates_only_the_process_its_creation_time_names() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn ping");
        let pid = child.id();
        let start = pid_starttime(pid).expect("a live child has a creation time");

        assert!(!pid_is_our_worker(0, Some(start)), "pid 0 is never ours");
        assert!(
            !pid_is_our_worker(pid, None),
            "no creation time, no identity"
        );
        assert!(pid_is_our_worker(pid, Some(start)));

        // A different creation time is a different process: refused, and left running.
        assert!(!terminate_if_our_worker(pid, Some(start.wrapping_add(1))));
        assert!(child.try_wait().unwrap().is_none(), "still running");
        assert!(!terminate_if_our_worker(pid, None));

        assert!(terminate_if_our_worker(pid, Some(start)));
        child.wait().expect("terminated child is reaped");
    }

    /// A child's parent is us, and a pid that does not exist has none.
    #[test]
    fn a_child_names_its_parent() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn ping");
        assert_eq!(parent_pid(child.id()), Some(std::process::id()));
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(parent_pid(u32::MAX - 3), None);
    }
}

/// The measurement is optimistic by construction, so turning it into a budget is where the
/// freeze-or-not decision really lives.
#[cfg(test)]
mod budget_tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    /// The Linux blind default for `backend`, which the 28 GiB box these tests describe charges;
    /// on Windows the figures are commit, and larger.
    fn linux_default(backend: &str) -> u64 {
        if cfg!(windows) {
            match backend {
                "risc0" => 6 * GIB,
                _ => 18 * GIB,
            }
        } else {
            unmeasured_peak_for(backend)
        }
    }

    /// A raw measurement must never be used as the budget: it comes from a composite receipt at the
    /// default segment size, while production runs a Groth16 wrap at the resolved po2, and this
    /// project's own model has memory doubling per po2 step.
    ///
    /// Linux figures: on Windows the blind defaults (commit) are above these readings doubled, so
    /// the floor answers (`windows_commit_tests`).
    #[cfg(not(windows))]
    #[test]
    fn a_measurement_is_scaled_before_it_is_trusted() {
        let big = 512 * GIB; // a host large enough that the clamp is not what we are testing
        assert_eq!(budget_from_measurement(4 * GIB, "risc0", big), 8 * GIB);
        assert_eq!(budget_from_measurement(9 * GIB, "sp1", big), 18 * GIB);
        // The scenario this prevents: a 2 GiB reading on a 28 GiB box. Unscaled it licenses ~11
        // concurrent proofs; four was enough to require a power cycle.
        let unscaled_concurrency = (28 * GIB - 3 * GIB) / (2 * GIB);
        let scaled_concurrency =
            (28 * GIB - 3 * GIB) / budget_from_measurement(2 * GIB, "risc0", big);
        assert!(
            scaled_concurrency * 2 <= unscaled_concurrency,
            "scaling must materially reduce admitted concurrency: {scaled_concurrency} vs \
             {unscaled_concurrency}"
        );
    }

    /// SP1's host memory follows its shard tier, which its benchmark runs at, so its measurement is
    /// scaled by a quarter, not doubled: the 7900 XTX's 37.7 GiB charges 47 GiB, not 75, and three SP1
    /// proofs (30-31 GiB each, measured) fit on a 158 GiB host as the ledger sees them.
    #[test]
    fn an_sp1_measurement_is_scaled_by_its_own_factor() {
        let big = 512 * GIB;
        let xtx = 37_700 * 1024 * 1024;
        assert_eq!(budget_from_measurement(xtx, "sp1", big), xtx * 5 / 4);
        assert_eq!(budget_from_measurement(xtx, "risc0", big), xtx * 2);
        // Still never below knowing nothing.
        assert_eq!(
            budget_from_measurement(12 * GIB, "sp1", big),
            unmeasured_peak_for("sp1")
        );
        let host = 158 * GIB;
        let budget = budget_from_measurement(xtx, "sp1", host);
        assert!(
            can_admit(
                budget,
                0,
                2 * budget,
                60 * GIB,
                host,
                DEFAULT_HOST_RESERVE_BYTES
            ),
            "a third SP1 proof beside two in flight on a 158 GiB host"
        );
    }

    /// An ACCURATE benchmark must not disable the backend. Unclamped, `measured * 2` above
    /// `total - reserve` would make `can_admit`'s committed condition unsatisfiable at any level of
    /// free memory — so measuring this box's real 16.4 GiB SP1 peak would retire SP1 permanently,
    /// silently, with no recovery but deleting the cache. One proof at a time is the truth about such
    /// a host.
    #[test]
    fn an_honest_measurement_cannot_brick_a_backend() {
        let total = 28 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        // The real observed SP1 figure: 17.6 GB ~= 16.4 GiB. 2x is 32.8 GiB, past the machine.
        let measured = 17_600 * 1024 * 1024;
        let budget = budget_from_measurement(measured, "sp1", total);
        assert!(
            budget <= max_admissible_budget(total),
            "a budget above {} can never be admitted: {budget}",
            max_admissible_budget(total)
        );
        // An idle host on this hardware reports ~92% of MemTotal as available. The clamped budget
        // must be admissible THERE, not merely against `total` — a bound that only satisfies the
        // committed condition is the same permanent refusal wearing a different hat.
        let idle_available = total / 100 * 92;
        assert!(
            can_admit(budget, 0, 0, idle_available, total, reserve),
            "the clamped budget must admit ONE proof on a realistically idle host: budget {budget}, \
             available {idle_available}"
        );
        // And it must still refuse a second.
        assert!(
            !can_admit(budget, 0, budget, idle_available, total, reserve),
            "one at a time, not two"
        );
    }

    /// Measuring must never buy MORE concurrency than knowing nothing would.
    ///
    /// Returning `measured * FACTOR` outright would let a 3 GiB SP1 reading — plausible, given
    /// that the benchmark proves a composite receipt at the default segment size — yield a 6 GiB
    /// budget against an 18 GiB blind default, and license three concurrent proofs of a workload
    /// observed at 17.6 GB each. It would also be non-monotonic across the trust floor: 1.9 GiB
    /// charging 18 GiB while 2.0 GiB charges 4 GiB.
    #[test]
    fn a_cheap_measurement_cannot_undercut_the_blind_default() {
        let big = 512 * GIB;
        assert_eq!(
            budget_from_measurement(3 * GIB, "sp1", big),
            unmeasured_peak_for("sp1"),
            "a 3 GiB SP1 reading must not license three concurrent 17.6 GB proofs"
        );
        // Monotonicity across the trust floor, in both directions.
        let just_below = budget_from_measurement(MIN_TRUSTED_PEAK_BYTES - 1, "sp1", big);
        let just_above = budget_from_measurement(MIN_TRUSTED_PEAK_BYTES, "sp1", big);
        assert!(
            just_above >= just_below,
            "a larger measurement must not produce a smaller charge: {just_below} -> {just_above}"
        );
    }

    /// An implausibly small reading is not a cheap proof, it is a failed measurement — most likely
    /// the composite path at a small segment size, or the window before the cgroup cap applied,
    /// whose charges stay with the miner's cgroup and never reach the worker's counter.
    #[test]
    fn an_implausible_measurement_is_rejected_not_scaled() {
        assert_eq!(
            budget_from_measurement(100 * 1024 * 1024, "risc0", 512 * GIB),
            unmeasured_peak_for("risc0"),
            "a 100 MiB 'GPU proof' is a failed measurement"
        );
        assert_eq!(
            budget_from_measurement(0, "sp1", 512 * GIB),
            unmeasured_peak_for("sp1"),
            "zero is not free, it is unmeasured"
        );
    }

    /// One blunt default for every backend is its own outage: charging risc0 the SP1 figure needs
    /// ~21 GiB free before anything is admitted, so a host with idle workers mines nothing and says
    /// only "cannot fit it right now".
    /// The Linux figures (resident memory); Windows charges commit, with its own defaults
    /// (`windows_commit_tests`).
    #[cfg(not(windows))]
    #[test]
    fn unmeasured_defaults_are_per_backend_and_let_this_box_work() {
        let total = 28 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        // SP1's default has to be big enough to REFUSE the configuration that actually killed
        // this box: ~17.6 GB resident with the rest of the system wanting its share. Asserting
        // the constant's value would just restate the constant, so assert the behaviour — a box
        // with 19 GiB free must not admit an unmeasured SP1 proof, because that is the case that
        // OOMed.
        assert!(
            !can_admit(unmeasured_peak_for("sp1"), 0, 0, 19 * GIB, total, reserve),
            "the unmeasured SP1 default is small enough to admit the proof that OOM-killed this \
             host at ~17.6 GB resident"
        );
        // risc0's must leave room for two on this box, or an unbenchmarked 2-GPU host idles.
        let risc0 = unmeasured_peak_for("risc0");
        assert!(
            can_admit(risc0, 0, risc0, total - 2 * risc0, total, reserve),
            "two unmeasured risc0 proofs must fit on a 28 GiB box, else an unbenchmarked host \
             never mines"
        );
        // And SP1 must still be admissible alone, or the backend is dead on this hardware.
        assert!(can_admit(
            unmeasured_peak_for("sp1"),
            0,
            0,
            25 * GIB,
            total,
            reserve
        ));
    }

    /// Why `resident` is an argument at all: a worker that keeps its allocations between
    /// proofs must not be charged for them twice.
    ///
    /// The SP1 worker caches `CudaProver` and its proving keys on purpose, so after proof #1
    /// `sp1-gpu-server` sits resident at its full working set. `MemAvailable` is down by that much
    /// ALREADY. Charging proof #2 the whole 18 GiB again would refuse it — and every risc0 proof too
    /// — on a host that genuinely had room, with the ledger reading 0 and every layer reporting
    /// healthy. A permanent earnings outage dressed as safety.
    #[test]
    fn a_resident_worker_is_not_charged_for_its_memory_twice() {
        let total = 28 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        let sp1 = linux_default("sp1");
        // Proof #1 on an idle box: admitted.
        assert!(can_admit(sp1, 0, 0, 25 * GIB, total, reserve));
        // sp1-gpu-server is now resident at ~17.6 GiB, so MemAvailable has fallen to ~7.4 GiB and
        // the reservation for proof #1 has been released.
        let resident = 17_600 * 1024 * 1024;
        let available = 25 * GIB - resident;
        // Without `resident` this is `18 + 3 <= 7.4` — refused forever.
        assert!(
            can_admit(sp1, resident, 0, available, total, reserve),
            "proof #2 on the same slot must be admitted: the pages it needs are already held"
        );
        // A risc0 proof on a DIFFERENT slot is still refused here, and correctly so: 7.4 GiB of
        // real headroom minus the 3 GiB host reserve leaves 4.4 GiB, and the proof wants 6. That
        // refusal is the gate working, not collateral damage — the bug was only ever the slot whose
        // own worker already holds the pages.
        let risc0 = linux_default("risc0");
        assert!(!can_admit(risc0, 0, 0, available, total, reserve));
        // Give it genuine room and it is admitted, which is what distinguishes the two cases.
        assert!(can_admit(risc0, 0, 0, 10 * GIB, total, reserve));
        // But `resident` must NOT buy a second concurrent SP1 proof: the committed condition is
        // tested on the ABSOLUTE peak, so two 18 GiB proofs still do not fit in 28 GiB.
        assert!(
            !can_admit(sp1, resident, sp1, available, total, reserve),
            "netting out `resident` must not wave through two concurrent SP1 proofs"
        );
    }

    /// The refusal above is right as far as `can_admit` goes, and it was permanent: nothing gave the
    /// idle SP1 worker's pages back. `plan_host_room` names the worker whose recycle makes it fit.
    #[test]
    fn an_idle_worker_of_another_backend_is_recycled_to_make_room() {
        let total = 28 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        let risc0 = linux_default("risc0");
        // An idle sp1-gpu-server has been observed holding 23.3 GB.
        let sp1_idle = 23_300_000_000;
        let available = total - sp1_idle - GIB;
        assert!(!can_admit(risc0, 0, 0, available, total, reserve));
        let idle = vec![("sp1:cuda:0".to_string(), sp1_idle)];
        assert_eq!(
            plan_host_room(risc0, 0, 0, available, total, reserve, &idle, GIB),
            Some(vec!["sp1:cuda:0".to_string()])
        );
        // Room already there: nothing is recycled.
        assert_eq!(
            plan_host_room(risc0, 0, 0, 20 * GIB, total, reserve, &idle, GIB),
            Some(Vec::new())
        );
    }

    #[test]
    fn as_few_warm_workers_as_possible_are_recycled() {
        let total = 28 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        let idle = vec![
            ("risc0:cuda:1".to_string(), 2 * GIB),
            ("sp1:cuda:0".to_string(), 20 * GIB),
            ("openvm:generic".to_string(), 3 * GIB),
        ];
        // 5 GiB short: the 20 GiB worker alone covers it, so it alone goes.
        assert_eq!(
            plan_host_room(6 * GIB, 0, 0, 4 * GIB, total, reserve, &idle, GIB),
            Some(vec!["sp1:cuda:0".to_string()])
        );
        // A holding below the floor is never chosen, even when it would be enough.
        let small = vec![("risc0:cuda:1".to_string(), 512 * 1024 * 1024)];
        assert_eq!(
            plan_host_room(
                6 * GIB,
                0,
                0,
                8 * GIB + 700 * 1024 * 1024,
                total,
                reserve,
                &small,
                GIB
            ),
            None
        );
    }

    /// No warm worker is destroyed for a proof that would be refused anyway.
    #[test]
    fn nothing_is_recycled_when_it_cannot_make_room() {
        let total = 28 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        let idle = vec![("sp1:cuda:0".to_string(), 4 * GIB)];
        // Live headroom: even with the 4 GiB back, 1 + 4 < 6 + 3.
        assert_eq!(
            plan_host_room(6 * GIB, 0, 0, GIB, total, reserve, &idle, GIB),
            None
        );
        // Commitments: 20 GiB already reserved by proofs in flight, plus 6, plus the 3 GiB reserve,
        // exceeds 28 GiB however much is free, so recycling cannot help.
        let big = vec![("sp1:cuda:0".to_string(), 23 * GIB)];
        assert_eq!(
            plan_host_room(6 * GIB, 0, 20 * GIB, 2 * GIB, total, reserve, &big, GIB),
            None
        );
    }

    // ---- plan_measure_preemption (residual A) ----

    /// The canonical marginal-box case: a 12 GiB SP1 MEASURE is in flight and an 18 GiB claimed
    /// PROVE cannot fit (12 + 18 + 3 > 28). Preempting the one measurement returns its 12 GiB charge
    /// to `reserved` AND its pages to `available`, and the prove fits — so the plan is exactly that
    /// one measurement.
    #[test]
    fn a_claimed_prove_preempts_the_measure_that_blocks_it() {
        let total = 28 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        // 12 GiB measure reserved; ~10 GiB available (the measure + OS hold the rest). The prove is
        // refused now (fits_committed 12 + 18 + 3 = 33 > 28), and freeing the measure's 12 GiB raises
        // reserved to 0 and available to 22, so 18 + 3 = 21 <= 22 and 18 + 3 <= 28 — it fits.
        let measures = vec![("sp1:measure:0".to_string(), 12 * GIB)];
        assert_eq!(
            plan_measure_preemption(18 * GIB, 0, 12 * GIB, 10 * GIB, total, reserve, &measures),
            Some(vec!["sp1:measure:0".to_string()]),
            "preempting the 12 GiB measure must let the 18 GiB prove fit"
        );
    }

    /// Already fits (room appeared since the caller's refusal): kill nothing.
    #[test]
    fn plan_measure_preemption_kills_nothing_when_it_already_fits() {
        let total = 28 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        let measures = vec![("sp1:measure:0".to_string(), 12 * GIB)];
        assert_eq!(
            plan_measure_preemption(6 * GIB, 0, 12 * GIB, 16 * GIB, total, reserve, &measures),
            Some(Vec::new()),
            "6 + 12 + 3 <= 28 and 6 <= 16 free: it fits, so preempt nothing"
        );
    }

    /// The blocker is another bonded PROOF, not a measurement: even preempting every measurement
    /// leaves `reserved` too high. `None` — the caller must never preempt a bonded proof.
    #[test]
    fn plan_measure_preemption_refuses_when_a_bonded_proof_is_the_blocker() {
        let total = 28 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        // 20 GiB held by an in-flight PROOF (not in `measures`) + a 2 GiB measure. Freeing the 2 GiB
        // measure still leaves 20 + 18 + 3 > 28.
        let measures = vec![("sp1:measure:0".to_string(), 2 * GIB)];
        assert_eq!(
            plan_measure_preemption(18 * GIB, 0, 22 * GIB, 2 * GIB, total, reserve, &measures),
            None,
            "a bonded proof holding the RAM must not be preempted — refuse"
        );
    }

    /// Biggest-first, minimal set: with two measures, prefer the one whose single preemption suffices
    /// rather than killing both.
    #[test]
    fn plan_measure_preemption_prefers_the_minimal_biggest_first_set() {
        let total = 28 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        let measures = vec![
            ("sp1:measure:0".to_string(), 4 * GIB),
            ("sp1:measure:1".to_string(), 10 * GIB),
        ];
        // Need to free ~10 GiB: reserved 14, want 10 -> 14 + 10 + 3 = 27... refuse at 28? 27 <= 28
        // fits_committed, but available 2 GiB blocks fits_now (10 - 0 + 3 = 13 > 2). Freeing the 10
        // GiB one: reserved 4, available 12 -> 10 + 3 = 13 > 12 still short; also free the 4 GiB one:
        // reserved 0, available 16 -> 13 <= 16. So both, biggest first.
        assert_eq!(
            plan_measure_preemption(10 * GIB, 0, 14 * GIB, 2 * GIB, total, reserve, &measures),
            Some(vec![
                "sp1:measure:1".to_string(),
                "sp1:measure:0".to_string()
            ]),
        );
        // A looser case where freeing only the biggest suffices.
        let measures2 = vec![
            ("sp1:measure:0".to_string(), 4 * GIB),
            ("sp1:measure:1".to_string(), 10 * GIB),
        ];
        assert_eq!(
            plan_measure_preemption(10 * GIB, 0, 14 * GIB, 11 * GIB, total, reserve, &measures2),
            Some(vec!["sp1:measure:1".to_string()]),
            "freeing the 10 GiB measure alone makes it fit — do not also kill the 4 GiB one"
        );
    }

    /// Nothing is preemptible (empty registry) and it does not fit: `None`.
    #[test]
    fn plan_measure_preemption_with_no_measures_refuses() {
        let total = 28 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        assert_eq!(
            plan_measure_preemption(18 * GIB, 0, 20 * GIB, 2 * GIB, total, reserve, &[]),
            None
        );
    }
}

#[cfg(test)]
mod process_tree_tests {
    use super::{tree_from, tree_root_started};

    /// The root a retired worker's tree is walked from: the live process only if it is still the
    /// worker (same start time), the worker's recorded start when it has already exited.
    #[test]
    fn a_tree_is_walked_from_the_worker_itself_or_not_at_all() {
        assert_eq!(tree_root_started(Some(100), Some(100)), Some(100));
        assert_eq!(tree_root_started(Some(100), None), Some(100));
        // A stranger now has the number.
        assert_eq!(tree_root_started(Some(200), Some(100)), None);
        // The worker has exited: its children recorded it, and are found from its start.
        assert_eq!(tree_root_started(None, Some(100)), Some(100));
        assert_eq!(tree_root_started(None, None), None);
    }

    /// Children by recorded parent, each started no earlier than its parent (a recorded parent pid
    /// may since belong to another process), transitively; one whose start cannot be read is left
    /// out with what it started.
    #[test]
    fn a_tree_holds_what_the_worker_started_and_nothing_older() {
        // pid: start time.
        let started = |pid: u32| match pid {
            10 => Some(100),
            11 => Some(110), // the worker's server
            12 => Some(120), // started by the server
            13 => Some(90),  // records 10 as its parent, but is older: another process's child
            14 => None,      // gone, or unreadable
            15 => Some(150), // started by 14
            20 => Some(105), // somebody else's
            _ => None,
        };
        let parents = [
            (11, 10),
            (12, 11),
            (13, 10),
            (14, 10),
            (15, 14),
            (20, 1),
            (10, 1),
        ];
        let mut tree = tree_from(10, 100, &parents, started);
        tree.sort();
        assert_eq!(tree, vec![(10, 100), (11, 110), (12, 120)]);
        // From an exited worker's recorded start, its children are still found.
        let gone = |pid: u32| if pid == 10 { None } else { started(pid) };
        let mut tree = tree_from(10, 100, &parents, gone);
        tree.sort();
        assert_eq!(tree, vec![(10, 100), (11, 110), (12, 120)]);
        // A cycle in the recorded parents (reused numbers) ends.
        let cyclic = [(11, 10), (10, 11)];
        assert_eq!(tree_from(10, 100, &cyclic, started).len(), 2);
    }
}

#[cfg(test)]
mod windows_commit_tests {
    use super::*;
    use std::collections::HashMap;

    const GIB: u64 = 1024 * 1024 * 1024;

    /// RAM and commit are two measures: RAM is free physical memory, and commit is free commit
    /// plus how far the page files can grow. Figures from the machine this was measured on: 74 GB
    /// of RAM free while free commit fell to 40 GB during one SP1 proof, with a system-managed page
    /// file that can grow by 280 GB.
    #[test]
    fn commit_counts_what_the_page_file_can_still_grow() {
        let proving = WindowsMemoryStatus {
            total_phys: 94 * GIB,
            avail_phys: 74 * GIB,
            commit_limit: 100 * GIB,
            commit_free: 40 * GIB,
            commit_growth: 280 * GIB,
        };
        assert_eq!(
            commit_figures_of(&proving),
            CommitFigures {
                available: 320 * GIB,
                total: 380 * GIB,
                free_now: 40 * GIB,
                limit: 100 * GIB,
            }
        );
        // An SP1 proof committing 64 GiB fits, though free commit alone would not hold it.
        let c = commit_figures_of(&proving);
        assert!(can_admit(
            64 * GIB,
            0,
            0,
            c.available,
            c.total,
            DEFAULT_HOST_RESERVE_BYTES
        ));
        // A fixed page file cannot grow: commit is what is free, and it refuses.
        let fixed = commit_figures_of(&WindowsMemoryStatus {
            commit_growth: 0,
            ..proving
        });
        assert_eq!((fixed.available, fixed.total), (40 * GIB, 100 * GIB));
        assert!(!can_admit(
            64 * GIB,
            0,
            0,
            fixed.available,
            fixed.total,
            DEFAULT_HOST_RESERVE_BYTES
        ));
    }

    /// A page file grows to its maximum, within its disk's free space less a margin; one whose disk
    /// cannot be read, or a fixed one, does not.
    #[test]
    fn page_file_growth_is_bounded_by_its_maximum_and_its_disk() {
        assert_eq!(page_file_growth(&[]), 0);
        // System-managed on a roomy disk: up to its maximum.
        assert_eq!(
            page_file_growth(&[(7 * GIB, 288 * GIB, Some(2000 * GIB))]),
            281 * GIB
        );
        // Fixed: none.
        assert_eq!(
            page_file_growth(&[(40 * GIB, 40 * GIB, Some(2000 * GIB))]),
            0
        );
        // A nearly full disk: its free space less the margin.
        assert_eq!(
            page_file_growth(&[(7 * GIB, 288 * GIB, Some(10 * GIB))]),
            10 * GIB - PAGE_FILE_DISK_MARGIN_BYTES
        );
        assert_eq!(page_file_growth(&[(7 * GIB, 288 * GIB, Some(GIB))]), 0);
        // Unreadable disk: not counted on.
        assert_eq!(page_file_growth(&[(7 * GIB, 288 * GIB, None)]), 0);
        // Several: summed.
        assert_eq!(
            page_file_growth(&[
                (7 * GIB, 17 * GIB, Some(2000 * GIB)),
                (GIB, 6 * GIB, Some(2000 * GIB))
            ]),
            15 * GIB
        );
        // A second page file on a disk already counted (`page_files` gives it 0 free): none.
        assert_eq!(
            page_file_growth(&[
                (7 * GIB, 17 * GIB, Some(2000 * GIB)),
                (GIB, 6 * GIB, Some(0))
            ]),
            10 * GIB
        );
        // The pinned margin: 4 GiB, or a twentieth of a small limit.
        assert_eq!(pinned_commit_margin(100 * GIB), PINNED_COMMIT_MARGIN_BYTES);
    }

    /// For a claim, disk space already promised to a proof's segment files on a page file's drive
    /// is not also counted as room for the page file to grow: on a C: with 14 GiB free, a proof
    /// whose segments may take 7.45 GiB leaves the page file 14 - 4 - 7.45 GiB, not 10.
    #[test]
    fn a_claim_counts_disk_promised_to_segments_once() {
        let segments = 7 * GIB + GIB * 45 / 100;
        let c = vec![(Some("C:".to_string()), 5 * GIB, 96 * GIB, Some(14 * GIB))];
        assert_eq!(page_file_growth_beside(&c, &[]), 10 * GIB);
        assert_eq!(
            page_file_growth_beside(&c, &[("c:".to_string(), segments)]),
            14 * GIB - PAGE_FILE_DISK_MARGIN_BYTES - segments
        );
        // Promised on another drive, or more than the disk has: as it should be.
        assert_eq!(
            page_file_growth_beside(&c, &[("D:".to_string(), 100 * GIB)]),
            10 * GIB
        );
        assert_eq!(
            page_file_growth_beside(
                &c,
                &[("C:".to_string(), 8 * GIB), ("C:".to_string(), 8 * GIB)]
            ),
            0
        );
        // A page file whose drive is not known keeps its growth.
        let unnamed = vec![(None, 5 * GIB, 96 * GIB, Some(14 * GIB))];
        assert_eq!(
            page_file_growth_beside(&unnamed, &[("C:".to_string(), segments)]),
            10 * GIB
        );
        assert_eq!(pinned_commit_margin(40 * GIB), 2 * GIB);
    }

    /// Reservations on two ledgers, paired, are released together.
    #[test]
    fn a_paired_reservation_releases_both() {
        let ram = MemoryLedger::default();
        let commit = MemoryLedger::default();
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        let a = ram
            .try_reserve(10 * GIB, 0, 50 * GIB, 100 * GIB, reserve)
            .unwrap();
        let b = commit
            .try_reserve(30 * GIB, 0, 300 * GIB, 400 * GIB, reserve)
            .unwrap();
        let both = a.pair(b);
        assert_eq!(
            (ram.reserved_bytes(), commit.reserved_bytes()),
            (10 * GIB, 30 * GIB)
        );
        drop(both);
        assert_eq!((ram.reserved_bytes(), commit.reserved_bytes()), (0, 0));
    }

    /// A card's learned figure: the smallest po2 at or above the proof's, with the margin, inside
    /// what is believed and what the host can admit.
    #[test]
    fn a_card_is_charged_what_its_own_proofs_reached() {
        let total = 94 * GIB;
        let mut learned = LearnedPeaks::new();
        assert_eq!(learned_host_peak(&learned, Some(20), total), None);
        assert!(note_learned_peak(&mut learned, Some(20), 24 * GIB));
        // 24 GiB with an eighth on top.
        assert_eq!(learned_host_peak(&learned, Some(20), total), Some(27 * GIB));
        // A proof at a smaller po2 is bounded by one at a larger.
        assert_eq!(learned_host_peak(&learned, Some(19), total), Some(27 * GIB));
        // One at a larger po2 is not: nothing is known about it.
        assert_eq!(learned_host_peak(&learned, Some(21), total), None);
        // No po2 is the baseline.
        assert_eq!(learned_host_peak(&learned, None, total), Some(27 * GIB));
        // A lower reading (a respawned worker) leaves the higher one standing.
        assert!(!note_learned_peak(&mut learned, Some(20), 20 * GIB));
        assert_eq!(learned_host_peak(&learned, Some(20), total), Some(27 * GIB));
        // A higher one raises it.
        assert!(note_learned_peak(&mut learned, Some(20), 32 * GIB));
        assert_eq!(learned_host_peak(&learned, Some(20), total), Some(36 * GIB));
        // The nearest po2 at or above answers, not the largest.
        assert!(note_learned_peak(&mut learned, Some(22), 48 * GIB));
        assert_eq!(learned_host_peak(&learned, Some(20), total), Some(36 * GIB));
        assert_eq!(learned_host_peak(&learned, Some(21), total), Some(54 * GIB));
        // Never above what the host can admit, nor below what is believed at all.
        let mut huge = LearnedPeaks::new();
        note_learned_peak(&mut huge, Some(20), 90 * GIB);
        assert_eq!(
            learned_host_peak(&huge, Some(20), total),
            Some(max_admissible_budget(total))
        );
        let mut tiny = LearnedPeaks::new();
        note_learned_peak(&mut tiny, Some(20), 100 * 1024 * 1024);
        assert_eq!(
            learned_host_peak(&tiny, Some(20), total),
            Some(MIN_TRUSTED_PEAK_BYTES)
        );
    }

    /// Whose doing a rise of the host's commit was, by the miner's reading: what grew that no
    /// process of its own holds. What the miner's processes commit privately (a card's memory
    /// included, under WDDM) or put in sections is theirs however they spread it; the page file
    /// growing or shrinking moves nothing; another program's commit is foreign; an unread process
    /// leaves it unknown.
    #[test]
    fn a_commit_rise_is_foreign_only_past_what_the_miners_processes_hold() {
        let ours = |private: u64, shared: u64| CommitHeld {
            private,
            shared,
            ram: 0,
            complete: true,
        };
        let start = ours(40 * GIB, 0);
        // A proof's own growth, VRAM included (a card out of memory on a busy host): ours.
        assert_eq!(
            foreign_commit_growth(60 * GIB, start, 80 * GIB, ours(60 * GIB, 0)),
            Some(0)
        );
        // Another program took 6 GiB beside it.
        assert_eq!(
            foreign_commit_growth(60 * GIB, start, 86 * GIB, ours(60 * GIB, 0)),
            Some(6 * GIB)
        );
        // Sections a worker makes are its own, however many of its processes hold them.
        assert_eq!(
            foreign_commit_growth(60 * GIB, start, 70 * GIB, ours(40 * GIB, 10 * GIB)),
            Some(0)
        );
        assert_eq!(
            foreign_commit_growth(60 * GIB, start, 70 * GIB, ours(40 * GIB, 30 * GIB)),
            Some(0)
        );
        // A section spread over four processes before and closed after, then a new one made: what
        // ours hold now is all that counts, and it only ever lowers the answer.
        let spread = ours(40 * GIB, 12 * GIB);
        assert_eq!(
            foreign_commit_growth(63 * GIB, spread, 65 * GIB, ours(40 * GIB, 5 * GIB)),
            Some(0)
        );
        // Ours giving memory back while another program takes it: the other program's.
        assert_eq!(
            foreign_commit_growth(60 * GIB, start, 60 * GIB, ours(30 * GIB, 0)),
            Some(10 * GIB)
        );
        // The commit limit moving (a page file growing or shrinking) is not a rise: committed is
        // the limit less free commit, both read at once, so only what is committed counts.
        assert_eq!(
            foreign_commit_growth(60 * GIB, start, 58 * GIB, ours(40 * GIB, 0)),
            Some(0)
        );
        // A process of ours that could not be read, at either end: unknown.
        let unread = CommitHeld {
            complete: false,
            ..ours(40 * GIB, 0)
        };
        assert_eq!(
            foreign_commit_growth(60 * GIB, unread, 80 * GIB, start),
            None
        );
        assert_eq!(
            foreign_commit_growth(60 * GIB, start, 80 * GIB, unread),
            None
        );
        assert_eq!(ours(3, 4).commit(), 7);
    }

    /// What settled proofs teach a card: the first figure never charges less than the published
    /// one (one proof that hid part of its memory does not lower it), one proof raises a figure by
    /// an eighth at most (one job's own buffers do not set every later job's charge), and ordinary
    /// proofs bring a raised figure back within a few dozen.
    #[test]
    fn one_job_cannot_set_a_cards_figure_for_good() {
        let published = 40 * GIB;
        let base = published / LEARNED_PEAK_MARGIN_EIGHTHS * 8;
        let total = 512 * GIB;
        let charged = |learned: &LearnedPeaks| learned_host_peak(learned, None, total).unwrap();
        // A first proof far below the default (or a worker that answered at once): the default.
        let mut low = LearnedPeaks::new();
        assert!(learn_peak(&mut low, None, GIB, published));
        assert_eq!(low[&BASELINE_PO2], base);
        assert!(charged(&low) >= published - GIB);
        // A first proof above it: at most an eighth above.
        let mut high = LearnedPeaks::new();
        learn_peak(&mut high, None, 200 * GIB, published);
        assert_eq!(high[&BASELINE_PO2], published);
        // A card whose proofs take 37 GiB, then one job that held 80 GiB.
        let mut card = LearnedPeaks::new();
        learn_peak(&mut card, None, 37 * GIB, published);
        assert_eq!(card[&BASELINE_PO2], 37 * GIB);
        learn_peak(&mut card, None, 80 * GIB, published);
        assert_eq!(card[&BASELINE_PO2], 37 * GIB / 8 * 9);
        // Twenty ordinary proofs bring it back to within half a GiB of what they take.
        for _ in 0..20 {
            learn_peak(&mut card, None, 37 * GIB, published);
        }
        assert!(card[&BASELINE_PO2] < 37 * GIB + GIB / 2, "{card:?}");
        // A run of such jobs raises it an eighth each, never at once.
        let mut spiked = LearnedPeaks::new();
        learn_peak(&mut spiked, None, 37 * GIB, published);
        let mut figure = spiked[&BASELINE_PO2];
        for _ in 0..3 {
            learn_peak(&mut spiked, None, 300 * GIB, published);
            assert_eq!(spiked[&BASELINE_PO2], figure / 8 * 9);
            figure = spiked[&BASELINE_PO2];
        }
        // Unchanged is reported as such.
        let mut same = LearnedPeaks::new();
        learn_peak(&mut same, None, 37 * GIB, published);
        assert!(!learn_peak(&mut same, None, 37 * GIB, published));
    }

    /// A measurement that died while the host was short is the host's only if its job, read whole,
    /// stayed within what it held at the start plus its charge; one that took more caused the
    /// shortage (the guest that runs the host short gets its own failure), and a reading that is
    /// not whole proves nothing.
    /// A RAM figure past what the host can admit for one proof, or a commit figure past what it can
    /// ever commit with the reserve, is never admitted; the page file named holds the proof beside
    /// what else is committed.
    /// A raise after a shortage rises by an eighth, no less than the published figure, never past
    /// what charges the ceiling, and never below what settled proofs taught.
    #[test]
    fn a_figure_on_record_is_capped_at_the_hosts_ceiling() {
        let mut learned = LearnedPeaks::from([(19, 10 * GIB), (20, 60 * GIB)]);
        assert!(cap_learned(&mut learned, 45 * GIB));
        assert_eq!(learned[&19], 10 * GIB);
        assert!(learned[&20] / 8 * 9 <= 45 * GIB);
        assert!(!cap_learned(&mut learned, 45 * GIB));
    }

    #[test]
    fn a_shortage_raise_stays_under_the_hosts_ceiling() {
        assert_eq!(raised_after_shortage(16 * GIB, 0, u64::MAX), 18 * GIB);
        assert_eq!(raised_after_shortage(0, 40 * GIB, u64::MAX), 40 * GIB);
        let ceiling = 45 * GIB;
        let raised = raised_after_shortage(0, 40 * GIB, ceiling - GIB);
        assert!(raised / 8 * 9 <= ceiling - GIB, "{raised}");
        assert_eq!(raised_after_shortage(60 * GIB, 0, ceiling), 60 * GIB);
    }

    #[test]
    fn a_proof_too_large_for_the_host_is_never_admitted() {
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        // SP1's 40 GiB on 32, 48 and 64 GiB of RAM.
        assert!(ram_never_admitted(40 * GIB, 32 * GIB));
        assert!(ram_never_admitted(40 * GIB, 48 * GIB));
        assert!(!ram_never_admitted(40 * GIB, 64 * GIB));
        // Exactly what the host can admit is admitted.
        assert!(!ram_never_admitted(
            max_admissible_budget(48 * GIB),
            48 * GIB
        ));
        // Commit: 64 GiB on a PC that can commit 63.5 (no page file on 64 GiB) or 80.
        assert!(commit_never_admitted(64 * GIB, 63 * GIB + GIB / 2));
        assert!(!commit_never_admitted(64 * GIB, 80 * GIB));
        assert!(!commit_never_admitted(64 * GIB, 64 * GIB + reserve));
        assert!(commit_never_admitted(64 * GIB, 64 * GIB + reserve - 1));
        // 64 GiB beside 10 committed, with the reserve, on 64 GiB of RAM: 13 GiB of page file.
        assert_eq!(
            page_file_to_hold(64 * GIB, 10 * GIB, 64 * GIB),
            10 * GIB + reserve
        );
        assert_eq!(page_file_to_hold(8 * GIB, GIB, 64 * GIB), 0);
    }

    /// An answered failure is the host's only with free commit at the low-water mark and the job
    /// within its charge, read whole.
    #[test]
    fn an_answered_refusal_is_the_hosts_only_by_the_miners_reading() {
        let whole = Some(CommitHeld {
            private: 2 * GIB,
            shared: 0,
            ram: 0,
            complete: true,
        });
        let low = Some(GIB);
        assert!(measure_answer_is_the_hosts(
            low,
            whole,
            Some(3 * GIB),
            true,
            16 * GIB
        ));
        // Plenty free: the worker's word alone.
        assert!(!measure_answer_is_the_hosts(
            Some(20 * GIB),
            whole,
            Some(3 * GIB),
            true,
            16 * GIB
        ));
        assert!(!measure_answer_is_the_hosts(
            None,
            whole,
            Some(3 * GIB),
            true,
            16 * GIB
        ));
        // Past its charge, or not read whole.
        assert!(!measure_answer_is_the_hosts(
            low,
            whole,
            Some(19 * GIB),
            true,
            16 * GIB
        ));
        assert!(!measure_answer_is_the_hosts(
            low,
            whole,
            Some(3 * GIB),
            false,
            16 * GIB
        ));
        assert!(!measure_answer_is_the_hosts(
            low,
            None,
            Some(3 * GIB),
            true,
            16 * GIB
        ));
    }

    #[test]
    fn a_measurement_that_ran_the_host_short_is_its_own_failure() {
        let whole = |commit: u64| CommitHeld {
            private: commit,
            shared: 0,
            ram: 0,
            complete: true,
        };
        let short = (Some(20 * GIB), Some(GIB));
        let charge = 44 * GIB;
        let at_start = Some(whole(8 * GIB));
        let host = |peak: u64, complete: bool, held: Option<CommitHeld>, (start, low)| {
            measure_death_is_the_hosts(None, start, low, held, Some(peak), complete, charge)
        };
        // Within its charge while the host ran short: another's doing.
        assert!(host(30 * GIB, true, at_start, short));
        assert!(host(52 * GIB, true, at_start, short));
        // Past it: its own, however short the host was.
        assert!(!host(52 * GIB + 1, true, at_start, short));
        // Not read whole, at the start or at a sample: its own.
        assert!(!host(30 * GIB, false, at_start, short));
        let partial = Some(CommitHeld {
            complete: false,
            ..whole(8 * GIB)
        });
        assert!(!host(30 * GIB, true, partial, short));
        assert!(!host(30 * GIB, true, None, short));
        // The host never short: its own.
        assert!(!host(
            30 * GIB,
            true,
            at_start,
            (Some(20 * GIB), Some(18 * GIB))
        ));
        // No reading at all.
        assert!(!measure_death_is_the_hosts(
            None, short.0, short.1, at_start, None, true, charge
        ));
    }

    /// An exit code that says the worker could not get memory counts as the host's also while free
    /// commit was under what the proof still had to take: a single large request that fails at the
    /// limit leaves free commit above the low-water mark. Never the code alone, and never above
    /// both.
    #[test]
    fn a_failed_large_request_is_the_hosts_below_what_the_proof_still_needed() {
        let code = Some(0xC000_012Du32 as i32);
        let free = Some(10 * GIB);
        assert!(!windows_failure_is_host_shortage(code, free, free));
        assert!(windows_failure_is_host_shortage_needing(
            code,
            free,
            free,
            20 * GIB
        ));
        assert!(!windows_failure_is_host_shortage_needing(
            code,
            free,
            free,
            5 * GIB
        ));
        assert!(!windows_failure_is_host_shortage_needing(
            None,
            free,
            free,
            20 * GIB
        ));
        assert!(!windows_failure_is_host_shortage_needing(
            Some(1),
            free,
            free,
            20 * GIB
        ));
    }

    /// A failure is the host's when free commit was at the low-water bound during the proof and
    /// either the exit code says the process could not get memory or commit fell there while it
    /// ran; otherwise it is not. Never by the exit code alone, which is the worker's own word: a
    /// worker that a guest took over exits with whatever code it likes.
    #[test]
    fn a_failure_is_the_hosts_by_measured_commit_never_by_its_exit_code_alone() {
        let plenty = (Some(40 * GIB), Some(40 * GIB));
        // NTSTATUS codes, as the negative numbers `ExitStatus::code` gives, and the plain code.
        for status in [0xC000_012Du32, 0xC000_0017, 0xC000_009A, 1455] {
            let code = Some(status as i32);
            // With commit to spare, or unread: the code says nothing.
            assert!(!windows_failure_is_host_shortage(code, plenty.0, plenty.1));
            assert!(!windows_failure_is_host_shortage(
                code,
                Some(64 * GIB),
                Some(60 * GIB)
            ));
            assert!(!windows_failure_is_host_shortage(code, None, None));
            assert!(!windows_failure_is_host_shortage(
                code,
                Some(GIB),
                Some(HOST_SHORT_LOW_WATER_BYTES + GIB)
            ));
            // With commit at the low water while it ran, even with no fall (it started there).
            assert!(windows_failure_is_host_shortage(code, Some(GIB), Some(GIB)));
            assert!(windows_failure_is_host_shortage(
                code,
                None,
                Some(HOST_SHORT_LOW_WATER_BYTES)
            ));
        }
        // An access violation, a fast-fail abort, a plain error exit, an in-page error: not by
        // their code.
        for other in [0xC000_0005u32, 0xC000_0409, 1, 0xC000_0006] {
            assert!(!windows_failure_is_host_shortage(
                Some(other as i32),
                plenty.0,
                plenty.1
            ));
            assert!(!windows_failure_is_host_shortage(
                Some(other as i32),
                None,
                None
            ));
        }
        // By a fall to the low water, whatever the code, and with none (a worker that reported its
        // error).
        assert!(windows_failure_is_host_shortage(
            Some(0xC000_0409u32 as i32),
            Some(30 * GIB),
            Some(HOST_SHORT_LOW_WATER_BYTES)
        ));
        assert!(windows_failure_is_host_shortage(
            None,
            Some(30 * GIB),
            Some(GIB)
        ));
        // An in-page error with commit at the low water is the host's, even with no fall (it started
        // there); with commit above it, it is not.
        let in_page = Some(0xC000_0006u32 as i32);
        assert!(windows_failure_is_host_shortage(
            in_page,
            Some(GIB),
            Some(GIB)
        ));
        assert!(!windows_failure_is_host_shortage(
            in_page,
            Some(GIB),
            Some(HOST_SHORT_LOW_WATER_BYTES + GIB)
        ));
        // Not low enough.
        assert!(!windows_failure_is_host_shortage(
            None,
            Some(30 * GIB),
            Some(HOST_SHORT_LOW_WATER_BYTES + 1)
        ));
        // Low, but it was low already: the proof did not run the host out.
        assert!(!windows_failure_is_host_shortage(
            None,
            Some(5 * GIB),
            Some(4 * GIB)
        ));
        assert!(windows_failure_is_host_shortage(
            None,
            Some(5 * GIB),
            Some(3 * GIB)
        ));
        // Nothing read.
        assert!(!windows_failure_is_host_shortage(None, None, Some(GIB)));
        assert!(!windows_failure_is_host_shortage(None, None, None));
    }

    /// The sampler reads free commit on Windows, from where it started, and keeps the least;
    /// elsewhere it reads nothing.
    #[test]
    fn the_low_water_keeps_the_least_reading() {
        let watch = LowWater::start(None);
        if cfg!(windows) {
            let start = watch.started_at().expect("read at start");
            let first = watch.lowest().expect("sampled at start");
            assert!(first <= start + GIB);
            std::thread::sleep(LOW_WATER_SAMPLE * 3);
            watch.sample();
            assert!(watch.lowest().expect("still read") <= first);
            assert!(watch.lowest().unwrap() <= commit_bytes().unwrap().1 + GIB);
        } else {
            watch.sample();
            assert_eq!((watch.started_at(), watch.lowest()), (None, None));
        }
    }

    /// The real figures on this machine: RAM is physical memory; commit includes the page files'
    /// growth; a live process's RAM and commit are read, for its tree, only under its own start time.
    #[cfg(windows)]
    #[test]
    fn this_machines_ram_and_commit_are_read() {
        let (limit, free) = commit_bytes().expect("GlobalMemoryStatusEx");
        assert!(limit > 0 && free <= limit);
        let phys = physical_total_bytes().unwrap();
        assert_eq!(mem_total_bytes().unwrap(), phys);
        assert!(mem_available_bytes().unwrap() <= phys);
        let c = commit_figures().expect("commit figures");
        // Read a moment apart, so within a GiB (a page file may grow in between).
        assert!(c.free_now <= free + GIB && free <= c.free_now + GIB);
        assert!(c.available >= c.free_now && c.total >= c.limit);
        assert_eq!(
            c.total - c.limit,
            c.available - c.free_now,
            "one reading, one growth"
        );
        assert!(pinned_commit_margin(c.limit) <= PINNED_COMMIT_MARGIN_BYTES);
        // Each page file, if any, can grow to no less than its size, on a disk that is read.
        let files = win32::page_files();
        for (current, maximum, disk) in &files {
            assert!(maximum >= current, "{files:?}");
            assert!(disk.is_some(), "{files:?}");
        }

        let me = std::process::id();
        let started = pid_starttime(me).expect("own start time");
        // Hold a known amount, touched, so it is committed and in RAM.
        let held = vec![1u8; 256 * 1024 * 1024];
        let m = tree_memory(me, Some(started)).expect("own memory");
        assert!(m.commit >= 256 * 1024 * 1024, "{m:?}");
        assert!(m.ram >= 200 * 1024 * 1024, "{m:?}");
        drop(held);
        // Another start time is another process with the same number: nothing.
        assert_eq!(tree_memory(me, Some(started + 1)), None);
        // The pressure check reads free RAM here (commit, with the page file's growth, is far
        // larger), and counts what idle workers hold of it as free, no more.
        let p = pressure_available_bytes(0, 0).unwrap();
        assert!(p <= mem_available_bytes().unwrap() + GIB);
        let with_idle = pressure_available_bytes(5 * GIB, 0).unwrap();
        assert!(with_idle <= p + 6 * GIB && with_idle + GIB >= p + 5 * GIB.min(c.available));
    }

    /// Kernel pool a process holds (here: writes queued on a pipe nobody reads) is read as its
    /// commit: it takes system commit as private commit does, and no private figure shows it. In a
    /// process of its own (`pool_holding_helper`), whose commit nothing else moves.
    #[cfg(windows)]
    #[test]
    fn kernel_pool_a_process_holds_is_read_as_its_commit() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "memory::windows_commit_tests::pool_holding_helper",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("ZKMINER_TEST_POOL_HELPER", "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let figures: Vec<u64> = text
            .lines()
            .find_map(|l| l.split_once("POOL ").map(|(_, rest)| rest.to_string()))
            .unwrap_or_else(|| panic!("no reading: {text}"))
            .split_whitespace()
            .take(3)
            .map(|v| v.parse().unwrap())
            .collect();
        let (before, with, queued) = (figures[0], figures[1], figures[2]);
        assert!(queued >= 32 << 20, "{text}");
        assert!(with >= before + queued / 2, "{text}");
    }

    /// The other half of `kernel_pool_a_process_holds_is_read_as_its_commit`: queues 64 MiB of
    /// writes on a pipe of its own that it never reads, and prints its commit before and with them.
    /// Leaves them queued: the process ends right after, which takes them back.
    #[cfg(windows)]
    #[test]
    #[ignore = "run by kernel_pool_a_process_holds_is_read_as_its_commit in a process of its own"]
    fn pool_holding_helper() {
        use std::ffi::c_void;
        use std::ptr::null_mut;
        if std::env::var_os("ZKMINER_TEST_POOL_HELPER").is_none() {
            return;
        }
        #[repr(C)]
        struct Overlapped {
            internal: usize,
            internal_high: usize,
            offset: u32,
            offset_high: u32,
            event: *mut c_void,
        }
        // With the types the miner's own declarations of them use.
        use crate::windows_sandbox::SecurityAttributes;
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateNamedPipeW(
                name: *const u16,
                open_mode: u32,
                pipe_mode: u32,
                instances: u32,
                out_size: u32,
                in_size: u32,
                timeout: u32,
                security: *const SecurityAttributes,
            ) -> *mut c_void;
            fn CreateFileW(
                name: *const u16,
                access: u32,
                share: u32,
                security: *const SecurityAttributes,
                disposition: u32,
                flags: u32,
                template: *mut c_void,
            ) -> *mut c_void;
            fn WriteFile(
                file: isize,
                buffer: *const u8,
                length: u32,
                written: *mut u32,
                overlapped: *mut c_void,
            ) -> i32;
        }
        const PIPE_ACCESS_OUTBOUND: u32 = 0x2;
        const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
        const GENERIC_READ: u32 = 0x8000_0000;
        const OPEN_EXISTING: u32 = 3;
        const ERROR_IO_PENDING: i32 = 997;
        const CHUNK: usize = 64 * 1024;
        let me = std::process::id();
        let started = pid_starttime(me).unwrap();
        let commit = || tree_memory(me, Some(started)).unwrap().commit;
        let name: Vec<u16> = format!(r"\\.\pipe\zkminer-pool-test-{me}")
            .encode_utf16()
            .chain([0])
            .collect();
        // SAFETY: a NUL-terminated name; no security attributes.
        let server = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED,
                0,
                1,
                4096,
                4096,
                0,
                std::ptr::null(),
            )
        };
        assert!(server as isize != -1);
        // SAFETY: as above; the reader is never read from.
        let client = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        assert!(client as isize != -1);
        // Kept until the process ends: the kernel writes each write's status into its own.
        let chunk: &'static [u8] = Box::leak(vec![7u8; CHUNK].into_boxed_slice());
        let ops: &'static mut [Overlapped] = Box::leak(
            (0..1024)
                .map(|_| Overlapped {
                    internal: 0,
                    internal_high: 0,
                    offset: 0,
                    offset_high: 0,
                    event: null_mut(),
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        let before = commit();
        let mut queued = 0usize;
        for op in ops.iter_mut() {
            // SAFETY: a valid pipe handle; buffer and OVERLAPPED live until the process ends.
            let done = unsafe {
                WriteFile(
                    server as isize,
                    chunk.as_ptr(),
                    CHUNK as u32,
                    null_mut(),
                    (op as *mut Overlapped).cast(),
                )
            };
            if done != 0 || std::io::Error::last_os_error().raw_os_error() == Some(ERROR_IO_PENDING)
            {
                queued += CHUNK;
            }
        }
        let with = commit();
        println!("POOL {before} {with} {queued}");
    }

    /// The host part of a proof starts now when free commit holds it, after the page file grows
    /// when its growth covers it, and not at all otherwise.
    #[test]
    fn the_host_part_starts_now_after_growing_or_not() {
        let f = CommitFigures {
            available: 300 * GIB,
            total: 400 * GIB,
            free_now: 20 * GIB,
            limit: 100 * GIB,
        };
        assert_eq!(host_commit_start(&f, 20 * GIB), HostCommitStart::Now);
        assert_eq!(
            host_commit_start(&f, 30 * GIB),
            HostCommitStart::AfterGrowing(10 * GIB)
        );
        assert_eq!(host_commit_start(&f, 301 * GIB), HostCommitStart::No);
        // A fixed page file: no growth, so short is short.
        let fixed = CommitFigures {
            available: 20 * GIB,
            ..f
        };
        assert_eq!(host_commit_start(&fixed, 30 * GIB), HostCommitStart::No);
    }

    /// The ledger says whether a slot's admission is tracked, and forgets it on release.
    #[test]
    fn the_ledger_knows_which_slots_it_tracks() {
        let ledger = MemoryLedger::default();
        let holding = |_: &str| None;
        assert!(!ledger.tracks("a"));
        let r = ledger
            .try_reserve_tracked(GIB, 0, 50 * GIB, 100 * GIB, 0, "a", holding)
            .unwrap();
        assert!(ledger.tracks("a") && !ledger.tracks("b"));
        drop(r);
        assert!(!ledger.tracks("a"));
    }

    /// Growing the page file ahead: what can be committed rises by what was asked, and stays up
    /// once released. `#[ignore]`d: it runs this machine's commit to its limit for a moment.
    ///
    ///   cargo test -p zkminer-prover --lib -- --ignored the_page_file_is_grown_ahead
    #[cfg(windows)]
    #[test]
    #[ignore = "runs the machine's commit to its limit for a moment"]
    fn the_page_file_is_grown_ahead() {
        let before = commit_figures().unwrap();
        if before.available < before.free_now + 4 * GIB {
            eprintln!("skipped: this machine's page file cannot grow by 4 GiB");
            return;
        }
        assert!(grow_commit(2 * GIB));
        let after = commit_bytes().unwrap();
        let grew = after.0.saturating_sub(before.limit);
        assert!(grew >= GIB, "{before:?} -> {after:?}");
        // Released at once: free commit is what it was, plus the growth.
        assert!(
            after.1 + GIB >= before.free_now + grew && after.1 <= before.free_now + grew + GIB,
            "{before:?} -> {after:?}"
        );
    }

    /// A claim that waits for a card is charged against what will be free when it starts, not
    /// against room beside the proofs running now; memory held by anything else still counts.
    #[test]
    fn a_queued_claim_counts_what_running_proofs_hand_back() {
        let reserve = 4 * GIB;
        // Two cards busy: SP1 (42 GiB) and RISC Zero (5 GiB) running, 6 GiB free.
        let (running, free) = (47 * GIB, 6 * GIB);
        // A RISC Zero claim waits for a card; it will run beside one SP1 at most (47 GiB).
        let set = claim_set_bytes(5 * GIB, 1, 1, 42 * GIB, 2);
        assert_eq!(set, 47 * GIB);
        // Live headroom refuses it: 6 GiB free less the OS slice is not 5 GiB.
        assert!(!can_admit(5 * GIB, 0, running, free, 100 * GIB, reserve));
        // When it starts, the running proofs' 47 GiB is back: 6 + 47 covers 47 + 4.
        assert!(queued_claim_fits(set, reserve, free, running));
        // Another program holding 60 GiB: nothing our proofs return makes room for the set.
        assert!(!queued_claim_fits(set, reserve, 0, running - 10 * GIB));
    }

    /// The claim set: this proof and the largest of the outstanding, no more than the cards run.
    #[test]
    fn a_claim_is_charged_the_set_the_cards_can_run() {
        let (sp1, risc0) = (42 * GIB, 5 * GIB);
        // SP1 behind two RISC Zero jobs on two cards: SP1 and one RISC Zero, not 3 x SP1.
        assert_eq!(claim_set_bytes(sp1, 0, 2, risc0, 2), sp1 + risc0);
        // RISC Zero behind an SP1 job: the SP1 job's memory counts.
        assert_eq!(claim_set_bytes(risc0, 0, 1, sp1, 2), risc0 + sp1);
        // Nothing outstanding: this one.
        assert_eq!(claim_set_bytes(sp1, 0, 0, 0, 2), sp1);
        // More outstanding than cards: the largest that fit beside it.
        assert_eq!(claim_set_bytes(risc0, 2, 2, sp1, 3), risc0 + 2 * sp1);
        // One slot: this one alone.
        assert_eq!(claim_set_bytes(sp1, 3, 3, sp1, 1), sp1);
        assert_eq!(claim_set_bytes(sp1, 3, 3, sp1, 0), sp1);
    }

    /// Growth still to come: an admission's increment less what its worker has grown by since,
    /// all of it when unreadable.
    #[test]
    fn pending_growth_is_what_admitted_proofs_have_not_allocated_yet() {
        assert_eq!(pending_growth([]), 0);
        // Admitted for 20 GiB more than the 5 it held; it holds 12 now, so 13 is still to come.
        assert_eq!(
            pending_growth([(20 * GIB, 5 * GIB, Some(12 * GIB))]),
            13 * GIB
        );
        // Grown past its increment: nothing to come. Unreadable: all of it. Shrunk: all of it.
        assert_eq!(pending_growth([(20 * GIB, 5 * GIB, Some(30 * GIB))]), 0);
        assert_eq!(pending_growth([(20 * GIB, 5 * GIB, None)]), 20 * GIB);
        assert_eq!(pending_growth([(20 * GIB, 5 * GIB, Some(GIB))]), 20 * GIB);
        assert_eq!(
            pending_growth([(20 * GIB, 0, Some(5 * GIB)), (10 * GIB, 0, None)]),
            25 * GIB
        );
    }

    /// Two proofs admitted a moment apart: the second sees the first's share as taken, though live
    /// headroom does not show it yet; once the first has allocated, the headroom shows it instead,
    /// and once it ends, nothing is held for it.
    #[test]
    fn a_tracked_admission_holds_its_growth_until_it_is_made() {
        let ledger = MemoryLedger::default();
        let total = 100 * GIB;
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        let held = std::sync::Mutex::new(HashMap::from([("a".to_string(), 0u64)]));
        let holding = |slot: &str| held.lock().unwrap().get(slot).copied();
        // 40 GiB free: the first, wanting 30, fits.
        let first = ledger
            .try_reserve_tracked(30 * GIB, 0, 40 * GIB, total, reserve, "a", holding)
            .expect("fits");
        assert_eq!(ledger.pending_growth(holding), 30 * GIB);
        assert_eq!(ledger.tracked_count(), 1);
        // An untracked reservation is not counted as a proof in flight.
        let plain = ledger
            .try_reserve(GIB, 0, 100 * GIB, total, reserve)
            .unwrap();
        assert_eq!(ledger.tracked_count(), 1);
        drop(plain);
        // A second wanting 20, against the same 40 GiB reading: 30 of it is the first's.
        assert!(ledger
            .try_reserve_tracked(20 * GIB, 0, 40 * GIB, total, reserve, "b", holding)
            .is_none());
        // The first has allocated 25 of its 30: free commit reads 15, 5 is still to come.
        held.lock().unwrap().insert("a".to_string(), 25 * GIB);
        assert_eq!(ledger.pending_growth(holding), 5 * GIB);
        assert!(ledger
            .try_reserve_tracked(10 * GIB, 0, 15 * GIB, total, reserve, "b", holding)
            .is_none());
        let second = ledger
            .try_reserve_tracked(7 * GIB, 0, 15 * GIB, total, reserve, "b", holding)
            .expect("7 + 3 + 5 to come fits in 15");
        drop(first);
        drop(second);
        assert_eq!(ledger.pending_growth(holding), 0);
        assert_eq!(ledger.tracked_count(), 0);
        assert_eq!(ledger.reserved_bytes(), 0);
    }

    /// The Windows defaults are what was measured there, RAM and commit apart. On the host they
    /// were measured on (94 GiB of RAM, a system-managed page file), an SP1 proof and a RISC Zero
    /// one fit together on both measures; with the page file fixed at its current size, SP1 waits.
    #[cfg(windows)]
    #[test]
    fn windows_defaults_admit_one_of_each_on_the_measured_host() {
        let reserve = DEFAULT_HOST_RESERVE_BYTES;
        let (risc0, sp1) = (unmeasured_peak_for("risc0"), unmeasured_peak_for("sp1"));
        let (risc0_c, sp1_c) = (unmeasured_commit_for("risc0"), unmeasured_commit_for("sp1"));
        assert!(sp1 >= 37 * GIB && risc0 >= 6 * GIB);
        assert!(sp1_c >= 63 * GIB && risc0_c >= 28 * GIB);
        // RAM: 61 GiB free with a RISC Zero proof running.
        assert!(can_admit(sp1, 0, risc0, 61 * GIB, 94 * GIB, reserve));
        // Commit: 40 GiB free now, 280 GiB more as the page file grows.
        assert!(can_admit(sp1_c, 0, risc0_c, 320 * GIB, 380 * GIB, reserve));
        // A fixed page file at today's size: SP1 waits.
        assert!(!can_admit(sp1_c, 0, risc0_c, 40 * GIB, 100 * GIB, reserve));
        // A benchmark's reading, doubled, never undercuts the RAM default.
        let big = 512 * GIB;
        assert_eq!(budget_from_measurement(GIB * 3, "risc0", big), risc0);
        assert_eq!(budget_from_measurement(25 * GIB, "risc0", big), 50 * GIB);
        assert_eq!(budget_from_measurement(15 * GIB, "sp1", big), sp1);
        // A 32 GiB machine: each is clamped to what it can admit, and admitted alone.
        let small = 32 * GIB;
        for backend in ["risc0", "sp1"] {
            let want = admissible_unmeasured_peak_for(backend, small);
            assert!(can_admit(want, 0, 0, 28 * GIB, small, reserve), "{backend}");
        }
        let sp1_small = admissible_unmeasured_peak_for("sp1", small);
        assert!(!can_admit(
            sp1_small,
            0,
            sp1_small,
            28 * GIB,
            small,
            reserve
        ));
    }
}

#[cfg(test)]
mod returning_tests {
    use super::*;

    #[test]
    fn a_running_proof_gives_back_what_it_holds_not_what_it_is_charged() {
        const GIB: u64 = 1 << 30;
        // An SP1 job: 39.9 GiB, with the 3 GiB reserve.
        let (set, reserve) = (399 * GIB / 10, 3 * GIB);
        // Idle, 40 GiB free and nothing coming back: it never fits.
        assert!(!queued_claim_fits(set, reserve, 40 * GIB, 0));
        // A RISC Zero proof charged 32 GiB holds 12 of it: 28 GiB free.
        let (charged, held, free) = (32 * GIB, 12 * GIB, 28 * GIB);
        // Counted at its charge, the proof made room that was never there.
        assert!(queued_claim_fits(set, reserve, free, charged));
        // What comes back is what it holds: refused, as when idle.
        let returning = returning_from_proofs(charged, held, false);
        assert_eq!(returning, held);
        assert!(!queued_claim_fits(set, reserve, free, returning));
        // Windows takes free memory net of the 20 GiB the proof has still to allocate, and there
        // the charge is the right term: the same answer.
        let net = free - (charged - held);
        assert_eq!(returning_from_proofs(charged, held, true), charged);
        assert!(!queued_claim_fits(set, reserve, net, charged));
        // A host where the job does fit once the proof is done (45 GiB free when idle) claims it.
        assert!(queued_claim_fits(set, reserve, 33 * GIB, returning));
        // Never more than the charge.
        assert_eq!(returning_from_proofs(8 * GIB, 12 * GIB, false), 8 * GIB);
    }
}
