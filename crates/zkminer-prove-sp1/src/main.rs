//! SP1 prover worker binary.
//!
//! Long-running process that communicates with the host via stdin/stdout IPC.

use std::collections::HashMap;
use std::io::{self, BufReader, BufWriter};
use std::time::{Duration, Instant};

use anyhow::Result;

/// The concrete proving-key type produced by the blocking CUDA prover's `setup`.
/// Named via the associated type so we don't need a direct `sp1-cuda` dependency.
type CudaPk = <sp1_sdk::blocking::CudaProver as sp1_sdk::blocking::Prover>::ProvingKey;

/// Hash an ELF into a stable cache key (the proving key depends only on the program).
///
/// Uses SHA-256, not a 64-bit `DefaultHasher`: the key selects a GPU proving key that is reused
/// WITHOUT re-checking the ELF, so a 64-bit digest let a submitter craft two distinct programs with
/// the same key and make the worker prove program B under program A's key (a wrong proof). A
/// collision-resistant 256-bit digest removes that.
fn elf_hash(elf: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(elf);
    h.finalize().into()
}

/// Decode a `0x`-prefixed 64-hex-char string (SP1's vkey `bytes32()`) into `[u8; 32]`; `None` on any
/// malformed input. Used instead of `bytes32_raw()`, which panics for digests that aren't exactly 31
/// bytes big-endian. No hex-crate dependency.
fn decode_hex32(s: &str) -> Option<[u8; 32]> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if s.len() != 64 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        let hi = (bytes[2 * i] as char).to_digit(16)?;
        let lo = (bytes[2 * i + 1] as char).to_digit(16)?;
        *b = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

/// Whether an ELF whose verifying-key hash is `vk_hash` (as `decode_hex32` reads `bytes32()`) may be
/// proven for a job whose on-chain `programId` is `program_id`. The canonical order only: the
/// on-chain adapter passes `programId` straight into `verifyProof(programVKey, …)`, and the verifier
/// reads it as `uint256(programVKey)`, the same big-endian bytes32 the SDK's `bytes32()` prints. Any
/// other order only lets a decoy ELF through to a proof the chain then rejects.
fn vkey_matches_program_id(vk_hash: &[u8; 32], program_id: &[u8; 32]) -> bool {
    vk_hash == program_id
}

/// Largest number of distinct proving keys the worker keeps resident. Each entry is a large
/// GPU-resident key, so without a bound the cache grows O(distinct ELFs a submitter sends) in host
/// RAM and VRAM. LRU-evicted beyond this. Override with `ZKMINER_SP1_PK_CACHE_MAX`.
fn pk_cache_capacity() -> usize {
    std::env::var("ZKMINER_SP1_PK_CACHE_MAX")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(4)
}

/// Drop something holding the SP1 client: a proving key, the prover, or several of them.
///
/// Their `Drop` impls call `tokio::spawn`, which panics outside a runtime (`there is no reactor
/// running`), so they are dropped inside one. The last one dropped also ends the `sp1-gpu-server`
/// (the SDK starts it `kill_on_drop`). Building a runtime is rare enough to do each time.
///
/// Only for what is not going to use the client again, as this cancels whatever those drops spawned.
/// See `evict_key` for a key on a server that lives on.
///
/// If no runtime can be built the value is leaked rather than panicking in `Drop`, so a server it
/// held outlives this worker and is left to the next worker's `reap_orphaned_gpu_servers`.
fn drop_on_runtime<T>(held: T) {
    match tokio::runtime::Runtime::new() {
        Ok(rt) => rt.block_on(async move {
            drop(held);
        }),
        Err(e) => {
            tracing::warn!("No tokio runtime to release the SP1 client ({e}); leaking it");
            std::mem::forget(held);
        }
    }
}

/// How long the server may take to answer a key's Destroy, which only removes it from a map, before
/// the connection is given up on.
const KEY_DESTROY_WAIT: Duration = Duration::from_secs(30);

/// Free a key evicted from `PkCache`, on a server this worker goes on using, and return once its
/// Destroy is over. One that failed is only logged, by the SDK, and the next request finds that out.
///
/// `drop_on_runtime` is not enough here. Dropping a key spawns its Destroy, on one connection shared
/// with every later request, and that function ends its runtime at once, which can cancel the Destroy
/// before it is sent, or between the request and its reply. That leaves the key on the server, or the
/// stream out of step with its requests.
fn evict_key(pk: CudaPk) -> Result<()> {
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            tracing::warn!("No tokio runtime to free an evicted SP1 proving key ({e}); leaking it");
            std::mem::forget(pk);
            return Ok(());
        }
    };
    let answered = rt.block_on(async move {
        drop(pk);
        let started = Instant::now();
        while tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
            > 0
        {
            if started.elapsed() >= KEY_DESTROY_WAIT {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        true
    });
    if answered {
        Ok(())
    } else {
        // Ending the runtime cancels it, so the stream can no longer be trusted.
        Err(anyhow::Error::new(ServerLost {
            detail: format!("no answer to a key's Destroy in {KEY_DESTROY_WAIT:?}"),
        }))
    }
}

/// Everything that holds the SP1 client, and through it `sp1-gpu-server`, released when this goes
/// out of scope, however that happens.
///
/// A drop is only safe inside a runtime (`drop_on_runtime`), and a block of code at the end of a
/// function does not run on every way out of it. An answer that cannot be written, because the miner
/// died while this worker proved, used to leave through `?` and panic in `Drop`: measured on a real
/// server with a key held, three panics and SIGABRT.
struct ServerHolders {
    prover: Option<sp1_sdk::blocking::CudaProver>,
    pk_cache: PkCache,
    /// Keys from benchmarks, held rather than leaked; see `run_benchmarks`.
    benchmark_keys: Vec<CudaPk>,
}

impl ServerHolders {
    fn new() -> Self {
        Self {
            prover: None,
            pk_cache: PkCache::new(pk_cache_capacity()),
            benchmark_keys: Vec::new(),
        }
    }
}

impl Drop for ServerHolders {
    fn drop(&mut self) {
        if self.prover.is_some() || !self.pk_cache.is_empty() || !self.benchmark_keys.is_empty() {
            drop_on_runtime((
                std::mem::take(&mut self.benchmark_keys),
                std::mem::replace(&mut self.pk_cache, PkCache::new(1)),
                self.prover.take(),
            ));
        }
    }
}

/// The error type of the SDK's calls to `sp1-gpu-server`.
type SdkError = <sp1_sdk::blocking::CudaProver as sp1_sdk::blocking::Prover>::Error;

/// `sp1-gpu-server` is gone, or the connection to it can no longer be used.
///
/// The SDK makes one connection when the prover is built and never another, so every later call
/// fails too: measured, killing only the server made the next four proofs fail with `early eof`
/// and `Broken pipe` while the worker stayed up and answered each with an ordinary error. Nothing
/// but a new process recovers from that, so a worker that sees this exits (see
/// `WORKER_EXIT_SERVER_LOST`), and the dispatcher handles it as it does any worker that died.
#[derive(Debug)]
struct ServerLost {
    /// The SDK's error.
    detail: String,
}

impl std::fmt::Display for ServerLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "lost the connection to sp1-gpu-server: {}", self.detail)
    }
}

impl std::error::Error for ServerLost {}

/// This worker declined the miner's handshake (and said why in its answer): it exits with
/// [`WORKER_EXIT_DECLINED`], which is how a worker says it cannot run its backend here, never with
/// a clean shutdown's 0.
///
/// [`WORKER_EXIT_DECLINED`]: zkminer_prover_protocol::types::WORKER_EXIT_DECLINED
#[derive(Debug)]
struct HandshakeDeclined;

impl std::fmt::Display for HandshakeDeclined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "declined the handshake")
    }
}

impl std::error::Error for HandshakeDeclined {}

/// Whether the text of a [`SdkError`] says the client can no longer be used: a read or a write on
/// its one connection failed, which also leaves a part-read reply in the stream, or a reply was
/// not one its request can have, so replies no longer line up with requests.
///
/// `CudaClientError` does not expose its variant, so this reads the start of its `Display`, which
/// each variant fixes and no message can change: a guest's text, which can reach the server's own
/// errors, only ever comes after the variant's fixed words. So this must only be given an
/// [`SdkError`]'s own text (`sdk_error` is why), and it is an anchored match, never `contains`.
/// `the_server_lost_check_agrees_with_the_real_error_type` holds it to the pinned SDK's wording.
fn says_server_lost(sdk_error_text: &str) -> bool {
    [
        "CudaClientError: Failed to read the response:",
        "CudaClientError: Failed to write the request:",
        "CudaClientError: The server returned an unexpected response:",
    ]
    .iter()
    .any(|fixed| sdk_error_text.starts_with(fixed))
}

/// An SDK error as this worker reports it: [`ServerLost`] if it is that, so callers can tell by
/// type, and otherwise its text.
fn sdk_error(e: SdkError) -> anyhow::Error {
    // A server that names its failures' causes (`failure-cause-v1`) and named one: carried by type,
    // so the answer's kind comes from the cause and not from the text (`provability`).
    if let Some(failure) = provability::typed_failure(&e) {
        return anyhow::Error::new(provability::ServerProofFailed { failure });
    }
    let detail = e.to_string();
    if says_server_lost(&detail) {
        anyhow::Error::new(ServerLost { detail })
    } else {
        anyhow::anyhow!("{detail}")
    }
}

/// An SDK error from a request to the server, as [`sdk_error`] reports it, and on macOS also a
/// [`ServerLost`] when the server's Metal device has failed (SEC1 S6, ZS2).
///
/// A Metal device failure (a failed command buffer, a kernel's fault word) is sticky for the server
/// process, as a fault is for a CUDA context: the server keeps running and answers every later
/// request with an error, so a worker that keeps it would lose every job after. As a `ServerLost`
/// the worker gives no answer and exits [`WORKER_EXIT_SERVER_LOST`], which ends its server, and the
/// host retries on a fresh worker and server.
///
/// The error's text cannot be trusted for that alone: a guest's text can reach the server's errors
/// (`a_guests_text_cannot_claim_the_server_is_lost`). So the text only makes the worker ask the
/// server again with a request no guest has a part in, the setup of the embedded Fibonacci guest
/// ([`probe_server`]); only a Metal device error (or a lost connection) in that answer counts. A
/// submitter who forges the words costs this worker one key setup per failed proof of theirs.
///
/// [`WORKER_EXIT_SERVER_LOST`]: zkminer_prover_protocol::types::WORKER_EXIT_SERVER_LOST
fn server_error(prover: &sp1_sdk::blocking::CudaProver, e: SdkError) -> anyhow::Error {
    #[cfg(not(target_os = "macos"))]
    let _ = prover;
    let e = sdk_error(e);
    #[cfg(target_os = "macos")]
    if !e.is::<ServerLost>() {
        let detail = format!("{e:#}");
        if let Some(confirmed) = device_failure_confirmed(&detail, || probe_server(prover)) {
            tracing::error!(
                "sp1-gpu-server-metal's device has failed, which lasts for the server's life \
                 ({confirmed}); ending this worker so a fresh one starts a new server"
            );
            return anyhow::Error::new(ServerLost {
                detail: format!("its Metal device failed ({confirmed}): {detail}"),
            });
        }
    }
    e
}

/// What every error of the Metal runtime in the server starts with (sp1-gpu `sys/src/metal`:
/// `"sp1-gpu (Metal): stream .. command buffer .. failed"`, `"sp1-gpu (Metal): kernel .. raised
/// fault word .."`).
#[cfg(target_os = "macos")]
const METAL_ERROR_MARKER: &str = "sp1-gpu (Metal)";

/// What a guest-free request found the server to be ([`probe_server`]).
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum ServerProbe {
    /// It answered the request.
    Healthy,
    /// It answered with a Metal device error, or no longer answers: the text says which.
    DeviceFailed(String),
    /// Another error, which does not say the device failed.
    Other(String),
}

/// Whether `detail`, an error of a request that may have carried a guest, is a Metal device
/// failure: only if it names the Metal runtime and `probe` then finds the device failed. Returns
/// what the probe found.
#[cfg(target_os = "macos")]
fn device_failure_confirmed(detail: &str, probe: impl FnOnce() -> ServerProbe) -> Option<String> {
    if !detail.contains(METAL_ERROR_MARKER) {
        return None;
    }
    match probe() {
        ServerProbe::DeviceFailed(found) => Some(found),
        ServerProbe::Healthy | ServerProbe::Other(_) => None,
    }
}

/// Set up the embedded Fibonacci guest's key on the server and destroy it again: a request with no
/// guest input, which a server with a failed device answers with its sticky error.
#[cfg(target_os = "macos")]
fn probe_server(prover: &sp1_sdk::blocking::CudaProver) -> ServerProbe {
    use sp1_sdk::blocking::{Elf, Prover};
    match prover.setup(Elf::from(FIBONACCI_SP1_GUEST_ELF)) {
        Ok(pk) => match evict_key(pk) {
            Ok(()) => ServerProbe::Healthy,
            Err(e) => ServerProbe::DeviceFailed(format!("{e:#}")),
        },
        Err(e) => classify_probe_error(&e.to_string()),
    }
}

/// [`probe_server`]'s reading of its setup's error text, which no guest wrote.
#[cfg(target_os = "macos")]
fn classify_probe_error(text: &str) -> ServerProbe {
    if text.contains(METAL_ERROR_MARKER) || says_server_lost(text) {
        ServerProbe::DeviceFailed(text.to_string())
    } else {
        ServerProbe::Other(text.to_string())
    }
}

/// LRU map bounded by capacity. Generic over the value so the eviction-order logic is unit-testable
/// without a real (unconstructible) `CudaPk`. `insert` returns the values it evicted so the caller
/// can drop them in whatever context they require (for `CudaPk`, inside a tokio runtime).
struct LruCache<V> {
    map: HashMap<[u8; 32], V>,
    order: std::collections::VecDeque<[u8; 32]>, // front = least-recently-used
    cap: usize,
}

impl<V> LruCache<V> {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: std::collections::VecDeque::new(),
            cap: cap.max(1),
        }
    }

    fn contains(&self, key: &[u8; 32]) -> bool {
        self.map.contains_key(key)
    }

    fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Mark `key` most-recently-used (call on a cache hit).
    fn touch(&mut self, key: &[u8; 32]) {
        if let Some(pos) = self.order.iter().position(|k| k == key) {
            let k = self.order.remove(pos).expect("position just found");
            self.order.push_back(k);
        }
    }

    fn get(&self, key: &[u8; 32]) -> Option<&V> {
        self.map.get(key)
    }

    /// Insert `value`, evicting least-recently-used entries until under capacity. Returns evicted
    /// values (usually zero or one).
    #[must_use = "evicted proving keys must be dropped in a runtime context via evict_key"]
    fn insert(&mut self, key: [u8; 32], value: V) -> Vec<V> {
        let mut evicted = Vec::new();
        while self.map.len() >= self.cap {
            match self.order.pop_front() {
                Some(old) => {
                    if let Some(v) = self.map.remove(&old) {
                        evicted.push(v);
                    }
                }
                None => break,
            }
        }
        self.map.insert(key, value);
        self.order.push_back(key);
        evicted
    }
}

type PkCache = LruCache<CudaPk>;
use zkminer_prover_protocol::proc::{self, Outcome};
#[cfg(any(target_os = "linux", test))]
use zkminer_prover_protocol::sp1_shm::{is_sp1_shm_basename, sp1_shm_mapped_in};
use zkminer_prover_protocol::types::{
    CUDA_DEVICE_ID_ENV, CUDA_VRAM_AVAILABLE_BYTES_ENV, CUDA_VRAM_BYTES_ENV, HOST_MEM_BUDGET_ENV,
};
use zkminer_prover_protocol::{
    is_gpu_oom, read_message, write_message, BenchmarkEntry, BenchmarkProgramSpec, ErrorKind,
    WorkerCommand, WorkerResponse, BACKEND_SP1, BENCH_BIGINT_MUL, BENCH_CHACHA_MIX,
    BENCH_ECDSA_VERIFY, BENCH_MEMORY_MERKLE, BENCH_SHA256_CHAIN, BENCH_ZKOP_MIX,
    EXECUTE_JOURNAL_MAX_BYTES, PROTOCOL_VERSION,
};

mod bundled_server;
/// SP1's Groth16 circuit: its pinned download and its unpack, for the warm-up's install (`warmup`).
mod circuit_install;
mod confinement;
mod executor_build;
#[cfg(test)]
mod executor_rev;
#[cfg(target_os = "macos")]
mod macos_procs;
/// Sharing the Apple GPU with the RISC Zero worker (SP1 Metal port ZS11).
#[cfg(target_os = "macos")]
mod metal_coexist;
#[cfg(target_os = "macos")]
mod metal_device;
/// `--sp1-metal-memory`: this Mac's SP1 Metal memory figures and its row of the measured-Macs
/// table (SP1 Metal port ZS12).
#[cfg(target_os = "macos")]
mod metal_report;
/// Proving QoS and the power state on a Mac (SP1 Metal port ZS4).
#[cfg(target_os = "macos")]
mod metal_start;
/// The SP1 Metal server's start-time settings choice (SP1 Metal port ZS3).
#[cfg(target_os = "macos")]
mod metal_tier;
#[cfg(target_os = "linux")]
mod runner;
#[cfg(target_os = "macos")]
mod server_lifecycle;
/// The runtime adaptation's state machine (SP1 Metal port ZS3d), shared with the host
/// (`zkminer-prover`), which reads the state file it writes.
#[cfg(target_os = "macos")]
#[path = "../../zkminer-prover/src/sp1_metal_adapt.rs"]
mod sp1_metal_adapt;
/// The markers by which the SP1 and RISC Zero Metal workers share the Apple GPU (ZS11), shared with
/// the host, which writes the busy marker and reads the starting one.
#[cfg(target_os = "macos")]
#[path = "../../zkminer-prover/src/sp1_metal_coexist.rs"]
mod sp1_metal_coexist;

mod provability;
/// The name of the server's pipe on Windows, new at every server start.
#[cfg(any(windows, test))]
mod server_pipe;
/// Windows: the server's directory for its proofs' files, this worker's own.
#[cfg(windows)]
mod server_shm;
/// The Macs the sizing figures were measured on (ZS12), shared with the host like the sizing
/// table below.
#[cfg(target_os = "macos")]
#[path = "../../zkminer-prover/src/sp1_metal_macs.rs"]
mod sp1_metal_macs;
/// The SP1 Metal sizing table and its selection rule, shared with the host (`zkminer-prover`). The
/// worker does not depend on that crate, so it compiles the dependency-free file into itself.
#[cfg(target_os = "macos")]
#[path = "../../zkminer-prover/src/sp1_metal_sizing.rs"]
mod sp1_metal_sizing;
mod warmup;
#[cfg(windows)]
mod windows_job;
#[cfg(windows)]
mod windows_tuning;
mod witness_execute;
mod witness_prove;

/// This worker's build, as its `Hello` and its `--witness-execute --build` answer name it: the
/// crate's version and the hemilabs/sp1 commit its executor was built from (`executor_rev`), so a
/// bundle simulated by one SP1 executor is never taken for another's.
const WORKER_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "+sp1-",
    env!("ZKMINER_SP1_EXECUTOR_REV")
);

// SP1 ELFs are embedded via include_bytes! using env vars set by sp1_build::build_program.
const FIBONACCI_SP1_GUEST_ELF: &[u8] = include_bytes!(env!("SP1_ELF_fibonacci-sp1-guest"));
const SHA256_CHAIN_SP1_GUEST_ELF: &[u8] = include_bytes!(env!("SP1_ELF_sha256-chain-sp1-guest"));
const ECDSA_VERIFY_SP1_GUEST_ELF: &[u8] = include_bytes!(env!("SP1_ELF_ecdsa-verify-sp1-guest"));
const BIGINT_MUL_SP1_GUEST_ELF: &[u8] = include_bytes!(env!("SP1_ELF_bigint-mul-sp1-guest"));
const MEMORY_MERKLE_SP1_GUEST_ELF: &[u8] = include_bytes!(env!("SP1_ELF_memory-merkle-sp1-guest"));
const CHACHA_MIX_SP1_GUEST_ELF: &[u8] = include_bytes!(env!("SP1_ELF_chacha-mix-sp1-guest"));
const ZKOP_MIX_SP1_GUEST_ELF: &[u8] = include_bytes!(env!("SP1_ELF_zkop-mix-sp1-guest"));

/// Duplicate `fd` with close-on-exec set.
///
/// `dup` deliberately CLEARS `FD_CLOEXEC` on the new descriptor, so without this every
/// process the worker forks -- `sp1-gpu-server`, the `--version` probe, anything the SDK
/// spawns -- inherits a writable copy of the host's IPC pipe. A grandchild that outlives us
/// then keeps the write end open, so the host's blocking `read_exact` never sees EOF and the
/// dispatcher waits forever on a worker that is already dead. The host never passes this
/// descriptor to anyone, so close-on-exec is unconditionally correct.
///
/// Extracted from `main` so the guarantee is testable: `main` cannot be called from a test
/// (it would redirect the test harness's own stdout), and a silent revert here produces a hang
/// rather than a failure.
#[cfg(unix)]
fn dup_cloexec(fd: std::os::unix::io::RawFd) -> std::io::Result<std::os::unix::io::RawFd> {
    // F_DUPFD_CLOEXEC does the dup and the flag in one step, so there is no window in which
    // a concurrent fork could inherit the descriptor.
    let new = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if new < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(new)
}

/// The worker's log: `tracing` to stderr, which the dispatcher reads and forwards to its own log.
///
/// Without reporting its own write errors (`log_internal_errors(false)`; item KS1D-WRK, finding U4).
/// `tracing_subscriber::fmt()` reports them by default, with `eprintln!` to the same stderr. Once the
/// dispatcher is SIGKILLed, nothing reads that pipe, every write fails with EPIPE, and that
/// `eprintln!` panics, in whichever thread logged: the footprint guard died that way on its "the
/// dispatcher is gone" line, before it ended anything, and the worker and its server proved on for
/// nobody until the proof in flight ended (about 45 s). A line that cannot be written is lost either
/// way.
fn init_logging() {
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .log_internal_errors(false)
        .init();
    for w in zkminer_prover_protocol::env_flag::override_warnings(PROGRAM_ID_CHECK_ENV) {
        tracing::warn!("{w}");
    }
}

/// Windows: the `PATH` this worker, and so the `sp1-gpu-server` it starts, runs with: the server
/// build's `<name>-lib/` (`lib`), the installed server's directory (`server_dir`), the system
/// directory (`system`) and the Windows directory above it; nothing of the `PATH` the worker was
/// started with. The server finds its DLLs beside itself, in the system directories and on `PATH`,
/// and starts its helpers (`groth16_gpu_helper`, `r1cs_solve_plan`) from the first `PATH`
/// directory that has one: from a directory of the operator's `PATH` that another account can
/// write, that would be their program, run as this account. Neither helper is needed (without one
/// the server proves the Groth16 wrap with gnark on the CPU and solves on the CPU), and the CUDA
/// one the release ships is named by its full path (`windows_tuning::apply_cuda_groth16_helper`);
/// the miner checks who can change those directories before it starts this worker.
#[cfg(windows)]
fn server_search_path(
    lib: Option<std::path::PathBuf>,
    server_dir: Option<std::path::PathBuf>,
    system: Option<std::path::PathBuf>,
) -> Vec<std::path::PathBuf> {
    let windows = system
        .as_deref()
        .and_then(std::path::Path::parent)
        .map(std::path::Path::to_path_buf);
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    for dir in lib
        .into_iter()
        .chain(server_dir)
        .chain(system)
        .chain(windows)
    {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

#[cfg(all(test, windows))]
mod server_search_path_tests {
    use super::server_search_path;
    use std::path::PathBuf;

    /// The `PATH` the server inherits holds its build's libraries, its own directory and the
    /// system's, in that order, each once, and nothing of the `PATH` the worker was started with.
    #[test]
    fn the_servers_path_is_its_own() {
        let p = PathBuf::from;
        assert_eq!(
            server_search_path(
                Some(p(r"C:\w\sp1-gpu-server-hip-lib")),
                Some(p(r"C:\u\.sp1\bin")),
                Some(p(r"C:\Windows\System32")),
            ),
            [
                p(r"C:\w\sp1-gpu-server-hip-lib"),
                p(r"C:\u\.sp1\bin"),
                p(r"C:\Windows\System32"),
                p(r"C:\Windows"),
            ]
        );
        assert_eq!(
            server_search_path(Some(p(r"C:\u\.sp1\bin")), Some(p(r"C:\u\.sp1\bin")), None),
            [p(r"C:\u\.sp1\bin")]
        );
        assert!(server_search_path(None, None, None).is_empty());
    }
}

/// The variable that turns the vkey-hash↔programId check off (a yes/no flag).
const PROGRAM_ID_CHECK_ENV: &str = "ZKMINER_SP1_SKIP_PROGRAM_ID_CHECK";

fn main() {
    // Windows, first, before any GPU runtime or library is touched: libraries loaded by name come
    // from beside this binary or System32 only, never from its current directory or `PATH`
    // (`zkminer_prover_protocol::trust::restrict_library_search`), as in the miner.
    #[cfg(windows)]
    if let Err(e) = zkminer_prover_protocol::trust::restrict_library_search() {
        eprintln!("zkminer: the library search could not be limited to System32 ({e})");
    }
    // The handshake's probes count their time from here (`handshake_probe_timeout`).
    let _ = WORKER_STARTED.set(Instant::now());
    // First, while the process has one thread: no capability on any thread it will ever have, nor
    // on anything it starts (a no-op unless the miner runs as root). The confinement checks this
    // before the first guest and refuses otherwise.
    #[cfg(target_os = "linux")]
    if let Err(e) = zkminer_witness_sandbox::drop_all_capabilities() {
        eprintln!("zkminer: this worker cannot drop its capabilities ({e}): it runs no guest");
    }
    // Windows: its threads, those running and those to come, closed to every other process of the
    // user, another worker included (`zkminer_prover_protocol::threads`). Re-locked every second,
    // for the loader's own workers, which never run the hook (`threads::keep_threads_locked`):
    // those running before `main`, and those a GPU runtime's `LoadLibrary` starts later, as the
    // risc0 worker's are.
    let witness_execute = std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new(
            zkminer_prover_protocol::WITNESS_EXECUTE_ARG,
        ));
    #[cfg(windows)]
    if let Err(e) =
        zkminer_prover_protocol::threads::keep_threads_locked(std::time::Duration::from_secs(1))
            .and_then(|()| {
                if witness_execute {
                    zkminer_prover_protocol::logon::narrow_default_dacl().map(|_| ())
                } else {
                    Ok(())
                }
            })
    {
        eprintln!("zkminer: this worker could not close its threads to other processes ({e})");
        // A sandboxed execute does not run a guest open to other processes: the miner reads it as
        // a sandbox failure.
        if witness_execute {
            std::process::exit(zkminer_prover_protocol::WitnessExecuteFailure::Sandbox.code());
        }
    }

    // `--witness-execute`: the one-shot sandboxed execute of an SP1 witness job
    // (witness_execute.rs). Before anything can start a thread, read a file or set up logging: on
    // Linux it restricts itself while the process still has one thread. No return.
    if witness_execute {
        witness_execute::execute_main();
    }

    // Started by the SDK as `~/.sp1/bin/zkminer-confined-<server>`: the shim that runs the real
    // `sp1-gpu-server` confined (confinement.rs). Before anything else but the above; it does not
    // return.
    #[cfg(target_os = "linux")]
    confinement::run_if_shim();

    // `--export-guest <name> <path>`: write one of the embedded guests to `path` and print its vkey
    // hash (`bytes32()`), which is the `programId` of an SP1 job for it. For harnesses that submit
    // jobs this worker can serve (crates/zkminer-cli/tests/localnet.rs). Runs SP1's setup on the CPU
    // prover: no GPU or server. Speaks no IPC.
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--export-guest") {
        use sp1_sdk::blocking::{Elf, Prover};
        use sp1_sdk::{HashableKey, ProvingKey};
        let (Some(name), Some(path)) = (args.get(i + 1), args.get(i + 2)) else {
            eprintln!("usage: --export-guest <benchmark program> <path>");
            std::process::exit(2);
        };
        let elf = benchmark_guest(name).unwrap_or_else(|| {
            eprintln!("unknown guest {name:?} (known: the benchmark programs)");
            std::process::exit(2);
        });
        let pk = match sp1_sdk::blocking::ProverClient::builder()
            .cpu()
            .build()
            .setup(Elf::from(elf))
        {
            Ok(pk) => pk,
            Err(e) => {
                eprintln!("setup: {e}");
                std::process::exit(1);
            }
        };
        if let Err(e) = std::fs::write(path, elf) {
            eprintln!("write {path}: {e}");
            std::process::exit(1);
        }
        println!("{}", pk.verifying_key().bytes32());
        return;
    }

    // `--install-bundled-server`: install the server shipped beside this worker and exit. For the
    // Windows miner, before this worker's first start at Low integrity, which cannot write
    // `~/.sp1/bin` (`windows_sandbox::install_sp1_server`). No IPC, GPU, network or guest.
    if args
        .iter()
        .any(|a| a == zkminer_prover_protocol::types::INSTALL_BUNDLED_SERVER_ARG)
    {
        tracing_subscriber::fmt()
            .with_writer(io::stderr)
            .with_env_filter("info")
            .init();
        bundled_server::install_bundled_server();
        if let Some(failure) = bundled_server::install_failure() {
            eprintln!("{failure}");
            std::process::exit(1);
        }
        return;
    }

    // CRITICAL: Save the real stdout FD for IPC before anything can pollute it.
    // The SP1 SDK's gnark CGO library (Go code) may print to stdout (FD 1),
    // which would corrupt the bincode IPC stream. We dup stdout for IPC,
    // then redirect FD 1 to stderr so any stray prints go to the log.
    #[cfg(unix)]
    let ipc_stdout = {
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let stdout_fd = io::stdout().as_raw_fd(); // FD 1
        let ipc_fd = dup_cloexec(stdout_fd).expect("dup(stdout) failed");
        // Redirect FD 1 to stderr (FD 2) so stray prints go to log
        unsafe { libc::dup2(io::stderr().as_raw_fd(), stdout_fd) };
        unsafe { std::fs::File::from_raw_fd(ipc_fd) }
    };
    #[cfg(windows)]
    let ipc_stdout = zkminer_prover_protocol::ipc::take_ipc_stdout();

    init_logging();

    // macOS (ZS4): leave a background launch's scheduling policy, which the server this worker
    // starts would inherit, and run the main thread at user-initiated QoS, while this is the only
    // thread and before any server exists; then the power state the proofs will run in.
    #[cfg(target_os = "macos")]
    {
        let qos =
            metal_start::apply_proving_qos(std::env::var(metal_start::QOS_ENV).ok().as_deref());
        metal_start::log_qos(&qos);
        metal_start::log_power_state("worker start");
        if let Some(why) = hybrid_benchmark_refusal() {
            tracing::warn!("{why}; jobs are still proved, more slowly");
        }
    }

    // macOS (ZS2): the per-worker footprint ceiling the dispatcher hands every Mac worker, enforced
    // on the worker's whole group (it, sp1-gpu-server-metal and its Groth16 helper), and the exit
    // when the dispatcher is gone: there is no cgroup and no PR_SET_PDEATHSIG here. Not watching the
    // parent under `--benchmark`, which runs from a shell that may exit.
    //
    // ZS9: and first, while this process has one thread, have the server it starts create its
    // Metal pipeline states in the background from its first device use (`server_lifecycle`).
    #[cfg(target_os = "macos")]
    server_lifecycle::apply_server_prewarm_env();
    // macOS (ZS3): the operator's SP1_METAL_TIER_SETTINGS is read, and the variable given a value,
    // while this is the only thread, so that choosing the server's settings later only overwrites it.
    #[cfg(target_os = "macos")]
    metal_tier::prepare_environment();
    // macOS (ZS12): `--sp1-metal-memory` reports this Mac's figures and exits, before the guard,
    // the orphan reaper or anything else that acts on processes: it starts nothing.
    #[cfg(target_os = "macos")]
    if args.iter().any(|a| a == metal_report::FLAG) {
        std::process::exit(metal_report::run());
    }
    // macOS (item KS1D-WRK): `--benchmark` by hand follows SP1 on Metal's switch for this Mac as the
    // miner does (on by default only on an M5 Max, not an Ultra, with at least 36 GiB;
    // `ZKMINER_SP1_METAL=1` runs it on any other Mac, `=0` declines). Before the guard, the reapers
    // and the server's install: a declined run starts and touches nothing.
    #[cfg(target_os = "macos")]
    if args.iter().any(|a| a == "--benchmark") {
        // Never beside a running miner: its server listens on the same socket path, so this run's
        // client would prove on the miner's server (within the miner worker's memory ceiling), and
        // the server this run starts would then take the path from the miner's.
        if miner_lock_is_held() {
            eprintln!(
                "BENCHMARK DECLINED: a zkminer (miner or benchmark) holds ~/.zkminer/miner.lock: \
                 stop it first (`zkminer stop`); this run would share its SP1 server"
            );
            std::process::exit(10);
        }
        match metal_device::benchmark_switch_here() {
            Ok(note) => eprintln!("{note}"),
            Err(why) => {
                eprintln!("BENCHMARK DECLINED: {why}");
                std::process::exit(1);
            }
        }
    }
    #[cfg(target_os = "macos")]
    macos_procs::start_guard(!args.iter().any(|a| a == "--benchmark"));

    // Where sp1-gpu-server writes a proof's task counts, for `ProgressPoller`. Set before any server
    // is started: it inherits this process's environment. A server without the feature ignores it.
    // On Linux once the worker's private temporary directory is made (below).
    #[cfg(not(target_os = "linux"))]
    if std::env::var_os(SP1_PROGRESS_FILE_ENV).is_none() {
        std::env::set_var(
            SP1_PROGRESS_FILE_ENV,
            progress_file_in(&std::env::temp_dir()),
        );
    }

    // Which card this worker drives, set by the dispatcher. Read here as well as in the worker loop
    // because the orphan reaping below must be scoped to it: there is one SP1 worker per card now,
    // and each must leave its siblings' servers and sockets alone.
    let our_cuda_device: Option<u32> = std::env::var(CUDA_DEVICE_ID_ENV)
        .ok()
        .and_then(|v| v.trim().parse().ok());
    // macOS (KS1D-WRK): the socket an exit removes once this worker's server is ended.
    #[cfg(target_os = "macos")]
    macos_procs::set_own_socket(own_server_socket(our_cuda_device));

    // Before constructing any CudaProver: never adopt a server whose owner is gone. Without waiting
    // for it to finish exiting: this spends the handshake's budget (`HANDSHAKE_TIMEOUT`), and most
    // workers prove minutes later if at all. `build_prover` waits, when a server is about to start.
    reap_orphaned_gpu_servers(our_cuda_device, Duration::ZERO);
    // On Windows no server outlives its worker to be adopted.
    #[cfg(windows)]
    windows_job::end_children_with_this_process();

    // Likewise before any execute: sweep SP1 native-executor /dev/shm trace rings and memory images
    // orphaned by a worker that died without unlinking (SIGBUS/OOM-kill). Left behind they fill the
    // tmpfs and make every later execute SIGBUS. Runs at every (re)spawn; a no-op where the native
    // executor is not in play (non-Linux, or nothing orphaned).
    reap_orphaned_sp1_shm();

    // Then put the server this release ships in the place the SDK runs it from, before anything
    // runs it: `sp1_usability` probes it, and the SDK would otherwise download upstream's.
    bundled_server::install_bundled_server();

    // Then make a CUDA 12 runtime reachable if the host has one anywhere, so the
    // installed toolkit version stops mattering. Must run BEFORE sp1_usability, which
    // execs sp1-gpu-server and is the authority on whether this actually worked.
    if warmup::drives_cuda() {
        ensure_cuda12_on_library_path();
    } else {
        // The HIP or SYCL build's own libraries (`bundled_server::server_lib_dir`): put them first
        // on the library path the server inherits from this process.
        if let Some(lib) = bundled_server::server_lib_dir() {
            let path = match std::env::var("LD_LIBRARY_PATH") {
                Ok(p) if !p.is_empty() => format!("{}:{p}", lib.display()),
                _ => lib.display().to_string(),
            };
            std::env::set_var("LD_LIBRARY_PATH", path);
            // The SYCL build's Level Zero driver, shipped there: the only one its loader opens, not
            // also a distribution's (see zkminer-prove-risc0's `use_shipped_level_zero_driver`).
            let driver = lib.join("libze_intel_gpu.so.1");
            if driver.is_file() && std::env::var_os("ZE_ENABLE_ALT_DRIVERS").is_none() {
                std::env::set_var("ZE_ENABLE_ALT_DRIVERS", driver);
            }
        }
    }

    // Windows: a build's own DLLs (the MSVC runtime; HIP's or SYCL's runtime) are in its
    // `<name>-lib/` (`bundled_server::server_lib_dir`: shipped beside this worker, used in place, else
    // beside the installed server), which goes first on the PATH the server inherits: Windows looks
    // there for a DLL that is not beside the executable. Only the installed server's directory was
    // looked at, which nothing creates since the shipped one stopped being copied there: a fresh
    // install never loaded the shipped runtime, and an old copy left there shadowed the new one.
    // The rest of that PATH is the server's own directory and the system's, never the operator's
    // (`server_search_path`).
    #[cfg(windows)]
    {
        let server_dir = warmup::server_path()
            .ok()
            .and_then(|server| server.parent().map(std::path::Path::to_path_buf));
        let dirs = server_search_path(
            bundled_server::server_lib_dir(),
            server_dir,
            zkminer_prover_protocol::trust::system_directory().ok(),
        );
        if let Ok(path) = std::env::join_paths(dirs) {
            std::env::set_var("PATH", path);
        }
    }
    // And this worker's current directory, which the server inherits and where Windows looks for a
    // DLL before PATH, is one of the server's own (`bundled_server::server_current_dir`), never the
    // folder the miner was started from. Nothing here names a file relative to it: the miner passes
    // absolute paths.
    #[cfg(windows)]
    match bundled_server::server_current_dir() {
        Some(dir) => match std::env::set_current_dir(&dir) {
            Ok(()) => tracing::debug!("current directory {}", dir.display()),
            Err(e) => tracing::warn!(
                "cannot make {} the current directory ({e}): the server may load a DLL from {}",
                dir.display(),
                std::env::current_dir()
                    .map(|d| d.display().to_string())
                    .unwrap_or_default()
            ),
        },
        None => tracing::warn!(
            "no directory of the server's to make the current one: the server may load a DLL from {}",
            std::env::current_dir()
                .map(|d| d.display().to_string())
                .unwrap_or_default()
        ),
    }

    // `--install-artifacts`: what a `Warmup` installs in the user's profile (the server above, the
    // Groth16 circuit artifacts, the stripped circuit), answered as a `Warmup` is, then exit. For the
    // Windows miner, at its own integrity, before a Low-integrity worker's warm-up. No GPU, no guest.
    if args
        .iter()
        .any(|a| a == zkminer_prover_protocol::types::INSTALL_ARTIFACTS_ARG)
    {
        std::process::exit(install_artifacts(ipc_stdout));
    }

    // Workers that run requester guests are confined, and so is their server (confinement.rs): a
    // private temporary directory, named by TMPDIR from here on, and for a worker that proves, the
    // SDK's server started through the confining shim. While the process has one thread.
    #[cfg(target_os = "linux")]
    {
        confinement::prepare();
        // The progress file in that directory: the one place both this worker and its confined
        // server may write, and no other user can. Not in the shared temporary directory, which
        // neither reaches once confined and where another user could make the name first. An
        // inherited value is replaced too: no other place is one both reach.
        if let Some(dir) = confinement::private_tmp() {
            std::env::set_var(SP1_PROGRESS_FILE_ENV, progress_file_in(dir));
        }
        if !sp1_measure_only() {
            if let Err(e) = confinement::route_server_through_shim(our_cuda_device) {
                tracing::error!(
                    "cannot start sp1-gpu-server through its confinement ({e}): this worker will \
                     start no server"
                );
                // So the handshake declines SP1 (`sp1_usability`), before any job is claimed.
                let _ = SERVER_ROUTE_FAILURE.set(e);
            }
        }
    }

    // Windows: a directory of this worker's own for its server's proofs' files, and the shared one
    // for the final wrap's caches, named before any server starts (`server_shm`). Without them the
    // server would use a `\dev\shm` folder at the current drive's root, which any local account
    // may create.
    #[cfg(windows)]
    let server_dir = if sp1_measure_only() {
        None
    } else {
        server_shm::name_the_server_dirs()
    };

    // Direct benchmark mode: run benchmarks and print results to stderr (stdout is redirected).
    if std::env::args().any(|a| a == "--benchmark") {
        // Honour the assigned device here too. Without this, benchmarking card 1 by hand silently
        // measured card 0 — a figure that is then persisted as that card's.
        std::process::exit(run_benchmarks_by_hand(our_cuda_device));
    }

    // The descriptor must close with the process and not before: the host reads the EOF as this
    // worker having died and asks at once how it died (`died_of_host_oom`), so a descriptor closed
    // while it is still exiting gets the answer "still running". The loop keeps it in `IPC_OUT`, a
    // static, which is never dropped.
    let result = run_worker_loop(ipc_stdout);
    // Windows: the server's directory goes with this worker (what its ending server still holds
    // is left to the next worker's sweep).
    #[cfg(windows)]
    if let Some(dir) = &server_dir {
        server_shm::remove_own_dir(dir);
    }
    // macOS (KS1D-WRK): the loop dropped the server (`kill_on_drop`'s SIGKILL), which leaves its
    // socket in /tmp; remove it when it is ours.
    #[cfg(target_os = "macos")]
    if let Some(socket) = macos_procs::remove_own_socket_if_ours() {
        tracing::info!("removed the server's socket {}", socket.display());
    }
    if let Err(e) = result {
        // Said, and answered, when it was decided.
        if e.is::<HandshakeDeclined>() {
            std::process::exit(zkminer_prover_protocol::types::WORKER_EXIT_DECLINED);
        }
        tracing::error!("Worker fatal error: {e}");
        std::process::exit(if e.is::<ServerLost>() {
            zkminer_prover_protocol::types::WORKER_EXIT_SERVER_LOST
        } else {
            1
        });
    }
}

/// macOS: whether a zkminer of this user holds `~/.zkminer/miner.lock` (`zkminer run`, or
/// `zkminer benchmark`, for their whole lives). Probed by trying the lock and letting it go at once,
/// as `zkminer doctor` does; a lock that cannot be opened is not taken for a running miner.
#[cfg(target_os = "macos")]
fn miner_lock_is_held() -> bool {
    let Some(home) = std::env::var_os("HOME") else {
        return false;
    };
    let path = std::path::Path::new(&home).join(".zkminer/miner.lock");
    match std::fs::OpenOptions::new().write(true).open(&path) {
        Ok(f) => matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
        Err(_) => false,
    }
}

/// `--benchmark`: the warm-up and suite the miner would send, then the zkOP/s score, printing a row per program
/// to stderr. Returns the exit code,
/// which is non-zero unless every program produced its row, so a script can tell.
///
/// On a Mac only (SP1 Metal port ZS4, [`ZS4_BENCH_RULES`]): `BENCH_ONLY=<name>` runs the warm-up
/// and that one program of it (or only the score, for `zkop-mix`; only the warm-up, for
/// `fibonacci`), and a failed warm-up fails the run (the RISC Zero worker's W10-BENCH rule). Off a
/// Mac the warm-up's result is discarded, failure included, and `BENCH_ONLY` is not read, as before.
fn run_benchmarks_by_hand(device: Option<u32>) -> i32 {
    let only = bench_only();
    if let Some(only) = &only {
        if !bench_only_is_known(only) {
            eprintln!(
                "{BENCH_ONLY_ENV}={only} names no benchmark program; use one of: {}",
                bench_only_names().join(", ")
            );
            return 2;
        }
    }
    if let Some(knob) = force_fail_knob() {
        eprintln!(
            "WARNING: {FORCE_FAIL_ENV}={knob} is set: the named steps fail on purpose (a test aid; \
             unset it)"
        );
    }
    // R2: a benchmark of the bring-up hybrid (CPU compress) is not this Mac's SP1 speed.
    if let Some(why) = hybrid_benchmark_refusal() {
        eprintln!("BENCHMARK REFUSED: {why}");
        return 1;
    }
    #[cfg(target_os = "macos")]
    {
        let power = metal_start::log_power_state("benchmark start");
        eprintln!("Power state: {}", metal_start::describe(&power));
        if let Some(why) = power.reduced() {
            eprintln!("WARNING: {why}: these results are below this Mac's full proving speed");
        }
    }
    // Dropped before returning. That also ends the server, which must not outlive this process: with
    // no dispatcher to sweep its process group, nothing else would.
    let mut held = ServerHolders::new();
    let prover = match build_prover(device) {
        Ok(prover) => held.prover.insert(prover),
        Err(message) => {
            tracing::error!("{message}");
            return 1;
        }
    };
    if let Err(e) = confine_worker(true) {
        tracing::error!("cannot confine this worker, so it proves nothing: {e}");
        return 1;
    }
    canary_or_decline(&*prover);
    // Discarded, as under a host: see `warmup_spec`. Its failure fails the run.
    let warmup = [zkminer_prover_protocol::warmup_spec()];
    let warmed = run_benchmarks(prover, &mut held.benchmark_keys, &warmup, &mut |_, _, _| {});
    let mut run = if ZS4_BENCH_RULES && warmed.server_lost.is_some() {
        BenchmarkRun {
            results: Vec::new(),
            failed: warmed.failed,
            server_lost: warmed.server_lost,
            out_of_memory: warmed.out_of_memory,
        }
    } else if ZS4_BENCH_RULES && !warmed.failed.is_empty() {
        BenchmarkRun {
            results: Vec::new(),
            failed: warmed
                .failed
                .into_iter()
                .map(|f| format!("warm-up {f}"))
                .collect(),
            server_lost: None,
            out_of_memory: warmed.out_of_memory,
        }
    } else if only
        .as_deref()
        .is_some_and(|o| o.eq_ignore_ascii_case(zkminer_prover_protocol::BENCH_WARMUP))
    {
        // The warm-up alone (the smoke test's one proof): its row is the result.
        warmed
    } else {
        let programs: Vec<BenchmarkProgramSpec> =
            zkminer_prover_protocol::benchmark_suite(BACKEND_SP1)
                .into_iter()
                .filter(|p| {
                    only.as_deref()
                        .is_none_or(|o| p.name.eq_ignore_ascii_case(o))
                })
                .collect();
        let mut run = run_benchmarks(
            prover,
            &mut held.benchmark_keys,
            &programs,
            &mut |_, _, _| {},
        );
        let score = only
            .as_deref()
            .is_none_or(|o| o.eq_ignore_ascii_case(BENCH_ZKOP_MIX));
        if score && run.server_lost.is_none() {
            score_zkop_mix(prover, &mut held.benchmark_keys, &mut run);
        }
        run
    };
    for r in &run.results {
        eprintln!(
            "{:<16} {:>12} cycles  {:>8.2}s  {:>12.0} c/s  weight={:.2}  precompile={}",
            r.program_name, r.cycles, r.duration_secs, r.throughput, r.weight, r.precompile,
        );
    }
    for failure in &run.failed {
        eprintln!("FAILED {failure}");
    }
    drop(held);
    // macOS (KS1D-WRK): the server's socket, left by its SIGKILL, when it is ours.
    #[cfg(target_os = "macos")]
    let _ = macos_procs::remove_own_socket_if_ours();
    if let Some(lost) = run.server_lost.take() {
        eprintln!("FAILED: {lost}");
        return zkminer_prover_protocol::types::WORKER_EXIT_SERVER_LOST;
    }
    if run.failed.is_empty() && !run.results.is_empty() {
        0
    } else {
        if ZS4_BENCH_RULES {
            eprintln!(
                "BENCHMARK FAILED: {} did not prove and verify",
                if run.failed.is_empty() {
                    "nothing".to_string()
                } else {
                    run.failed
                        .iter()
                        .map(|f| f.split(':').next().unwrap_or(f).to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
        }
        1
    }
}

/// Whether the worker runs SP1 Metal port ZS4's benchmark rules: on a Mac only, so the Linux,
/// Windows and CUDA SP1 worker behaves as before. They are `BENCH_ONLY` (exit 2 on an unknown
/// name), a failed warm-up failing `--benchmark` with a `BENCHMARK FAILED: ...` line, and the
/// `ZKMINER_TEST_FORCE_FAIL` test aid ([`FORCE_FAIL_ENV`]).
const ZS4_BENCH_RULES: bool = cfg!(target_os = "macos");

/// `BENCH_ONLY`, when set and not blank, on a Mac ([`ZS4_BENCH_RULES`]); `None` elsewhere.
fn bench_only() -> Option<String> {
    if !ZS4_BENCH_RULES {
        return None;
    }
    std::env::var(BENCH_ONLY_ENV)
        .ok()
        .filter(|o| !o.trim().is_empty())
}

/// The variable `--benchmark` reads to run one program (as the RISC Zero worker's).
const BENCH_ONLY_ENV: &str = "BENCH_ONLY";

/// The names `BENCH_ONLY` accepts: the warm-up's program, the suite's and the zkOP/s score's.
fn bench_only_names() -> Vec<String> {
    let mut names = vec![zkminer_prover_protocol::BENCH_WARMUP.to_string()];
    names.extend(
        zkminer_prover_protocol::benchmark_suite(BACKEND_SP1)
            .into_iter()
            .map(|p| p.name),
    );
    names.push(BENCH_ZKOP_MIX.to_string());
    names
}

/// Whether `BENCH_ONLY=<only>` names something `--benchmark` runs (case-insensitive, as it matches).
fn bench_only_is_known(only: &str) -> bool {
    bench_only_names()
        .iter()
        .any(|n| n.eq_ignore_ascii_case(only.trim()))
}

/// Test aid (SP1 Metal port ZS4; the RISC Zero worker's W10-BENCH knob, same name and values):
/// `ZKMINER_TEST_FORCE_FAIL=<what>[,<what>...]` makes the named benchmark step fail before it touches
/// the GPU, so the miner's handling of a broken SP1 worker can be checked on a working Mac. `warmup`
/// fails the IPC `Warmup` and the warm-up proof (`fibonacci`); a program name (`memory-merkle`,
/// `zkop-mix`, ...) fails that benchmark program. Nothing on the job path (`Prove`, `Execute`) reads
/// it. Read on a Mac only ([`ZS4_BENCH_RULES`]): elsewhere it is ignored, as before ZS4.
const FORCE_FAIL_ENV: &str = "ZKMINER_TEST_FORCE_FAIL";

fn force_fail_knob() -> Option<String> {
    if !ZS4_BENCH_RULES {
        return None;
    }
    std::env::var(FORCE_FAIL_ENV).ok()
}

/// Why `what` must fail under the knob value `knob`, or `None`.
fn forced_failure_in(knob: Option<&str>, what: &str) -> Option<String> {
    knob?
        .split(',')
        .any(|w| w.trim().eq_ignore_ascii_case(what))
        .then(|| format!("forced failure ({FORCE_FAIL_ENV}={what})"))
}

/// The forced failure of benchmark program `name` (the warm-up's also under `warmup`).
fn forced_benchmark_failure(knob: Option<&str>, name: &str) -> Option<String> {
    forced_failure_in(knob, name).or_else(|| {
        (name == zkminer_prover_protocol::BENCH_WARMUP)
            .then(|| forced_failure_in(knob, "warmup"))
            .flatten()
    })
}

/// The SP1 fork's variable that makes the Metal server the bring-up hybrid (Metal core, CPU
/// compress, shrink and wrap: sp1-gpu `prover_components/src/hybrid.rs`, PLAN V2).
const SP1_METAL_HYBRID_ENV: &str = "SP1_METAL_HYBRID";

/// Why this worker must not benchmark, or `None`: on a Mac, with `SP1_METAL_HYBRID` asking the server
/// for the hybrid (the fork's rule: `1` or `true`). The benchmark times execution, core and the
/// compress tree (`stark_secs`, PLAN E9), and the hybrid's CPU compress alone is slower than the
/// whole Metal proof (`zkop-mix`: 441 s on the CPU against 23.5 s on Metal), so its figure would price
/// every job wrong. Benchmarks run only with Metal compress (PLAN R2, ZS4). Never elsewhere: no other
/// server reads the variable.
fn hybrid_benchmark_refusal() -> Option<String> {
    hybrid_refusal_for(
        cfg!(target_os = "macos"),
        std::env::var(SP1_METAL_HYBRID_ENV).ok().as_deref(),
    )
}

fn hybrid_refusal_for(macos: bool, value: Option<&str>) -> Option<String> {
    (macos && matches!(value.map(str::trim), Some("1" | "true"))).then(|| {
        format!(
            "{SP1_METAL_HYBRID_ENV}={} makes the SP1 server the bring-up hybrid, whose compress runs \
             on the CPU: a benchmark of it is not this Mac's SP1 speed and is not run (unset it)",
            value.unwrap_or_default().trim()
        )
    })
}

/// The power state a benchmark row reports (`BenchmarkEntry::power_state`): on a Mac, read now;
/// elsewhere, and with `ZKMINER_POWER_STATE_IN_BENCH=0`, none.
fn bench_power_state() -> Option<zkminer_prover_protocol::BenchPowerState> {
    if zkminer_prover_protocol::power_state_in_bench_off() {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        Some(metal_start::power_state())
    }
    #[cfg(windows)]
    {
        zkminer_prover_protocol::types::windows_power_state()
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        None
    }
}

/// The power state over a whole benchmark proof: the reading before it merged with one now, with a
/// warning when it was reduced (as the RISC Zero Metal worker's W7-M11 rows).
fn bench_power_state_over(
    name: &str,
    before: Option<zkminer_prover_protocol::BenchPowerState>,
) -> Option<zkminer_prover_protocol::BenchPowerState> {
    let power_state = match (before, bench_power_state()) {
        (Some(a), Some(b)) => Some(a.merge(b)),
        (a, b) => a.or(b),
    };
    if let Some(why) = power_state.and_then(|p| p.reduced()) {
        tracing::warn!(
            "{name}: measured in reduced power ({why}); the host prices it as measured and advises \
             a re-benchmark once the Mac is back at full power (a thermal mark is informational)"
        );
    }
    power_state
}

/// How long `build_prover` waits for an orphaned server it killed to finish exiting.
///
/// Well past what was measured, 1.35 s at 29 GB, which is ~20 GB/s. It only runs out on a server
/// stuck in the kernel, typically in a GPU driver, and then the socket is already unlinked, so the
/// new server is still the one reached. This runs ahead of the first proof, not in the handshake.
const ORPHAN_EXIT_WAIT: Duration = Duration::from_secs(10);

/// Build the prover, turning a PANIC into a decline.
///
/// The SDK ends `build()` with `.expect("Failed to create the CUDA prover impl")`, so anything that
/// stops `sp1-gpu-server` coming up kills this process outright. The dispatcher then sees only EOF
/// and reads it as worker ill-health: it excludes a slot, burns a retry, respawns, and does it all
/// again on the next job. But the commonest cause is categorical, not transient — the server
/// refuses a card below its hard VRAM floor — upstream's reads "Unsupported GPU memory: 20, must be
/// at least 24GB"; the fork this repo pins lowers it to 16 — which will be just as true next time.
///
/// Catching it lets us answer the protocol properly. `WORKER_DECLINED` is the dispatcher's existing
/// signal for "I spoke to you, and I cannot prove here": at the handshake or a respawn it stops the
/// backend being advertised on this slot. In the answer to a Prove or a Benchmark, where this is
/// called, nothing reads it yet, and it is a plain error.
///
/// `AssertUnwindSafe` is sound here because the panic path leaves nothing of ours half-written: the
/// prover slot is still `None` (we only assign on success), and the SDK's own state dies with the
/// server it failed to reach.
///
/// The server runs requester guests (every proof executes its guest there), so it is never started
/// unconfined: the SDK starts it through the confining shim (`confinement`), and this refuses to
/// build a prover otherwise. It is built before the worker confines itself (which takes `connect`
/// away), so a worker that is already confined cannot start one: a fresh worker does. A server the SDK
/// would download first (absent, or another version) is refused too, in so many words.
/// The likely cause [`build_prover`] names when the SDK could not reach `sp1-gpu-server`. Off a Mac,
/// the CUDA server's VRAM floor. On a Mac (SP1 Metal port ZS10) there is no VRAM floor: the Metal
/// server refuses a too-small budget in words of its own at Setup (after this). What fails here is
/// a server that did not come up or answer: one ended while it started (a warm-up or a planned
/// restart retires it), one macOS killed (a quarantined copy), or one that died at start.
#[cfg(not(target_os = "macos"))]
const BUILD_FAILURE_CAUSE: &str = "The most likely cause is a card below sp1-gpu-server's hard \
     VRAM floor (16 GB in the pinned fork, 24 GB upstream), which no proving option can change.";
#[cfg(target_os = "macos")]
const BUILD_FAILURE_CAUSE: &str = "sp1-gpu-server-metal did not come up or did not answer: it was \
     ended while it started (a warm-up or a planned restart does that, and the next start is \
     normal), macOS killed it (a copy still marked com.apple.quarantine: xattr -l \
     ~/.sp1/bin/sp1-gpu-server-metal), or it failed at start (its output just above says why).";

#[cfg(test)]
mod zs10_build_failure_tests {
    use super::BUILD_FAILURE_CAUSE;

    /// ZS10: a Mac is never told about a VRAM floor it does not have; other hosts keep the old text.
    #[test]
    fn the_build_failure_cause_fits_the_host() {
        if cfg!(target_os = "macos") {
            assert!(!BUILD_FAILURE_CAUSE.contains("VRAM"));
            assert!(BUILD_FAILURE_CAUSE.contains("sp1-gpu-server-metal"));
            assert!(BUILD_FAILURE_CAUSE.contains("com.apple.quarantine"));
        } else {
            assert_eq!(
                BUILD_FAILURE_CAUSE,
                "The most likely cause is a card below sp1-gpu-server's hard VRAM floor (16 GB in \
                 the pinned fork, 24 GB upstream), which no proving option can change."
            );
        }
    }
}

fn build_prover(
    cuda_device_id: Option<u32>,
) -> std::result::Result<sp1_sdk::blocking::CudaProver, String> {
    if network_denied() {
        return Err(
            "this worker is confined (it has run a requester's guest), so it can start no \
             sp1-gpu-server: a fresh worker does"
                .to_string(),
        );
    }
    #[cfg(target_os = "linux")]
    confinement::server_routed_through_shim().map_err(|e| {
        format!("sp1-gpu-server would not run confined, so this worker starts none: {e}")
    })?;
    server_needs_no_download()?;
    reap_orphaned_gpu_servers(cuda_device_id, ORPHAN_EXIT_WAIT);
    // Windows: a name for the server's pipe that nobody can have taken (`server_pipe`), new for
    // this start: the SDK's client reads it below, and the server it starts inherits it.
    #[cfg(windows)]
    server_pipe::name_the_next_server().map_err(|e| {
        format!(
            "sp1-gpu-server's pipe has no name of its own, so this worker starts no server: {e}"
        )
    })?;
    // macOS (ZS3): the server's settings from the memory available now, read after the reaper has
    // returned so a dying orphan's memory is not counted as free, and passed to the server through
    // `SP1_METAL_TIER_SETTINGS`. A refusal starts no server.
    #[cfg(target_os = "macos")]
    metal_tier::choose_for_server_start()?;
    // KS1F: the SDK's panic is caught here and reported as this function's error, with its text
    // and place; the default panic hook's own lines ("thread 'sp1-server-prewarm' panicked at
    // .../builder.rs:117 ... Connection refused", ZS10 U2) would only repeat it on stderr.
    quiet_caught_sdk_build_panics();
    IN_SDK_BUILD.with(|c| c.set(true));
    SDK_BUILD_PANIC_AT.with(|c| c.borrow_mut().take());
    let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tracing::info!("Initializing SP1 CUDA prover...");
        let builder = sp1_sdk::blocking::ProverClient::builder().cuda();
        let builder = match cuda_device_id {
            Some(id) => builder.with_device_id(id),
            None => builder,
        };
        builder.build()
    }));
    IN_SDK_BUILD.with(|c| c.set(false));
    let built = built.map_err(|e| {
        let detail =
            sdk_build_panic_detail(&*e, SDK_BUILD_PANIC_AT.with(|c| c.borrow_mut().take()));
        format!(
            "{}: could not initialise the SP1 CUDA prover on device {}: {detail}. {}",
            zkminer_prover_protocol::types::WORKER_DECLINED,
            cuda_device_id
                .map(|d| d.to_string())
                .unwrap_or_else(|| "default".to_string()),
            BUILD_FAILURE_CAUSE,
        )
    });
    // macOS (ZS3): the choice recorded the setting for the check before a CPU prover is built
    // beside the server; a start that failed after it leaves none running.
    #[cfg(target_os = "macos")]
    if built.is_err() {
        metal_tier::server_ended();
    }
    built
}

thread_local! {
    /// Set while this thread runs the SDK's `build()` in [`build_prover`], which catches a panic
    /// there and reports it as its error (KS1F).
    static IN_SDK_BUILD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Where that panic happened (`file:line`), for the error.
    static SDK_BUILD_PANIC_AT: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Install, once, a panic hook that prints nothing for a panic [`build_prover`] catches (on a
/// thread inside the SDK's `build()`, [`IN_SDK_BUILD`]) and records its place instead; every other
/// panic goes to the hook that was there before (the default one), unchanged.
///
/// Why (KS1F; ZS10 U2): the SDK ends `build()` with `.expect("Failed to create the CUDA prover
/// impl")`. When the server is ended while it starts (the prewarm given up for a warm-up, a planned
/// restart) or fails to come up, that panic is caught and turned into `build_prover`'s error, which
/// the caller logs (at info for a prewarm given up on, as the normal path it is). The default hook
/// printed three more lines first, "thread 'sp1-server-prewarm' panicked at …builder.rs:117 …
/// Connection refused" and the backtrace note, which the miner relays as WARN lines: an alarm for a
/// path that recovers by itself. The fork is not changed; nothing is lost (the text and place are
/// in the error).
fn quiet_caught_sdk_build_panics() {
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if IN_SDK_BUILD.with(std::cell::Cell::get) {
                let at = info
                    .location()
                    .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
                SDK_BUILD_PANIC_AT.with(|c| *c.borrow_mut() = at);
                return;
            }
            previous(info);
        }));
    });
}

/// The text of a panic [`build_prover`] caught, with its place when the hook recorded one.
fn sdk_build_panic_detail(payload: &(dyn std::any::Any + Send), at: Option<String>) -> String {
    let text = payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic with no message".to_string());
    match at {
        Some(at) => format!("{text} (panicked at {at})"),
        None => text,
    }
}

#[cfg(all(test, windows))]
mod windows_manifest_tests {
    /// This test program, linked by the crate's build script as the worker is, embeds the manifest
    /// and runs with UTF-8 as its code page.
    #[test]
    fn this_worker_embeds_the_windows_manifest() {
        zkminer_prover_protocol::windows_program::this_program_runs_as_built().unwrap();
    }
}

#[cfg(test)]
mod ks1f_build_panic_tests {
    use super::*;

    /// Child half of [`a_caught_sdk_build_panic_prints_nothing_and_others_still_do`]: inert unless
    /// `KS1F_PANIC_CHILD` is set. One panic inside the build window (caught, quiet, its place
    /// recorded), then one outside it (the default hook's lines).
    #[test]
    fn ks1f_panic_child() {
        if std::env::var_os("KS1F_PANIC_CHILD").is_none() {
            return;
        }
        quiet_caught_sdk_build_panics();
        let caught = std::thread::Builder::new()
            .name("sp1-server-prewarm".to_string())
            .spawn(|| {
                IN_SDK_BUILD.with(|c| c.set(true));
                let r =
                    std::panic::catch_unwind(|| -> u32 { panic!("ks1f-quiet Connection refused") });
                IN_SDK_BUILD.with(|c| c.set(false));
                let e = r.unwrap_err();
                sdk_build_panic_detail(&*e, SDK_BUILD_PANIC_AT.with(|c| c.borrow_mut().take()))
            })
            .unwrap()
            .join()
            .unwrap();
        println!("detail={caught}");
        let _ = std::thread::spawn(|| panic!("ks1f-loud")).join();
    }

    /// KS1F: the panic `build_prover` catches prints nothing on stderr and its error carries the
    /// text and the place; a panic anywhere else still prints the default hook's lines.
    #[test]
    fn a_caught_sdk_build_panic_prints_nothing_and_others_still_do() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ks1f_build_panic_tests::ks1f_panic_child",
                "--nocapture",
            ])
            .env("KS1F_PANIC_CHILD", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let all = format!("{stdout}{stderr}");
        assert!(
            stdout.contains("detail=ks1f-quiet Connection refused (panicked at ")
                && stdout.contains("main.rs:"),
            "{all}"
        );
        assert!(!all.contains("thread 'sp1-server-prewarm'"), "{all}");
        assert!(
            all.contains("ks1f-loud"),
            "the other panic is still printed: {all}"
        );
    }

    #[test]
    fn the_detail_is_the_text_and_the_place() {
        let s: Box<dyn std::any::Any + Send> = Box::new("Failed to create the CUDA prover impl");
        assert_eq!(
            sdk_build_panic_detail(&*s, Some("builder.rs:117:48".into())),
            "Failed to create the CUDA prover impl (panicked at builder.rs:117:48)"
        );
        let s: Box<dyn std::any::Any + Send> = Box::new(String::from("x"));
        assert_eq!(sdk_build_panic_detail(&*s, None), "x");
        let s: Box<dyn std::any::Any + Send> = Box::new(7u8);
        assert_eq!(sdk_build_panic_detail(&*s, None), "panic with no message");
    }
}

/// The background start of the handshake (macOS, ZS9; `server_lifecycle`): the server, then the
/// embedded Fibonacci guest's key set up and destroyed again ([`probe_server`]), which builds the
/// server's prover (its sizing, the tier settings it reads at its first `Setup`, its trace buffers)
/// and creates the pipeline states that setup needs, beside the ones `SP1_METAL_PREWARM` creates.
/// No requester's guest has a part in it.
///
/// A server whose device has failed is ended at once (SEC1 S6: it would keep every block it frees
/// and fail every job); the first command that needs a server then starts a fresh one. Any other
/// setup error (on a Mac below the 24 GB tier, the server's clean refusal) is left to that command,
/// which reports it as it always has.
#[cfg(target_os = "macos")]
fn prewarm_server(
    cuda_device_id: Option<u32>,
    given_up: &std::sync::atomic::AtomicBool,
) -> Option<sp1_sdk::blocking::CudaProver> {
    use std::sync::atomic::Ordering;
    let started = Instant::now();
    let prover = match build_prover(cuda_device_id) {
        Ok(prover) => prover,
        Err(message) if given_up.load(Ordering::SeqCst) => {
            tracing::info!("SP1 server prewarm given up on while its server started ({message})");
            return None;
        }
        Err(message) => {
            // macOS (ZS3d fix round 2): a refusal while paused for memory is the pause working.
            #[cfg(target_os = "macos")]
            if metal_tier::is_paused_refusal(&message) {
                tracing::info!("SP1 server prewarm: no server while paused ({message})");
                return None;
            }
            tracing::warn!("SP1 server prewarm: no server ({message})");
            return None;
        }
    };
    let up = started.elapsed();
    let probe = probe_server(&prover);
    // Given up on (`Prewarm::abandon`): its server was ended under it, which is no failure. What
    // it built is discarded by the caller.
    if given_up.load(Ordering::SeqCst) {
        return Some(prover);
    }
    match probe {
        ServerProbe::Healthy => {
            tracing::info!(
                "SP1 server prewarm: server up in {:.1}s, prover built and a key set up in {:.1}s",
                up.as_secs_f64(),
                (started.elapsed() - up).as_secs_f64()
            );
            Some(prover)
        }
        ServerProbe::DeviceFailed(found) => {
            tracing::error!(
                "SP1 server prewarm: the server's Metal device failed ({found}); ending that server"
            );
            let servers = server_lifecycle::server_processes(macos_procs::SERVER_NAME_PREFIX);
            drop_on_runtime(prover);
            let left = server_lifecycle::end_processes(&servers, server_lifecycle::RETIRE_WAIT);
            unlink_socket_of_dying_server(&left);
            metal_tier::server_ended();
            None
        }
        ServerProbe::Other(text) => {
            tracing::warn!("SP1 server prewarm: the server is up but its setup failed: {text}");
            Some(prover)
        }
    }
}

/// Start the background prewarm ([`prewarm_server`]) if this worker should have one now (macOS,
/// ZS9): a persistent, proving worker with the prewarm on, no server and no prewarm pending, and
/// a host that has the prewarmed server's footprint available beyond the reserve, read now
/// (`server_lifecycle::prewarm_fits`). `when` is logged; a skip is logged at info when `loud`
/// (the handshake, after a warm-up) and at debug otherwise (every `Execute`).
#[cfg(target_os = "macos")]
fn start_prewarm(
    held: &ServerHolders,
    prewarm: &mut server_lifecycle::Prewarm<sp1_sdk::blocking::CudaProver>,
    lifecycle: server_lifecycle::Lifecycle,
    cuda_device_id: Option<u32>,
    when: &str,
    loud: bool,
) {
    if prewarm.is_pending()
        || held.prover.is_some()
        || !held.pk_cache.is_empty()
        || !held.benchmark_keys.is_empty()
        || !server_lifecycle::prewarm_at_handshake(
            lifecycle,
            server_lifecycle::prewarm_enabled(),
            sp1_measure_only(),
        )
    {
        return;
    }
    // ZS11: not while paused for memory: the pause's end prewarms (a start refused as paused would
    // stay pending and keep that prewarm from coming).
    if metal_tier::paused_now() {
        tracing::info!(
            "SP1 server prewarm ({when}) not started: paused for memory; it starts when the pause \
             ends"
        );
        return;
    }
    // ZS11: the memory this start is about to take (the footprint of the largest setting it may
    // start with), for a RISC Zero proof the dispatcher admits before it has: kept until the start
    // has ended. Written BEFORE the busy marker is read (fix round 1): the dispatcher writes its
    // busy marker before it reads this one, so of the two at least one sees the other.
    let starting = metal_coexist::Starting::begin(
        metal_coexist::starting_bytes(metal_tier::largest_start_setting()),
        when,
    );
    // ZS11: not while RISC Zero work holds the Apple GPU (the dispatcher's busy marker): that work
    // was admitted with the memory this server would take. Deferred to the idle loop, which starts
    // it once the GPU is free (`prewarm_if_deferred`); the starting marker goes with `starting`.
    if let Some(busy) = metal_coexist::gpu_busy() {
        drop(starting);
        metal_coexist::defer();
        tracing::info!(
            "SP1 server prewarm ({when}) deferred: {busy}; it starts when that work has ended"
        );
        return;
    }
    match server_lifecycle::prewarm_fits(server_lifecycle::available_bytes()) {
        Ok(available) => {
            tracing::info!(
                "SP1 server prewarm ({when}): starting the server in the background ({:.1} GiB \
                 available)",
                available as f64 / (1u64 << 30) as f64
            );
            prewarm.start(
                move |given_up| {
                    let _starting = starting;
                    prewarm_server(cuda_device_id, given_up)
                },
                drop_on_runtime::<sp1_sdk::blocking::CudaProver>,
                end_server_processes,
            );
        }
        Err(why) if loud => tracing::info!(
            "SP1 server prewarm ({when}) skipped: {why}; the server starts with the first job"
        ),
        Err(why) => tracing::debug!("SP1 server prewarm ({when}) skipped: {why}"),
    }
}

/// The idle loop's half of ZS11's deferral: a background server start that `start_prewarm` skipped
/// because RISC Zero work held the Apple GPU starts once the GPU is free (and is deferred again
/// while it is not). `start_prewarm` still applies its other conditions: a server already up, a job
/// that started one meanwhile, the memory available.
#[cfg(target_os = "macos")]
fn prewarm_if_deferred(
    held: &ServerHolders,
    prewarm: &mut server_lifecycle::Prewarm<sp1_sdk::blocking::CudaProver>,
    lifecycle: server_lifecycle::Lifecycle,
    cuda_device_id: Option<u32>,
) {
    if !metal_coexist::take_deferred() {
        return;
    }
    if metal_coexist::gpu_busy().is_some() {
        metal_coexist::defer();
        return;
    }
    start_prewarm(
        held,
        prewarm,
        lifecycle,
        cuda_device_id,
        "after the RISC Zero work ended",
        true,
    );
}

/// Before a proving worker builds its CPU prover (`Execute` / `ProgramId`, `building`: it has none
/// yet; macOS, ZS3): flag it ([`metal_tier::cpu_prover_coming`]), so that a server start from now on
/// counts its 7 GiB, and when the server that is up or starting was chosen without it and the two
/// do not fit together, end that server now, between jobs (a planned restart: the next start, the
/// prewarm that follows or the next `Prove`, chooses again with the CPU prover counted). The CPU
/// command is then answered, not refused: a refusal reaches the dispatcher's `Execute` path as an
/// untyped error, which blacklists the job.
#[cfg(target_os = "macos")]
fn make_room_for_cpu_prover(
    held: &mut ServerHolders,
    prewarm: &mut server_lifecycle::Prewarm<sp1_sdk::blocking::CudaProver>,
    building: bool,
) {
    if !building {
        return;
    }
    let server_up = prewarm.is_pending()
        || held.prover.is_some()
        || !held.pk_cache.is_empty()
        || !held.benchmark_keys.is_empty();
    if let Err(why) = metal_tier::cpu_prover_coming(server_up) {
        tracing::warn!(
            "SP1 Metal: ending this worker's server before its CPU prover is built: {why}"
        );
        prewarm.abandon("the CPU prover does not fit beside its server");
        retire_server(held, "the CPU prover does not fit beside it");
    }
}

/// Before a `Prove` (macOS, ZS13b, owner option (c)): read what the dispatcher told about this
/// proof (its guest marker, `metal_coexist::guest`: the guest's memory and, fix round 1, whether
/// it was admitted at `2^27`'s charge only) and hand it to the tier choice
/// ([`metal_tier::guest_coming`]), so that the server this proof starts counts the guest as growth
/// (the shared rule then starts `2^27`, or refuses and pauses, when the guest keeps `2^28` out) and
/// is capped to `2^27` when the proof was admitted so. When the server that is up or starting was
/// chosen without it and the two do not fit together, or it runs above the admitted `2^27`, end
/// that server now and wait for its memory (as a ZS3d tier switch does), so the proof's own start
/// chooses again. The returned guard clears the guest when the job is over.
#[cfg(target_os = "macos")]
fn make_room_for_guest(
    held: &mut ServerHolders,
    prewarm: &mut server_lifecycle::Prewarm<sp1_sdk::blocking::CudaProver>,
) -> metal_tier::GuestCharge {
    let server_up = prewarm.is_pending()
        || held.prover.is_some()
        || !held.pk_cache.is_empty()
        || !held.benchmark_keys.is_empty();
    let (charge, fits) = metal_tier::guest_coming(server_up, metal_coexist::guest());
    if let Err(why) = fits {
        let before = metal_tier::before_restart();
        prewarm.abandon("this proof's guest or admitted setting does not fit its server");
        retire_server(
            held,
            "this proof's guest or admitted setting does not fit it",
        );
        let (waited, back) = metal_tier::wait_for_freed(before, ADAPT_FREED_WAIT);
        tracing::warn!(
            "SP1 Metal: ended this worker's server before the proof ({why}); its memory {} after \
             {:.2}s; the proof's start chooses again with the guest counted",
            if back { "was back" } else { "was not all back" },
            waited.as_secs_f64()
        );
    }
    charge
}

/// Before a proving worker starts a server for a `Prove` or `Benchmark` (macOS, ZS3): drop the CPU
/// prover it holds (about 7 GiB, from an earlier `Execute` / `ProgramId`) when that is what keeps
/// every server setting from fitting ([`metal_tier::cpu_prover_in_the_way`]), so that the job starts
/// a server rather than be refused for as long as this worker lives. A pending prewarm is taken
/// first (as `get_prover!` would): only a worker left with no server is checked. The next CPU
/// command builds the CPU prover again (seconds).
#[cfg(target_os = "macos")]
fn release_cpu_prover_in_the_way(
    held: &mut ServerHolders,
    prewarm: &mut server_lifecycle::Prewarm<sp1_sdk::blocking::CudaProver>,
    cpu_executor: &mut Option<sp1_sdk::blocking::CpuProver>,
) {
    if cpu_executor.is_none() || held.prover.is_some() {
        return;
    }
    if prewarm.is_pending() {
        if let Some(prewarmed) = prewarm.take() {
            held.prover = Some(prewarmed);
            return;
        }
    }
    if let Some(why) = metal_tier::cpu_prover_in_the_way() {
        tracing::warn!("SP1 Metal: dropping the CPU prover before the server starts: {why}");
        drop(cpu_executor.take());
    }
}

/// After ending this worker's servers: when one is still exiting (`left` not empty), take its socket
/// away, so the next server binds a fresh one and no client connects to the dying server, which
/// accepts until it has finished exiting (macOS). `remove_own_socket_if_ours` leaves a socket a
/// server of another worker holds.
#[cfg(target_os = "macos")]
fn unlink_socket_of_dying_server(left: &[macos_procs::Proc]) {
    if left.is_empty() {
        return;
    }
    if let Some(path) = macos_procs::remove_own_socket_if_ours() {
        tracing::info!(
            "removed {} so the next server does not share it with the one still exiting",
            path.display()
        );
    }
}

/// End every server process of this worker (and its Groth16 helper) and wait until they are gone:
/// how an abandoned prewarm's server is ended (macOS, ZS9). Only called while no client in `held`
/// exists (a prewarm is started only then, and taken before one is built).
#[cfg(target_os = "macos")]
fn end_server_processes() {
    metal_tier::server_ended();
    let servers = server_lifecycle::server_processes(macos_procs::SERVER_NAME_PREFIX);
    if !servers.is_empty() {
        let left = server_lifecycle::end_processes(&servers, server_lifecycle::RETIRE_WAIT);
        if !left.is_empty() {
            let pids: Vec<i32> = left.iter().map(|p| p.pid).collect();
            tracing::warn!(
                "prewarmed sp1-gpu-server {pids:?} still exiting (stuck in the kernel?)"
            );
        }
        unlink_socket_of_dying_server(&left);
    }
}

/// End this worker's server between jobs (macOS, ZS9): drop everything that holds the client (the
/// prover and every key), which makes the SDK SIGKILL `sp1-gpu-server-metal`, then end its Groth16
/// helper if one is left and wait until both have finished exiting, so the next server never runs
/// beside this one and no client reaches it while it dies. Never during a proof. `why` is logged.
///
/// Not for a server whose device failed during a job: the worker ends then (`server_error`).
#[cfg(target_os = "macos")]
fn retire_server(held: &mut ServerHolders, why: &str) {
    if held.prover.is_none() && held.pk_cache.is_empty() && held.benchmark_keys.is_empty() {
        return;
    }
    let servers = server_lifecycle::server_processes(macos_procs::SERVER_NAME_PREFIX);
    let started = Instant::now();
    drop(std::mem::replace(held, ServerHolders::new()));
    metal_tier::server_ended();
    let left = server_lifecycle::end_processes(&servers, server_lifecycle::RETIRE_WAIT);
    if left.is_empty() {
        tracing::info!(
            "ended sp1-gpu-server ({why}): {} process(es) gone in {:.2}s",
            servers.len(),
            started.elapsed().as_secs_f64()
        );
    } else {
        let pids: Vec<i32> = left.iter().map(|p| p.pid).collect();
        tracing::warn!(
            "ended sp1-gpu-server ({why}), but {pids:?} still exiting after {:?} (stuck in the \
             kernel?): the next server may start beside it",
            server_lifecycle::RETIRE_WAIT
        );
    }
    unlink_socket_of_dying_server(&left);
}

/// How often an idle worker loop looks at the runtime adaptation's level (macOS, ZS3d).
#[cfg(target_os = "macos")]
const ADAPT_TICK: Duration = Duration::from_secs(1);

/// How long a tier switch waits for the ended server's memory to come back before the new start
/// reads the Mac (macOS, ZS3d; `metal_tier::wait_for_freed`).
#[cfg(target_os = "macos")]
const ADAPT_FREED_WAIT: Duration = Duration::from_secs(10);

/// The commands from the host, read on a thread of their own (macOS, ZS3d), so that the worker loop
/// can act between jobs while it waits for the next one ([`adapt_between_jobs`]). The frames are
/// read exactly as before, in order; the thread ends after the first error (EOF included), which
/// the loop receives as the last item.
#[cfg(target_os = "macos")]
fn spawn_command_reader() -> std::sync::mpsc::Receiver<
    std::result::Result<WorkerCommand, zkminer_prover_protocol::FrameError>,
> {
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("ipc-commands".into())
        .spawn(move || {
            let mut stdin = BufReader::new(io::stdin().lock());
            loop {
                let next = read_message::<_, WorkerCommand>(&mut stdin);
                // KS1D-WRK (U4): EOF or a read error on the command pipe means the dispatcher is
                // gone (a SIGKILLed miner) or has let go of this worker without a `Shutdown`. End
                // the server group and exit now, from this thread, even while the loop is in the
                // middle of a proof that nobody will read; the loop would see it only after that
                // proof.
                if matches!(
                    next,
                    Err(zkminer_prover_protocol::FrameError::UnexpectedEof
                        | zkminer_prover_protocol::FrameError::Io(_))
                ) {
                    macos_procs::end_worker(macos_procs::Ending::StdinClosed);
                }
                // After a `Shutdown` the dispatcher closes the pipe: that EOF must not cut the
                // loop's clean exit short, so nothing more is read.
                let last = next.is_err() || matches!(next, Ok(WorkerCommand::Shutdown));
                if tx.send(next).is_err() || last {
                    break;
                }
            }
        });
    if let Err(e) = spawned {
        tracing::error!("could not start the command reader thread: {e}");
    }
    rx
}

/// Log why a job or benchmark found no server: at ERROR, except a refusal while SP1 on Metal is
/// paused for memory (ZS3d), which is the pause working and is logged at INFO (fix round 2).
fn log_server_refusal(message: &str) {
    #[cfg(target_os = "macos")]
    if metal_tier::is_paused_refusal(message) {
        tracing::info!("{message}");
        return;
    }
    tracing::error!("{message}");
}

/// Act on the runtime adaptation's level between jobs (macOS, ZS3d; `metal_tier::between_jobs`):
/// restart the server with the new level (a downshift, or when idle an upshift), end it (and drop
/// a CPU prover held) while paused, or prewarm one when the pause ends. Never during a proof: the
/// worker loop calls this only while it waits for a command (`urgent_only` false) and before it
/// starts a job (`true`: an upshift waits for an idle moment, for at most
/// `metal_tier::UPSHIFT_MAX_DEFERRED_JOBS` jobs). The restart is `retire_server` then
/// `start_prewarm` (ZS9's planned restart), so the next job finds the new server warm.
#[cfg(target_os = "macos")]
fn adapt_between_jobs(
    held: &mut ServerHolders,
    prewarm: &mut server_lifecycle::Prewarm<sp1_sdk::blocking::CudaProver>,
    cpu_executor: &mut Option<sp1_sdk::blocking::CpuProver>,
    lifecycle: server_lifecycle::Lifecycle,
    cuda_device_id: Option<u32>,
    urgent_only: bool,
) {
    let server_up = prewarm.is_pending()
        || held.prover.is_some()
        || !held.pk_cache.is_empty()
        || !held.benchmark_keys.is_empty();
    let Some(step) = metal_tier::between_jobs(server_up, urgent_only) else {
        return;
    };
    match step {
        metal_tier::Step::Restart(why) => {
            let started = Instant::now();
            let before = metal_tier::before_restart();
            prewarm.abandon(&why);
            retire_server(held, &why);
            let ended = started.elapsed();
            // The ended server's pages come back to free + inactive after it has exited: the new
            // start must not read them as missing.
            let (waited, back) = metal_tier::wait_for_freed(before, ADAPT_FREED_WAIT);
            tracing::info!(
                "SP1 Metal adaptation: {why}; the old server ended in {:.2}s, its memory {} after \
                 {:.2}s more; starting the new one",
                ended.as_secs_f64(),
                if back { "was back" } else { "was not all back" },
                waited.as_secs_f64()
            );
            start_prewarm(
                held,
                prewarm,
                lifecycle,
                cuda_device_id,
                "after a tier switch",
                true,
            );
        }
        metal_tier::Step::Retire(why) => {
            prewarm.abandon(&why);
            retire_server(held, &why);
            // A CPU prover this worker holds (about 5.6 GiB, ZS3) is dropped too: nothing proves
            // while paused, and the next `Execute` / `ProgramId` rebuilds it. malloc keeps part of
            // what it held (ZS3: 7.11 -> 5.63 GiB), so only a respawn frees all of it (hand-off).
            if cpu_executor.take().is_some() {
                tracing::info!("SP1 Metal adaptation: dropped the CPU prover while paused");
            }
        }
        metal_tier::Step::Prewarm(why) => {
            tracing::info!("SP1 Metal adaptation: {why}");
            start_prewarm(
                held,
                prewarm,
                lifecycle,
                cuda_device_id,
                "after the pause ended",
                true,
            );
        }
    }
}

/// Workers that run requester guests are confined. Before the first command that runs one or reaches
/// the server (`Execute` and `ProgramId` on the CPU prover, `Prove`, `Benchmark`), the worker confines
/// itself, its threads and everything it starts from then on, for the rest of its life
/// (`confinement`): no new socket (a proving worker keeps the connection to its own server, which
/// it makes first), Landlock, no reaching other processes. The server is confined from its start
/// (`build_prover`). That setup (`Warmup`: the Groth16 circuit download) runs before, as the miner
/// warms a backend before it claims or benchmarks; a `Warmup` after refuses rather than download
/// (`warmup::warm_up`), and the miner runs it on a fresh worker.
///
/// An error means no guest may run: the caller answers the command with it.
fn confine_worker(keep_server: bool) -> Result<(), String> {
    // SP1's native executor runs guests in a runner it unpacks and makes executable, which a confined
    // worker may not do, so the runner is put in place first (`runner`). The portable executor, which
    // zk-miner builds (`executor_build`), runs them in this process and has no runner.
    #[cfg(target_os = "linux")]
    if sp1_core_executor::USES_NATIVE_X86_EXECUTOR && !confinement::is_confined() {
        let started = Instant::now();
        let path = runner::place_executor_runner(&std::env::temp_dir())?;
        tracing::info!(
            "executor runner placed at {} before the confinement ({:.2}s)",
            path.display(),
            started.elapsed().as_secs_f64()
        );
    }
    confinement::confine(keep_server)
}

/// Whether this worker has confined itself ([`confine_worker`]), and so has no network.
pub(crate) fn network_denied() -> bool {
    confinement::is_confined()
}

/// [`confine_worker`] before a guest command, or the answer refusing it.
fn guest_may_run(request_id: u64, keep_server: bool) -> std::result::Result<(), WorkerResponse> {
    confine_worker(keep_server).map_err(|e| {
        tracing::error!("cannot confine this worker, so it runs no guest: {e}");
        WorkerResponse::Error {
            request_id,
            kind: ErrorKind::Internal,
            message: format!(
                "this worker could not confine itself, so it runs no requester's guest: {e}"
            ),
        }
    })
}

/// The executor canary's input: fibonacci(300), a few thousand cycles.
const CANARY_FIB_N: u32 = 300;

/// What the fibonacci guest commits for `n`: fibonacci(n) as it computes it (wrapping `u64`), in the
/// encoding `sp1_zkvm::io::commit` writes (bincode: eight bytes, little-endian).
fn canary_public_values(n: u32) -> Vec<u8> {
    let (mut a, mut b) = (0u64, 1u64);
    for _ in 0..n {
        (a, b) = (b, a.wrapping_add(b));
    }
    a.to_le_bytes().to_vec()
}

/// The text of a caught panic.
fn panic_text(panic: &(dyn std::any::Any + Send)) -> String {
    panic
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic with no message".to_string())
}

/// Runs the embedded fibonacci guest (fibonacci(300)) through `prover`'s executor, the path every
/// requester's guest takes in this worker: the executor's runner process, and the memory it shares
/// with it. `Ok` if it ran and committed what fibonacci(300) is.
fn run_executor_canary<P: sp1_sdk::blocking::Prover>(prover: &P) -> Result<(), String> {
    use sp1_sdk::blocking::{Elf, SP1Stdin};
    if FIBONACCI_SP1_GUEST_ELF.is_empty() {
        // A build with its guests stubbed (`SP1_SKIP_PROGRAM_BUILD`) has nothing to run.
        return Ok(());
    }
    let mut stdin = SP1Stdin::new();
    stdin.write_slice(&CANARY_FIB_N.to_le_bytes());
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prover
            .execute(Elf::from(FIBONACCI_SP1_GUEST_ELF), stdin)
            .run()
    }));
    match run {
        Ok(Ok((public_values, _)))
            if public_values.to_vec() == canary_public_values(CANARY_FIB_N) =>
        {
            Ok(())
        }
        Ok(Ok((public_values, _))) => Err(format!(
            "it committed {} bytes that are not fibonacci({CANARY_FIB_N})",
            public_values.to_vec().len()
        )),
        Ok(Err(e)) => Err(e.to_string()),
        Err(panic) => Err(format!("the executor panicked: {}", panic_text(&*panic))),
    }
}

/// The executor canary's verdict, once per worker: [`run_executor_canary`] at the end of a
/// measure-only worker's set-up (`Warmup`), else the first time a guest command reaches the point
/// where its guest would run, once the worker is confined ([`confine_worker`]), with that command's
/// prover. A worker that cannot run it cannot run any requester's guest either, and says so
/// ([`decline_executor`]) before it runs one.
fn executor_canary<P: sp1_sdk::blocking::Prover>(prover: &P) -> Result<(), String> {
    static VERDICT: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    VERDICT
        .get_or_init(|| {
            let started = Instant::now();
            let verdict = run_executor_canary(prover);
            match &verdict {
                Ok(()) => tracing::info!(
                    "executor canary: fibonacci({CANARY_FIB_N}) ran confined in {:.2}s",
                    started.elapsed().as_secs_f64()
                ),
                Err(e) => tracing::error!("executor canary failed: {e}"),
            }
            verdict
        })
        .clone()
}

/// The canary before a requester's guest runs: [`executor_canary`], and [`decline_executor`] if it
/// failed. Returns only if it ran.
fn canary_or_decline<P: sp1_sdk::blocking::Prover>(prover: &P) {
    if let Err(reason) = executor_canary(prover) {
        decline_executor(&reason);
    }
}

/// Whether an SP1 execution failed setting up its executor's shared memory or handing it to the
/// runner process: before any guest instruction ran, so this host's fault, not the program's. Matched
/// on the messages of hemilabs/sp1's `sp1-core-executor-runner` (`native.rs`), which no guest
/// writes; a match only makes the worker run its canary again ([`environment_fault_or_decline`]).
fn is_executor_environment_fault(text: &str) -> bool {
    const SETUP: [&str; 5] = [
        "create shm file for",
        "failed to create the child's stdin",
        "failed to spawn child process",
        "the executor runner exited before reading its input",
        SIZING_RUNTIME_FAILED,
    ];
    SETUP.iter().any(|m| text.contains(m))
}

/// After an execution failed setting up its executor ([`is_executor_environment_fault`]): the canary
/// again, now. If that fails too, this host cannot run guests any more ([`decline_executor`]);
/// otherwise the failure was passing, and is reported as the worker's (`Internal`), never the job's.
fn environment_fault_or_decline<P: sp1_sdk::blocking::Prover>(prover: &P, failure: &str) {
    if let Err(reason) = run_executor_canary(prover) {
        decline_executor(&format!("{failure}; and the canary again: {reason}"));
    }
    tracing::warn!(
        "an SP1 execution could not set up its executor ({failure}), though the canary runs again: \
         reporting it as this worker's fault, not the job's"
    );
}

/// Ends a worker whose executor cannot run guests here: no answer to the command that found it,
/// and the exit code [`WORKER_EXIT_DECLINED`], on which the dispatcher declines this slot as it does
/// a worker that declines its handshake. An environment fault (the executor cannot share memory with
/// its runner under the confinement, say), so neither the job nor its program is blamed.
///
/// The dispatcher takes the code at its word only from a worker it has sent no guest (a measure
/// worker's set-up, a benchmark): on a command that carries a requester's guest it reads this exit
/// as a death like any other, since a guest that took the process over could exit the same way.
///
/// [`WORKER_EXIT_DECLINED`]: zkminer_prover_protocol::types::WORKER_EXIT_DECLINED
fn decline_executor(reason: &str) -> ! {
    tracing::error!(
        "{}: SP1's executor cannot run guests in this worker ({reason}); exiting with code {}, \
         which declines SP1 on this slot",
        zkminer_prover_protocol::types::WORKER_DECLINED,
        zkminer_prover_protocol::types::WORKER_EXIT_DECLINED,
    );
    std::process::exit(zkminer_prover_protocol::types::WORKER_EXIT_DECLINED)
}

/// Refuses, before the SDK would try, a server the SDK would download first: none at its path, or
/// one whose `--version` is not the SDK's (`maybe_download_server` replaces it then). With no network
/// that download fails inside `build()` as a panic that reads like a GPU fault. A probe that cannot
/// tell (it timed out, or did not run) is left to the SDK, as [`sp1_usability`] does.
fn server_needs_no_download() -> std::result::Result<(), String> {
    let server = warmup::server_path().map_err(|e| e.to_string())?;
    if !server.exists() {
        return Err(format!(
            "there is no sp1-gpu-server at {}, and this worker has no network to download one \
             with: install the sp1-gpu-server shipped beside this worker (built from the same \
             hemilabs/sp1 commit)",
            server.display()
        ));
    }
    let (outcome, stdout) = probe_server_version(&server, PROBE_TIMEOUT);
    // One that cannot start, or of another version (which the SDK would try to replace, with a
    // network this worker no longer has), is not started: the failure names it, and the dispatcher
    // checks a fresh worker's handshake on it (`SP1_SERVER_CANNOT_RUN`).
    if let Outcome::Ran { code, stderr, .. } = &outcome {
        if let Some(refusal) = server_refusal(&server, *code, &stdout, stderr) {
            return Err(refusal);
        }
    }
    match outcome {
        // And it must share memory through descriptors and listen where this worker says
        // (`SERVER_NEEDS`), checked again here, with a full budget, for a handshake that could not
        // tell: unsettled is a no here.
        #[cfg(target_os = "linux")]
        _ => match server_capability(&server, PROBE_TIMEOUT) {
            Capability::Present => proving_settings_ok(),
            Capability::Absent(why) => Err(format!(
                "{}: {why}",
                zkminer_prover_protocol::types::WORKER_DECLINED
            )),
            Capability::Unknown(why) => Err(format!(
                "could not tell whether {} shares memory through descriptors ({why}), so this \
                 worker starts no server",
                server.display()
            )),
        },
        // On Windows, that it takes its pipe's name from this worker (`SERVER_NEEDS`). Unsettled
        // is not a no there: a server that did not take the name would only not be reached, and
        // the proof fail as it does without a server, while refusing to start one over a slow
        // probe would fail a proof that a good server makes.
        #[cfg(windows)]
        _ => match server_capability(&server, PROBE_TIMEOUT) {
            Capability::Present => proving_settings_ok(),
            Capability::Absent(why) => Err(format!(
                "{}: {why}",
                zkminer_prover_protocol::types::WORKER_DECLINED
            )),
            Capability::Unknown(why) => {
                tracing::warn!(
                    "could not ask {} what it can do (--capabilities: {why}); starting it all the \
                     same",
                    server.display()
                );
                Ok(())
            }
        },
        // On a Mac, that it is the Metal build, likewise (SP1 Metal port ZS1).
        #[cfg(target_os = "macos")]
        _ => match server_capability(&server, PROBE_TIMEOUT) {
            Capability::Present => proving_settings_ok(),
            Capability::Absent(why) => Err(format!(
                "{}: {why}",
                zkminer_prover_protocol::types::WORKER_DECLINED
            )),
            Capability::Unknown(why) => Err(format!(
                "could not tell whether {} is the Metal build of sp1-gpu-server ({why}), so this \
                 worker starts no server",
                server.display()
            )),
        },
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        _ => Ok(()),
    }
}

/// Whether the server's reported proving settings are ones the pre-claim provability check ran
/// under (`provability::settings_refusal`): a server that would cut or check a proof otherwise is
/// declined, as one without a capability is, rather than prove jobs the check did not cover.
fn proving_settings_ok() -> std::result::Result<(), String> {
    match provability::settings_refusal() {
        Some(why) => Err(format!(
            "{}: {why}",
            zkminer_prover_protocol::types::WORKER_DECLINED
        )),
        None => Ok(()),
    }
}

/// Parse the parent pid out of a `/proc/<pid>/stat` line.
///
/// Field 4 is ppid, but field 2 (`comm`) is wrapped in parentheses and may itself contain
/// spaces AND parentheses, so counting from the left is wrong. Split after the LAST ')'
/// and take the second field from there (field 3 is the state char).
#[cfg(target_os = "linux")]
fn ppid_from_proc_stat(stat: &str) -> Option<i32> {
    let rest = stat.rsplit_once(')').map(|(_, r)| r)?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// True once a process has finished exiting, so that its socket is closed, whether or not anything
/// ever reaps it.
///
/// `Z` alone does not say that. A thread group's leader turns `Z` at once while its other threads
/// are still releasing what they share: measured on a 24 GB process, `Z` within 0.2 ms, still
/// accepting connections until 909 ms. Those threads leave the count only after that, so `Z` with
/// one thread left is the end of it (`Z`, 1 thread, connections refused, 924 ms). Watching for
/// `/proc/<pid>` to vanish instead would wait out the whole bound wherever nothing reaps zombies,
/// such as a container whose PID 1 is not an init.
///
/// It does not promise the host's memory is back. Whatever is reading the process's `/proc` entry
/// when it dies holds its address space for that moment, and then frees it itself: measured with a
/// reader on a 12 GB process, `Z` with one thread and connections refused at 0.3 ms, and the reader
/// held 580 ms. What this wait is for, the socket, is settled either way, and the dispatcher waits
/// for memory itself where that matters (`wait_for_reclaim`).
#[cfg(target_os = "linux")]
fn has_finished_exiting(stat: &str) -> bool {
    let Some((_, rest)) = stat.rsplit_once(')') else {
        return false;
    };
    let mut fields = rest.split_whitespace();
    // Field 3 is the state and field 20 `num_threads`; `nth` here counts from field 4.
    let exited = matches!(fields.next(), Some("Z" | "X" | "x"));
    let threads = fields.nth(16).and_then(|n| n.parse::<i64>().ok());
    exited && threads.is_some_and(|n| n <= 1)
}

/// macOS: the socket of this worker's own server on card `device`, as the SDK names it from this
/// process's `SP1_GPU_SERVER_NAME`; `None` for a measure-only worker, which starts no server.
#[cfg(target_os = "macos")]
fn own_server_socket(device: Option<u32>) -> Option<std::path::PathBuf> {
    if sp1_measure_only() {
        return None;
    }
    let name = std::env::var("SP1_GPU_SERVER_NAME").unwrap_or_default();
    server_socket_path(&name, device.unwrap_or(0))
}

/// The socket a server named `server_name` listens on for `device`, as the SDK's own `socket_path`
/// names it (`the_socket_name_is_the_sdks` holds the two together). The SDK's reads this process's
/// environment, which says nothing about an orphan started by another worker.
///
/// `None` for a name no socket could have: this comes from a process's environment and ends up
/// being unlinked.
///
/// In `/tmp`, where the SDK puts the socket when no directory is named for it. On Linux this worker
/// names one for its own server (`confinement`), so this is no longer where its own socket is.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn server_socket_path(server_name: &str, device: u32) -> Option<std::path::PathBuf> {
    if server_name.contains('/') {
        return None;
    }
    let base = match server_name {
        "" | "sp1-gpu-server" => "sp1-cuda",
        name => name,
    };
    Some(format!("/tmp/{base}-{device}.sock").into())
}

/// The socket a running server listens on, read from its own environment (`/proc/<pid>/environ`).
///
/// The SDK sets `CUDA_VISIBLE_DEVICES=<id>` on the child it starts, for every build of the server,
/// and the child inherits `SP1_GPU_SERVER_NAME` from the worker, so this is more reliable than
/// guessing, and right for a server of another vendor's build. An `environ` is empty once its
/// process has started exiting, which yields `None`.
///
/// `None` too for a server whose worker named a directory for its socket
/// (`confinement::SOCKET_DIR_ENV`), as every worker of this build does: that directory was the
/// worker's own and is removed whole once the worker is gone (`private_tmpdir`), no other worker's
/// client looks there, and nothing in a directory is unlinked on the word of another process's
/// environment. What is left to remove is a socket in `/tmp`: a server of an earlier build, or one
/// started by hand.
#[cfg(any(target_os = "linux", test))]
fn server_socket_of_environ(environ: &[u8]) -> Option<std::path::PathBuf> {
    let mut device = None;
    let mut name = "";
    let mut in_a_directory_of_its_own = false;
    for entry in environ.split(|b| *b == 0) {
        // On the bytes: a directory that is not UTF-8 is a directory named all the same.
        if let Some(dir) = entry
            .strip_prefix(confinement::SOCKET_DIR_ENV.as_bytes())
            .and_then(|rest| rest.strip_prefix(b"="))
        {
            in_a_directory_of_its_own = !dir.is_empty();
            continue;
        }
        // `continue`, NOT `?`. An `environ` blob is arbitrary bytes, and one non-UTF8 entry
        // anywhere before ours — a path, LS_COLORS, anything inherited from an operator's shell —
        // must not abort the whole scan and answer "cannot tell".
        let Ok(text) = std::str::from_utf8(entry) else {
            continue;
        };
        if let Some(v) = text.strip_prefix("CUDA_VISIBLE_DEVICES=") {
            device = v.trim().parse::<u32>().ok();
        } else if let Some(v) = text.strip_prefix("SP1_GPU_SERVER_NAME=") {
            name = v;
        }
    }
    if in_a_directory_of_its_own {
        return None;
    }
    server_socket_path(name, device?)
}

/// Whether a server whose parent has this `comm` has outlived its owner, given its `ppid`.
///
/// `ppid == 1` is the discriminator: a server owned by a LIVE worker (this one, or a sibling miner
/// on the same box) has that worker as its parent, so it is never touched. Only a server whose owner
/// is already gone gets killed.
///
/// An orphan goes to its nearest subreaper rather than to PID 1, and `systemd --user` is one: what a
/// terminal on a desktop, or a user unit, descends from. Measured, an orphan from a user unit had
/// ppid 3198, comm `systemd`, so a test of `ppid == 1` alone never reaps there. No worker is called
/// that, and the SDK starts the server as its own child, so such a parent is no worker that lives
/// on. An operator's own `sp1-gpu-server` unit is killed here too, as one under PID 1 always was.
#[cfg(target_os = "linux")]
fn parent_means_orphan(ppid: i32, parent_comm: Option<&str>) -> bool {
    ppid == 1 || parent_comm.is_some_and(|comm| comm.trim() == "systemd")
}

/// Whether `pid` is an `sp1-gpu-server` that is still exiting. A pid no longer naming one (it is
/// gone, or was reused) is not.
#[cfg(target_os = "linux")]
fn server_still_exiting(pid: i32) -> bool {
    let is_server = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .is_ok_and(|comm| comm.trim().starts_with("sp1-gpu-server"));
    is_server
        && std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .is_ok_and(|stat| !has_finished_exiting(&stat))
}

/// Kill any ORPHANED `sp1-gpu-server` before this worker starts its own, remove the socket it was
/// holding, and wait up to `wait` for it to finish exiting.
///
/// WHY THIS EXISTS. The SDK forks `sp1-gpu-server` as a child of this worker and relies on
/// `kill_on_drop(true)` to reap it. That only works on a graceful teardown. If the worker
/// is killed abruptly -- SIGKILL, an OOM kill, a `timeout`-killed test run, the host losing
/// power -- the server is NOT reaped: `PR_SET_PDEATHSIG` is cleared across fork so it does
/// not apply to the grandchild, and the dispatcher's process-group kill cannot run if the
/// whole miner is gone.
///
/// The result is not a clean failure, which is what makes it hard to spot. Measured
/// behaviour: SIGKILLing the worker left the server alive at 7.6GB RSS, still listening on
/// `/tmp/sp1-cuda-0.sock`. The NEXT worker's `CudaClient::connect` unconditionally calls
/// `start_server`, whose new server takes hundreds of milliseconds to replace the socket, while
/// the client connects at once -- so it silently CONNECTS TO THE ORPHAN and proves against it. The
/// proof succeeds, and the orphan's RSS grew 8.5GB -> 19.5GB across one adoption. Nothing ever reaps
/// it, so on a 28GB host an adopted server drifts upward run after run until the box is out of memory.
///
/// WHY KILLING IS NOT ENOUGH. A SIGKILLed server frees its memory before it closes its descriptors,
/// so its socket goes on accepting connections for as long as that takes: 98 ms at 2.3 GB, 1,070 ms
/// at 29.6 GB. The SDK connects before its own new server has bound, within ~400 ms of a worker
/// starting, so past roughly 10 GB it connected to the dying server, the connection then broke, and
/// as the SDK never reconnects the worker failed (HIP 6 of 6, SYCL 3 of 3), with a healthy new
/// server running unused. Waiting for the orphan to finish exiting fixed it, 4 of 4.
///
/// `wait` is zero at startup, inside the handshake's budget, and [`ORPHAN_EXIT_WAIT`] just before a
/// server starts, where the scan finds again whatever is still exiting.
fn reap_orphaned_gpu_servers(our_device: Option<u32>, wait: Duration) {
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = (our_device, wait);
    // macOS (ZS2, Z5): no `/proc`; the same rule through libproc (`macos_procs`). An orphan's
    // parent is launchd. macOS shows no process another's environment, so the socket removed is
    // this card's (a Mac has one GPU), right after the SIGKILL and before the wait, as on Linux.
    #[cfg(target_os = "macos")]
    {
        // KS1D-WRK: first any worker of this install its dispatcher left (U4), with its server
        // group, so that its server is found below if it is still exiting.
        macos_procs::reap_orphaned_workers(wait);
        // Our own card's socket too, as below: the SDK names it from this process's
        // `SP1_GPU_SERVER_NAME`. A measure-only worker starts no server and has no card.
        let own = own_server_socket(our_device);
        // KS1F: only the server this worker would run (`~/.sp1/bin/sp1-gpu-server-metal`, as the
        // SDK starts it), by its executable's path, never one only named so. Without `$HOME`
        // there is no such path, and nothing is ended.
        match warmup::server_path() {
            Ok(server) => {
                macos_procs::reap_orphaned_servers(
                    macos_procs::SERVER_NAME_PREFIX,
                    &server,
                    own,
                    wait,
                );
            }
            Err(e) => tracing::warn!("not looking for orphaned servers: {e}"),
        }
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return;
        };
        let mut killed: Vec<i32> = Vec::new();
        for e in entries.flatten() {
            let name = e.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
                continue;
            };
            // comm is the truncated executable name.
            let Ok(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm")) else {
                continue;
            };
            // Every build: `sp1-gpu-server`, and the HIP/SYCL ones under longer names (`comm` is
            // truncated to 15 bytes, `sp1-gpu-server-`).
            if !comm.trim().starts_with("sp1-gpu-server") {
                continue;
            }
            // Field 4 of /proc/<pid>/stat is ppid, but comm (field 2) can contain spaces
            // and parentheses -- always split after the LAST ')'.
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            let ppid: i32 = match ppid_from_proc_stat(&stat) {
                Some(v) => v,
                None => continue,
            };
            let parent_comm = std::fs::read_to_string(format!("/proc/{ppid}/comm")).ok();
            if !parent_means_orphan(ppid, parent_comm.as_deref()) {
                continue; // still owned by a live worker -- not ours to kill
            }
            // Nothing to do or to wait for: a zombie that nothing is reaping, in a container whose
            // PID 1 is not an init. It would stay and raise the alarm below on every worker's start.
            if has_finished_exiting(&stat) {
                continue;
            }
            // Deliberately NOT scoped to our own device.
            //
            // The check above already spares every server a live worker owns — this one's, a
            // sibling's, another miner's — because such a server has that worker as its parent. So
            // anything reaching this line is owned by nobody, and killing it is right whichever card
            // it sat on. Scoping the kill by device was a mistake in the other direction: the next
            // thing this process does is `CudaClient::connect`, which ADOPTS a reachable orphan
            // (measured: RSS 8.5 GB -> 19.5 GB across one adoption), so "cannot tell, leave it"
            // re-opens the exact bug this function exists to prevent. It is only the SOCKET cleanup
            // that has to be narrowed, because that is the part that can harm a live sibling.
            //
            // Read before the kill: its environment is gone as soon as it starts exiting.
            let socket = std::fs::read(format!("/proc/{pid}/environ"))
                .ok()
                .and_then(|environ| server_socket_of_environ(&environ));
            tracing::warn!(
                "reaping orphaned sp1-gpu-server pid {pid} (ppid {ppid}) left by an abruptly \
                 killed worker; adopting it instead would reuse a server nothing can reap"
            );
            // Count only an ACTUAL kill. Ignoring the return counted an EPERM (a server owned by
            // another user) or a zombie as reaped, which fired the loud "reaping orphaned
            // sp1-gpu-server" warning and the socket unlink for nothing — training the operator to
            // ignore the one alarm that means "go look".
            let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
            if rc != 0 {
                tracing::warn!(
                    "could not SIGKILL orphaned sp1-gpu-server pid {pid}: {}. It may belong to \
                     another user, or already be gone.",
                    std::io::Error::last_os_error()
                );
                continue;
            }
            killed.push(pid);
            // The orphan held the socket; remove it so that nothing connects into a dying server.
            // The SDK never unlinks it (CudaClientInner's Drop only shuts the stream down), and the
            // path is machine-global. At once, not after the scan, while no new server for that
            // card should have bound it: `build_prover` starts one only after this wait.
            //
            // One way that can still be wrong: an orphan stuck in a driver past `ORPHAN_EXIT_WAIT`
            // has its card's worker start a new server at this path, and a later scan by another
            // worker unlinks that. It only matters within the second the SDK takes to connect, and
            // then costs one proof attempt.
            //
            // ONLY the socket of the server just killed, and below our own. This used to sweep
            // `/tmp/sp1-cuda-{0..7}.sock` unconditionally, which contradicted the check above: that
            // check spares a server a live worker owns, and then the sweep pulled the socket out
            // from under it, breaking the sibling's reconnect. With one SP1 worker per card that
            // stopped being a corner case and became what happens on every startup.
            if let Some(socket) = socket {
                let _ = std::fs::remove_file(socket);
            }
        }
        if killed.is_empty() {
            return;
        }
        // Nothing of our own to remove. This worker's server listens in the worker's private
        // directory (`confinement`), which is new with this process: no orphan was ever there, and
        // this worker's client connects nowhere else. It used to listen at a fixed path in `/tmp`,
        // which an orphan on our card could have left behind (and which any other user could take).
        let _ = our_device;
        tracing::warn!(
            "reaped {} orphaned sp1-gpu-server process(es)",
            killed.len()
        );
        if wait.is_zero() {
            return;
        }
        let started = Instant::now();
        loop {
            killed.retain(|pid| server_still_exiting(*pid));
            if killed.is_empty() {
                tracing::info!(
                    "orphaned sp1-gpu-server finished exiting after {:.2?}",
                    started.elapsed()
                );
                return;
            }
            if started.elapsed() >= wait {
                tracing::warn!(
                    "orphaned sp1-gpu-server pid(s) {killed:?} still exiting after {wait:?}, \
                     probably stuck in a GPU driver; going ahead, as their sockets are removed"
                );
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// How old an UNmapped `/dev/shm/sp1_*` segment must be before the reaper unlinks it. The
/// `/proc/*/maps` liveness scan is the primary signal; this floor only covers the brief window
/// between a live worker's `shm_open`+`ftruncate` and the `mmap` that would make the segment appear
/// in `maps` — when a genuinely-live segment is momentarily in neither place.
#[cfg(target_os = "linux")]
const SP1_SHM_ORPHAN_MIN_AGE: Duration = Duration::from_secs(30);

/// Unlink `/dev/shm/sp1_*` segments (memory image, trace ring) and their `sem.sp1_*` semaphores
/// left behind by a native executor that died WITHOUT running its `Drop` — a SIGBUS when /dev/shm
/// filled, an OOM `SIGKILL`, an abort. A clean or in-band exit already unlinks them (sp1-jit RAII),
/// so this only ever removes ORPHANS.
///
/// WHY THIS EXISTS. Every `execute()` on the native executor (x86-64 Linux) stages a memory image
/// and a trace ring in /dev/shm. On the graceful path sp1-jit unlinks them; on an abnormal death
/// they LEAK, and a tmpfs that accumulates leaked segments makes every LATER execute SIGBUS the
/// instant it touches an unbacked page — a durable, cross-job denial of service (a stale segment
/// was found in the wild). Running this at worker startup — which is also every respawn, and so the
/// step right after the dispatcher's watchdog `SIGKILL`s a wedged measure worker — reclaims leaked
/// segments over time. The age floor defers the segment THIS respawn's death just leaked to a later
/// pass (it is younger than the floor now); that is fine, because one stale ring does not fill a
/// correctly-sized tmpfs, and the next pass reaps it once it has aged out of the create→mmap window.
/// What the dispatcher kills itself it unlinks as it does so (`unlink_group_sp1_shm`), so this is for
/// deaths it did not cause, and for a dispatcher that died too.
///
/// The discriminator is LIVENESS, not a pid (the names are random uuids): a segment that any live
/// process still maps (`/proc/*/maps`) is spared. The age floor is a second guard for the create→mmap
/// window. Cross-user safety is explicit: we only ever unlink a segment whose owner uid is our own
/// euid, so a foreign segment is never ours to reap — independent of the /dev/shm mount's sticky bit
/// (which would otherwise be the only thing stopping a root miner, or a miner on a non-sticky mount,
/// from unlinking another uid's file) and independent of whether we can read that uid's `/proc/*/maps`.
///
/// Mirrors `reap_orphaned_gpu_servers`: same /proc-walk, same "only touch what is provably orphaned".
///
/// TO REMOVE a release after the SP1 pin whose executor shares memory through descriptors (memfds):
/// that executor leaves nothing in `/dev/shm`, so this only still sweeps what an older worker on the
/// same host left there. It runs unconfined, at startup, before the worker confines itself.
#[cfg(target_os = "linux")]
fn reap_orphaned_sp1_shm() {
    let Ok(dir) = std::fs::read_dir("/dev/shm") else {
        return;
    };
    // SP1 segments old enough to be past the create→mmap window: the only reap candidates.
    let mut candidates: Vec<(std::path::PathBuf, String)> = Vec::new();
    for e in dir.flatten() {
        let fname = e.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if !is_sp1_shm_basename(name) {
            continue;
        }
        let Ok(md) = e.metadata() else {
            continue;
        };
        // Only ever unlink a segment WE own. The /proc/*/maps liveness scan already spares live
        // foreign segments, and on the normal sticky /dev/shm (mode 1777) a non-root miner cannot
        // unlink another uid's file at all — but an operator who mounted /dev/shm non-sticky would
        // lose that backstop, and a root miner never had it. An explicit euid check makes the reaper
        // safe regardless of mount options or uid: a foreign segment is simply not ours to reap.
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid() is always successful and has no side effects.
            if md.uid() != unsafe { libc::geteuid() } {
                continue;
            }
        }
        // An unreadable/younger mtime (racing a concurrent create or unlink) → skip; a later pass
        // reaps it once it has aged, and never while it may still be a live worker's.
        let old_enough = md
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= SP1_SHM_ORPHAN_MIN_AGE);
        if old_enough {
            candidates.push((e.path(), name.to_string()));
        }
    }
    if candidates.is_empty() {
        return;
    }
    // Every SP1 /dev/shm name any live process maps right now: spared whoever owns it.
    let mut live: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for pe in entries.flatten() {
            let pname = pe.file_name();
            let is_pid = pname
                .to_str()
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
            if !is_pid {
                continue;
            }
            // Another user's maps is EACCES — skip it. A non-root miner cannot unlink that process's
            // /dev/shm files anyway (the tmpfs is sticky, mode 1777, and they are another uid's), so
            // not seeing its mappings here cannot make us remove a live foreign segment. (A root miner
            // can read every maps, so it spares foreign live segments via the liveness scan instead.)
            if let Ok(maps) = std::fs::read_to_string(pe.path().join("maps")) {
                sp1_shm_mapped_in(&maps, &mut live);
            }
        }
    }
    let mut reaped = 0usize;
    for (path, name) in candidates {
        if live.contains(&name) {
            continue;
        }
        // `remove_file` on the backing /dev/shm file is exactly what `shm_unlink`/`sem_unlink` do:
        // drop the name. EPERM (another user's) or ENOENT (already gone) is a harmless skip.
        if std::fs::remove_file(&path).is_ok() {
            reaped += 1;
        }
    }
    if reaped > 0 {
        tracing::warn!(
            "reaped {reaped} orphaned SP1 /dev/shm segment(s) left by an abnormally-killed native \
             executor; left unlinked they fill the tmpfs and SIGBUS every later execute"
        );
    }
}

/// Non-Linux: the native executor (and its /dev/shm staging) does not exist — the portable executor
/// runs in-process — so there is nothing to reap.
#[cfg(not(target_os = "linux"))]
fn reap_orphaned_sp1_shm() {}

/// The soname `sp1-gpu-server` demands. Fixed at ITS link time, not ours.
const CUDART_SONAME: &str = "libcudart.so.12";

/// Env var an operator can set to point at a CUDA 12 runtime directory directly.
const CUDA_DIR_OVERRIDE: &str = "ZKMINER_SP1_CUDA_RUNTIME_DIR";

/// Make a CUDA 12 runtime reachable for `sp1-gpu-server`, so the host's INSTALLED
/// TOOLKIT VERSION stops mattering.
///
/// The problem is narrower than "support CUDA 11 through 13". `sp1-gpu-server`, upstream's
/// or the one a release ships (built against CUDA 12.9), names `libcudart.so.12` in its
/// `DT_NEEDED` specifically. A soname is matched exactly, so it will never load `.so.11` or `.so.13`
/// no matter what is installed -- there is no version negotiation to do. Note our OWN
/// CUDA prover has no libcudart dependency at all (it links only `libcuda.so.1`, whose
/// soname never changes), which is why risc0 already runs on a CUDA 11, 12 or 13 host and
/// only SP1 is affected.
///
/// So the achievable goal is: supply the one runtime library that binary needs, from
/// wherever this host happens to keep it, and let the DRIVER provide compatibility. A
/// driver is backward compatible with older runtimes, so a CUDA 12 runtime works on a
/// CUDA 13-era driver -- measured here: driver 610.43.02, toolkit 13.3, and the server
/// runs fine once a 12.x `libcudart` is reachable.
///
/// Appends rather than prepends: a deployment that already provides a working runtime
/// (the hand-written wrapper does) must keep winning, and shadowing it with a different
/// copy would be a regression for a setup that works.
///
/// This only ATTEMPTS the fix. `sp1_usability` then runs `sp1-gpu-server --version` and
/// has the final say, so a failed or wrong resolution degrades to "SP1 cleanly
/// unavailable, here is why" instead of claiming jobs it cannot prove.
fn ensure_cuda12_on_library_path() {
    // Windows' sp1-gpu-server links the CUDA runtime statically (cudart_static, see hemilabs/sp1's
    // sp1-gpu-sys), so it needs only the driver.
    if !cfg!(target_os = "linux") {
        return;
    }
    // Already reachable? Then do nothing -- including the case where the operator's own
    // LD_LIBRARY_PATH already provides it.
    if existing_path_has_cudart() {
        return;
    }
    let Some(dir) = find_cuda12_runtime_dir() else {
        tracing::warn!(
            "no {CUDART_SONAME} found on this host. sp1-gpu-server is built against \
             CUDA 12 and cannot load a 11.x or 13.x runtime (the soname is matched \
             exactly), so SP1 will decline unless a CUDA 12 runtime is provided. Put the \
             {CUDART_SONAME} a release ships beside this binary, set {CUDA_DIR_OVERRIDE} to \
             a directory containing it, or install the nvidia-cuda-runtime-cu12 package. \
             Your CUDA TOOLKIT version does not otherwise matter -- only the driver, which \
             is backward compatible."
        );
        return;
    };
    let mut joined = std::env::var("LD_LIBRARY_PATH").unwrap_or_default();
    if !joined.is_empty() {
        joined.push(':');
    }
    joined.push_str(&dir.to_string_lossy());
    tracing::info!(
        "found {CUDART_SONAME} in {}; adding it to LD_LIBRARY_PATH for sp1-gpu-server",
        dir.display()
    );
    // Affects CHILDREN, which is what matters: the probe's exec and the gpu-server the
    // SDK forks both inherit it. Our own already-loaded libraries are unaffected.
    unsafe { std::env::set_var("LD_LIBRARY_PATH", joined) };
}

/// True if some directory already on LD_LIBRARY_PATH holds the required soname.
fn existing_path_has_cudart() -> bool {
    std::env::var("LD_LIBRARY_PATH")
        .map(|v| {
            v.split(':')
                .filter(|p| !p.is_empty())
                .any(|p| std::path::Path::new(p).join(CUDART_SONAME).exists())
        })
        .unwrap_or(false)
}

/// Candidate directories that may hold `libcudart.so.12`, in priority order.
///
/// Covers the layouts a CUDA 12 runtime actually ships in: an explicit override, a copy
/// bundled beside this binary, versioned toolkit installs, the distro package, pip's
/// `nvidia-cuda-runtime-cu12` wheel (which is how THIS host has one, nested ~13 levels
/// deep inside a venv -- a shallow search misses it), and conda.
fn cuda12_candidate_dirs() -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    let mut v: Vec<PathBuf> = Vec::new();

    // 1. Operator override wins outright.
    if let Ok(d) = std::env::var(CUDA_DIR_OVERRIDE) {
        if !d.is_empty() {
            v.push(PathBuf::from(d));
        }
    }
    // 2. Shipped beside the worker binary: releases ship the runtime the server was built
    //    against (see Dockerfile.build), so a host needs only the driver.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            v.push(dir.join("cuda12"));
            v.push(dir.to_path_buf());
        }
    }
    // 3. Versioned toolkit installs. Both the modern `targets/` layout and plain lib64.
    if let Ok(rd) = std::fs::read_dir("/usr/local") {
        let mut hits: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("cuda-12"))
            })
            .collect();
        hits.sort(); // deterministic, and newest 12.x last
        hits.reverse();
        for base in hits {
            v.push(base.join("targets/x86_64-linux/lib"));
            v.push(base.join("lib64"));
        }
    }
    // 4. Distro package.
    v.push(PathBuf::from("/usr/lib/x86_64-linux-gnu"));
    // 5. conda.
    if let Ok(p) = std::env::var("CONDA_PREFIX") {
        if !p.is_empty() {
            v.push(PathBuf::from(p).join("lib"));
        }
    }
    // 6. pip wheels. VIRTUAL_ENV first, then the user site dir, then any venv under
    //    ~/.local/opt — the wheel always lands at
    //    <root>/lib/pythonX.Y/site-packages/nvidia/cuda_runtime/lib.
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(ve) = std::env::var("VIRTUAL_ENV") {
        if !ve.is_empty() {
            roots.push(PathBuf::from(ve));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        roots.push(PathBuf::from(&home).join(".local"));
        if let Ok(rd) = std::fs::read_dir(PathBuf::from(&home).join(".local/opt")) {
            roots.extend(rd.flatten().map(|e| e.path()));
        }
    }
    for root in roots {
        if let Ok(rd) = std::fs::read_dir(root.join("lib")) {
            for py in rd.flatten().map(|e| e.path()) {
                v.push(py.join("site-packages/nvidia/cuda_runtime/lib"));
            }
        }
    }
    v
}

/// First candidate directory that actually contains the required soname.
fn find_cuda12_runtime_dir() -> Option<std::path::PathBuf> {
    cuda12_candidate_dirs()
        .into_iter()
        .find(|d| d.join(CUDART_SONAME).exists())
}

/// Can this host actually prove with SP1, or would we only *claim* to?
///
/// WHY THIS EXISTS. The handshake used to succeed unconditionally, because the
/// `CudaProver` is built lazily on the first Prove. So a worker on a host that cannot
/// run `sp1-gpu-server` still reported `Worker sp1:generic ready`, the pool's
/// `is_backend_healthy("sp1")` returned true, `backend_sources()` listed sp1 as a real
/// Subprocess backend, and run.rs's pre-claim gate let the miner CLAIM SP1 jobs. That
/// gate's own comment states the consequence: a job we can never prove "would force a
/// release later -- and a voluntary release burns a penalty ... so a job we can never
/// prove is a guaranteed loss." Past the lock deadline it is worse: `releaseJob` reverts
/// and the collateral is stranded until a keeper slash.
///
/// Measured on a fresh install of the release artifacts: `sp1-gpu-server`
/// is prebuilt against `libcudart.so.12`, the host had CUDA 13.3 and no CUDA 12 runtime,
/// and the worker still announced itself ready.
///
/// The checks are deliberately cheap -- milliseconds, no CUDA context, no 236MB download
/// -- because the laziness they protect is deliberate: building the prover forks
/// `sp1-gpu-server`, which was measured holding ~25GB of host RSS. Paying that at every
/// miner start, when no SP1 job may ever arrive, would be a worse trade than the bug.
///
/// Returns `Err(reason)` only when SP1 provably CANNOT work here. A case we cannot settle
/// cheaply returns `Ok`: this must not refuse a host that would in fact work. An absent server
/// binary is no longer such a case: the SDK would download one at the first proof, but the worker
/// starts its server only once it has denied itself the network ([`build_prover`]).
/// True when this worker was launched as the dedicated MEASURE-ONLY slot (see
/// `SP1_MEASURE_ONLY_ENV`): it only ever sizes cycles on the CPU executor and must never build the
/// CudaProver / fork `sp1-gpu-server`.
fn sp1_measure_only() -> bool {
    std::env::var(zkminer_prover_protocol::types::SP1_MEASURE_ONLY_ENV)
        .ok()
        .as_deref()
        == Some("1")
}

/// Why this worker cannot start its server through the confining shim, if it cannot
/// (`confinement::route_server_through_shim`, at startup): such a worker proves nothing, so its
/// handshake declines SP1.
static SERVER_ROUTE_FAILURE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn sp1_usability() -> Result<(), String> {
    // First, on a Mac, the kill switch (SP1 Metal port KS1): while SP1 on Metal is off on this host,
    // the worker declines with the switch's reason, whatever else holds.
    #[cfg(target_os = "macos")]
    if let Some(why) = metal_device::switch_refusal_here() {
        return Err(why);
    }
    if let Some(e) = SERVER_ROUTE_FAILURE.get() {
        return Err(format!("sp1-gpu-server cannot be started confined: {e}"));
    }
    // The SDK does `env::var("HOME").expect(...)` to locate the server (hemilabs/sp1 falls back to
    // USERPROFILE, which is all Windows sets), so an unset HOME is a panic rather than an error.
    // Systemd units routinely have no HOME.
    // On Windows a HOME that is not the profile is refused there too (`warmup::sdk_home`).
    let server = match warmup::server_path() {
        Ok(server) => server,
        Err(e) => return Err(e.to_string()),
    };

    // The server this release ships beside the worker could not be installed: what runs instead is
    // not the one this worker was built with (see `bundled_server::install_failure`).
    if let Some(failure) = bundled_server::install_failure() {
        return Err(failure.to_string());
    }

    // SP1 here is CUDA-only: `.cuda()` is unconditional, there is no CPU path. With no
    // NVIDIA GPU at all, nothing this worker advertises can ever be proved.
    // `detect_gpu()` alone is NOT evidence of absence: it shells out to nvidia-smi and
    // returns false identically for "no GPU", "nvidia-smi not installed", "not on PATH"
    // and "spawn failed". Those are very different things. A CUDA container started with
    // NVIDIA_DRIVER_CAPABILITIES=compute gets libcuda and the device nodes but NOT
    // nvidia-smi; a host can carry libnvidia-compute without nvidia-utils; and a fork can
    // fail transiently under memory pressure. Declining on any of those would disable SP1
    // on a host where it proves fine, and the message would mislead by blaming the GPU.
    //
    // The host-side `discovery::detect_nvidia_gpus` has exactly this fallback and states
    // the reason: do not report "0 GPUs" from an unparseable probe, because "that would
    // silently skip the CUDA worker". Only treat the GPU as absent when nvidia-smi AND
    // the kernel driver's own /proc entries agree.
    // An AMD or Intel card's build of the server (`SP1_GPU_SERVER_NAME`) has its own pins and needs no
    // NVIDIA GPU; its --version is still checked below.
    //
    // On a Mac the worker drives the Apple GPU through the Metal build of the server instead (SP1
    // Metal port ZS1, Z2): an Apple Silicon Mac and that build, or a decline that says why.
    #[cfg(target_os = "macos")]
    {
        if let Some(why) = metal_device::server_refusal(&warmup::server_name()) {
            return Err(why);
        }
        if let Err(why) = metal_device::support() {
            return Err(why.clone());
        }
        // D2 (ZS3): a Mac below 24 GB is declined here, by its installed RAM, and so is one on
        // which even the best case (RAM less macOS's wired memory) cannot fit the server's smaller
        // settings; how much is available now is decided when the server starts (`build_prover`).
        if let Some(why) = metal_tier::static_refusal() {
            return Err(why);
        }
    }
    // Asked only of a CUDA server's worker, the one it matters to, and within what is left of the
    // handshake: no time left reads as no answer, which only the second witness can make a decline.
    if warmup::drives_cuda() {
        let gpu_available = handshake_probe_timeout(NVIDIA_SMI_TIMEOUT, handshake_elapsed())
            .is_some_and(|timeout| detect_gpu_within(timeout).0);
        if !gpu_available && !nvidia_gpu_in_proc() {
            return Err(format!(
                "no NVIDIA GPU detected ({NO_NVIDIA_GPU_SEEN}) and this SP1 worker is CUDA-only -- \
                 it has no CPU proving path"
            ));
        }
    }

    // If the server binary is already present it must actually EXECUTE. A prebuilt
    // server linked against a CUDA runtime the host lacks fails at the dynamic loader,
    // which is precisely what a downloaded release hits:
    //   "error while loading shared libraries: libcudart.so.12: cannot open shared
    //    object file"
    // `--version` is what the SDK itself runs, costs milliseconds, and touches no GPU.
    if !server.exists() {
        // Absent. The SDK would download upstream's build at the first proof, which has none of
        // the fork's fixes (see `bundled_server`), but cannot: the worker starts its server only
        // after it has denied itself the network (`build_prover`). Every proof would fail, after
        // its job was claimed.
        return Err(format!(
            "there is no sp1-gpu-server at {}, and a worker has no network to download one with \
             once it proves: install the sp1-gpu-server shipped beside this worker (built from \
             the same hemilabs/sp1 commit)",
            server.display()
        ));
    }
    // A server built with SP1's native executor would run the guest of every proof with it
    // (`executor_build`). Nothing repairs that: the SDK replaces a server only of another version,
    // and the one this release ships was installed above if it could be.
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    executor_build::check_server(&server)?;
    server_runs_here(&server)
}

/// Whether `server` runs here and is this worker's build: its `--version` must print this worker's
/// SP1 version, whatever its exit status ([`server_refusal`]: no server of another version, and none
/// that cannot start, is ever replaced or started), then it must list what this worker needs of it
/// (`server_capability`). A probe that cannot tell (it timed out, the wait failed, the start failed
/// for a moment, the handshake had no time left for it) leaves SP1 advertised: only what provably
/// cannot work is declined. Inside the handshake: each probe has what is left of the host's
/// budget (`handshake_probe_timeout`).
fn server_runs_here(server: &std::path::Path) -> Result<(), String> {
    let Some(version_timeout) = handshake_probe_timeout(PROBE_TIMEOUT, handshake_elapsed()) else {
        // As a timeout: no verdict, and the server is checked again before it starts.
        tracing::warn!(
            "no time was left in the handshake to run {} --version; leaving SP1 advertised, and \
             checking the server again before it starts",
            server.display()
        );
        return Ok(());
    };
    let probed = Instant::now();
    let (outcome, stdout) = probe_server_version(server, version_timeout);
    if let Outcome::Ran { code, stderr, .. } = &outcome {
        if let Some(refusal) = server_refusal(server, *code, &stdout, stderr) {
            return Err(refusal);
        }
    }
    let server = server.to_path_buf();
    match outcome {
        // It runs and is this worker's version. Then what it can do: see `server_capability`. Only
        // here, where `--version` came back, so the two probes fit the handshake: the second has
        // what is left of the first's budget, and at least a second (the binary is in the page
        // cache by now), if the handshake still has that.
        #[cfg(any(target_os = "linux", windows))]
        Outcome::Ran { .. } => match capability_in_handshake(&server, probed) {
            Capability::Present => Ok(()),
            Capability::Absent(why) => Err(why),
            Capability::Unknown(why) => {
                tracing::warn!(
                    "could not ask {} what it can do (--capabilities: {why}); leaving SP1 \
                     advertised, and checking again before its server starts",
                    server.display()
                );
                Ok(())
            }
        },
        // On a Mac: that it is the Metal build (SP1 Metal port V0's `--capabilities`).
        #[cfg(target_os = "macos")]
        Outcome::Ran { .. } => match capability_in_handshake(&server, probed) {
            Capability::Present => Ok(()),
            Capability::Absent(why) => Err(why),
            Capability::Unknown(why) => {
                tracing::warn!(
                    "could not tell whether {} is the Metal build of sp1-gpu-server ({why}); \
                         leaving SP1 advertised, and checking again before its server starts",
                    server.display()
                );
                Ok(())
            }
        },
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        Outcome::Ran { .. } => {
            let _ = probed;
            Ok(())
        }
        // Never came back inside the budget. The verdict stays `Ok` because this function's
        // contract is to decline only what provably cannot work, and a timeout is also what a
        // transiently overloaded host produces. But the warning must not pretend this is an
        // absence of evidence: the SDK's own `maybe_download_server` runs THE SAME
        // `path --version`, with no timeout, as the first step of prover init — so a probe
        // that hung is direct evidence about the very next thing SP1 will do.
        Outcome::TimedOut { stderr } => {
            tracing::warn!(
                "{} --version did not return within {:?} and was killed; leaving SP1 \
                 advertised, because an overloaded host produces this too. If a later SP1 job \
                 hangs at prover init, this is why: the SDK runs the same command with no \
                 timeout, so it will wedge where we gave up, and the job will be killed by \
                 the proving watchdog and released. Anything it managed to say first: {}",
                server.display(),
                version_timeout,
                if stderr.trim().is_empty() {
                    "(nothing)"
                } else {
                    stderr.trim()
                },
            );
            Ok(())
        }
        // The child started but the WAIT failed — realistically ECHILD, i.e. something else
        // reaped it (a `SIGCHLD` disposition of `SIG_IGN` inherited from a parent auto-reaps
        // every child and makes every waitpid return ECHILD). That says nothing about the
        // binary, so it must not reach the decline: `WORKER_DECLINED` is permanent for the
        // process, and `slot_eligible` never re-enables a declined slot.
        Outcome::Unsettled { err: e, stderr } => {
            tracing::warn!(
                "could not determine the outcome of {} --version ({e}); leaving SP1 \
                 advertised rather than declining on a verdict we do not have. Anything it said: \
                 {}",
                server.display(),
                if stderr.trim().is_empty() {
                    "(nothing)"
                } else {
                    stderr.trim()
                },
            );
            Ok(())
        }
        // It exited, but its output was still open when the budget ran out (a process it started
        // holds it, or this worker's reader did not get to run): its version cannot be read, so
        // no verdict, as for a timeout, and the server is checked again before it starts.
        Outcome::Incomplete { stderr, .. } => {
            tracing::warn!(
                "{} --version exited, but its output was still open after {:?}; leaving SP1 \
                 advertised, and checking the server again before it starts. Anything it said: {}",
                server.display(),
                version_timeout,
                if stderr.trim().is_empty() {
                    "(nothing)"
                } else {
                    stderr.trim()
                },
            );
            Ok(())
        }
        // Could not exec at all. Decline only when that is a property of the binary; a
        // transient condition (the file being rewritten, a fork failing under memory
        // pressure) must leave SP1 advertised, per this function's contract.
        Outcome::SpawnFailed {
            err,
            transient: true,
        } => {
            tracing::warn!(
                "{} could not be started right now ({err}); treating it as transient and \
                 leaving SP1 advertised",
                server.display()
            );
            Ok(())
        }
        Outcome::SpawnFailed { err, .. } => Err(spawn_refusal(&server, &err)),
    }
}

/// Why `server` cannot be this worker's server, from the error its start failed with: named as a
/// refusal by Windows' application control where it is one, with what to do about it.
fn spawn_refusal(server: &std::path::Path, err: &std::io::Error) -> String {
    match err
        .raw_os_error()
        .and_then(zkminer_prover_protocol::windows_program::application_control_error)
    {
        Some(feature) if cfg!(windows) => format!(
            "{}: {} cannot start: {feature} refused it ({err}). {}",
            zkminer_prover_protocol::types::SP1_SERVER_CANNOT_RUN,
            server.display(),
            zkminer_prover_protocol::windows_program::APPLICATION_CONTROL_REMEDY,
        ),
        _ => format!("cannot execute {}: {err}", server.display()),
    }
}

/// One thing a worker needs of its server: the line `sp1-gpu-server --capabilities` lists for it,
/// and what a server without it does, for the decline (it completes "<the server's path> ...").
/// A server built before the flag reports the same `--version` and refuses `--capabilities`.
#[cfg(any(target_os = "linux", windows))]
struct ServerNeed {
    capability: &'static str,
    without: &'static str,
}

/// The server's executor shares the guest's memory and trace ring with its runner process through
/// file descriptors, never names in `/dev/shm`. The confinement gives no SP1 process `/dev/shm`, so
/// a server without it fails every proof, after the job is claimed.
#[cfg(any(target_os = "linux", all(windows, test)))]
const FD_SHARED_MEMORY: ServerNeed = ServerNeed {
    capability: "fd-shared-memory",
    without: "cannot share memory with its executor's runner except through /dev/shm, which no \
              confined SP1 process may reach",
};

/// The server listens where this worker's environment says (`sp1_cuda::client`'s
/// `SOCKET_FROM_ENV_CAPABILITY`): on Linux in the worker's private directory
/// (`confinement::SOCKET_DIR_ENV`), on Windows on a pipe whose name ends with the token of this
/// start (`server_pipe::TOKEN_ENV`). A server built before these variables listens at the place
/// every host had, where the worker's client does not look (and where, on Linux, its confinement
/// lets it create nothing): every proof would fail, after the job is claimed. The miner replaces
/// such a server with the one it ships, unless `ZKMINER_SP1_SERVER_INSTALL=0` keeps it.
#[cfg(any(target_os = "linux", windows))]
const SOCKET_FROM_ENV: ServerNeed = ServerNeed {
    capability: "socket-from-env",
    without: "does not listen where this worker tells it to (the directory of its socket, or on \
              Windows the name of its pipe, which it is given in its environment), so no proof \
              would reach it",
};

/// What a worker needs of its server here. A server too old to list anything is declined for the
/// first.
#[cfg(target_os = "linux")]
const SERVER_NEEDS: &[ServerNeed] = &[FD_SHARED_MEMORY, SOCKET_FROM_ENV];
/// What a worker needs of its server here.
#[cfg(windows)]
const SERVER_NEEDS: &[ServerNeed] = &[SOCKET_FROM_ENV];

/// Whether the server has every one of [`SERVER_NEEDS`] (on a Mac:
/// `metal_device::SERVER_CAPABILITIES`).
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Debug, PartialEq)]
enum Capability {
    Present,
    /// It answered without it, or refused the flag: why, to decline with.
    Absent(String),
    /// The probe did not settle it (it timed out, or could not run just now): why.
    Unknown(String),
}

/// Runs `server --capabilities`, bounded by `timeout`, and looks for [`SERVER_NEEDS`].
#[cfg(any(target_os = "linux", windows))]
fn server_capability(server: &std::path::Path, timeout: Duration) -> Capability {
    let (outcome, stdout) = proc::output_with_timeout_capturing_stdout(
        std::process::Command::new(server).arg("--capabilities"),
        timeout,
        PROBE_STDERR_CAP,
    );
    // Whether it names its failures' causes, for reading them, and the proving settings it would
    // prove under (`provability`): an optional capability, never a reason to decline by itself.
    if matches!(outcome, Outcome::Ran { success: true, .. }) {
        provability::note_server_capabilities(&stdout);
    }
    capability_of(server, outcome, &stdout, SERVER_NEEDS)
}

/// [`server_capability`]'s verdict on what the probe gave, for a worker with these `needs` (at
/// least one): absent with the first of them the server does not list, or, for a server that
/// lists nothing at all, with the first.
#[cfg(any(target_os = "linux", windows))]
fn capability_of(
    server: &std::path::Path,
    outcome: Outcome,
    stdout: &str,
    needs: &[ServerNeed],
) -> Capability {
    let lacks = |need: &ServerNeed, detail: String| {
        Capability::Absent(format!(
            "{} {}: {detail}. Install the sp1-gpu-server this release ships, or let the miner \
             install it (do not set {}=0)",
            server.display(),
            need.without,
            bundled_server::INSTALL_ENV,
        ))
    };
    match outcome {
        Outcome::Ran { success: true, .. } => {
            let listed =
                |need: &&ServerNeed| stdout.lines().any(|line| line.trim() == need.capability);
            match needs.iter().find(|need| !listed(need)) {
                None => Capability::Present,
                Some(need) => lacks(
                    need,
                    format!("its --capabilities do not include {}", need.capability),
                ),
            }
        }
        Outcome::Ran { stderr, .. } => lacks(
            &needs[0],
            format!(
                "it is older than --capabilities ({})",
                stderr.lines().next().unwrap_or("").trim()
            ),
        ),
        Outcome::SpawnFailed {
            err,
            transient: false,
        } => lacks(&needs[0], format!("it cannot be run ({err})")),
        Outcome::SpawnFailed { err, .. } => Capability::Unknown(err.to_string()),
        Outcome::TimedOut { .. } => Capability::Unknown("--capabilities timed out".to_string()),
        // What it listed may be cut short: no verdict either way.
        Outcome::Incomplete { .. } => {
            Capability::Unknown("the --capabilities output did not all arrive".to_string())
        }
        Outcome::Unsettled { err, .. } => Capability::Unknown(err.to_string()),
    }
}

/// Runs `server --capabilities`, bounded by `timeout`, and checks it is the Metal build: it lists
/// every one of `metal_device::SERVER_CAPABILITIES` (SP1 Metal port V0, ZS1).
#[cfg(target_os = "macos")]
fn server_capability(server: &std::path::Path, timeout: Duration) -> Capability {
    let (outcome, stdout) = proc::output_with_timeout_capturing_stdout(
        std::process::Command::new(server).arg("--capabilities"),
        timeout,
        PROBE_STDERR_CAP,
    );
    metal_capability_of(server, outcome, &stdout)
}

/// The macOS [`server_capability`]'s verdict on what the probe gave.
#[cfg(target_os = "macos")]
fn metal_capability_of(server: &std::path::Path, outcome: Outcome, stdout: &str) -> Capability {
    let lacks = |detail: String| {
        Capability::Absent(format!(
            "{} is not the Metal build of sp1-gpu-server, which is the only one that runs on a \
             Mac: {detail}. Install the sp1-gpu-server-metal shipped beside this worker (built \
             from the same hemilabs/sp1 commit)",
            server.display()
        ))
    };
    match outcome {
        Outcome::Ran { success: true, .. } => {
            let missing = metal_device::missing_capabilities(stdout);
            if missing.is_empty() {
                Capability::Present
            } else {
                lacks(format!(
                    "its --capabilities do not include {}",
                    missing.join(", ")
                ))
            }
        }
        Outcome::Ran { stderr, .. } => lacks(format!(
            "it is older than --capabilities ({})",
            stderr.lines().next().unwrap_or("").trim()
        )),
        Outcome::SpawnFailed {
            err,
            transient: false,
        } => lacks(format!("it cannot be run ({err})")),
        Outcome::SpawnFailed { err, .. } => Capability::Unknown(err.to_string()),
        Outcome::TimedOut { .. } => Capability::Unknown("--capabilities timed out".to_string()),
        Outcome::Incomplete { .. } => {
            Capability::Unknown("the --capabilities output did not all arrive".to_string())
        }
        Outcome::Unsettled { err, .. } => Capability::Unknown(err.to_string()),
    }
}

/// How long `sp1-gpu-server --version` may take before we stop waiting.
///
/// The ceiling is set by the host, not the binary: this runs inside the Hello handshake,
/// which the host caps at `HANDSHAKE_TIMEOUT` and enforces by SIGKILLing the worker. The
/// floor is set by what an HONEST `--version` costs — the server here is 236 MB, and on a
/// cold page cache under the memory pressure this project documents (provers measured at
/// ~25 GB RSS) the loader alone can take seconds, so too tight a budget would SIGKILL a
/// healthy check. 5s is what it gets when the handshake has that much left
/// (`handshake_probe_timeout`); `the_handshake_budget_is_not_oversubscribed` checks that the
/// probes answer inside the host's cap however long each takes.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long `nvidia-smi` may take. It is the other fork in the handshake, and the one most
/// likely to hang: after an Xid, a bus fall-off or an ECC remap it blocks in the driver, in
/// uninterruptible sleep, on exactly the sick host this check exists to characterise.
const NVIDIA_SMI_TIMEOUT: Duration = Duration::from_secs(2);

/// When this worker's `main` began. The host starts its clock (`HANDSHAKE_TIMEOUT`) as it sends the
/// Hello, once it has started the worker, so the handshake's probes count their time from here
/// ([`handshake_probe_timeout`]), what `main` does before it reads the Hello included.
static WORKER_STARTED: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

/// Kept from the handshake's budget for what this worker's clock does not see: writing the answer
/// and the host reading it, and the time the host's clock ran before `main` began (the loader's,
/// after the host started the worker and sent the Hello).
const HANDSHAKE_ANSWER_RESERVE: Duration = Duration::from_millis(500);

/// Kept from the handshake's budget for each probe's own spawn, which the runner does not bound
/// or count (`proc::max_overhead`): starting a large image the system has not seen yet waits for an
/// anti-virus scan. A spawn that takes longer is seen by the next probe, in what is then left.
const SPAWN_ALLOWANCE: Duration = Duration::from_secs(1);

/// The shortest timeout a handshake probe is run with; with less left it is not run.
const MIN_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// How long this worker has run (`WORKER_STARTED`), which is what the handshake has spent.
fn handshake_elapsed() -> Duration {
    WORKER_STARTED
        .get()
        .map_or(Duration::ZERO, Instant::elapsed)
}

/// The timeout of one more probe that wants `want`, when the handshake has spent `elapsed`: what
/// is left of the host's `HANDSHAKE_TIMEOUT` once this probe's runner tail (`proc::max_overhead`),
/// its spawn (`SPAWN_ALLOWANCE`) and the answer (`HANDSHAKE_ANSWER_RESERVE`) are set aside, at
/// most `want`. `None` when that is under `MIN_PROBE_TIMEOUT`: the probe is not run, and its
/// question stays open, which declines nothing. A worker the host ends for an unanswered
/// handshake is a failed slot; one that answers in time with a question open is checked again
/// before its server starts.
fn handshake_probe_timeout(want: Duration, elapsed: Duration) -> Option<Duration> {
    let left = proc::HANDSHAKE_TIMEOUT
        .saturating_sub(elapsed)
        .saturating_sub(HANDSHAKE_ANSWER_RESERVE + SPAWN_ALLOWANCE + proc::max_overhead());
    let timeout = want.min(left);
    (timeout >= MIN_PROBE_TIMEOUT).then_some(timeout)
}

/// [`server_capability`] inside the handshake: with what `--version` (started at `probed`) left
/// of `PROBE_TIMEOUT`, at least a second, if the handshake still has that.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn capability_in_handshake(server: &std::path::Path, probed: Instant) -> Capability {
    let want = PROBE_TIMEOUT
        .saturating_sub(probed.elapsed())
        .max(Duration::from_secs(1));
    match handshake_probe_timeout(want, handshake_elapsed()) {
        Some(timeout) => server_capability(server, timeout),
        None => Capability::Unknown("no time was left in the handshake to ask".to_string()),
    }
}

/// Upper bound on captured probe stderr. A loader error is one line; anything willing to
/// write more than this is not telling us something we will read.
const PROBE_STDERR_CAP: u64 = 64 * 1024;

/// Run `sp1-gpu-server --version` under a hard wall-clock bound.
///
/// `Command::output()` -- what this replaces -- waits forever. That mattered because of
/// WHERE it runs: inside the Hello handshake, on the one thread that forks every worker in
/// the process. See `zkminer_prover_protocol::proc` for the rest of the reasoning and for
/// the capture/cap/kill details, all of which are shared with the other bounded probes.
fn probe_server_version(server: &std::path::Path, timeout: Duration) -> (Outcome, String) {
    proc::output_with_timeout_capturing_stdout(
        std::process::Command::new(server).arg("--version"),
        timeout,
        PROBE_STDERR_CAP,
    )
}

/// Why `server` cannot be this worker's server, from a `--version` that ran (exit status `code`,
/// and what it printed), or `None` when it reported this worker's SP1 version. Nothing replaces such
/// a server: this worker starts its server only after it has denied itself the network
/// ([`build_prover`]), and refuses one of another version before every start
/// ([`server_needs_no_download`]). So every proof it was offered for would fail, after its job was
/// claimed. The reason names what was seen: on Windows a loader status (a server that imports a DLL
/// that is not there exits 0xC0000135 and prints nothing), on Linux the loader's own words.
fn version_refusal(
    server: &std::path::Path,
    code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Option<String> {
    let want = sp1_primitives::SP1_CRATE_VERSION;
    let printed = stdout.trim();
    if printed == want {
        return None;
    }
    let low = stderr.to_ascii_lowercase();
    // Windows' application control refused it (or a DLL it loads): no other build of it helps.
    if let Some(feature) = code.and_then(|code| {
        zkminer_prover_protocol::windows_program::application_control_status(code as u32)
    }) {
        return Some(format!(
            "{}: {} cannot start: {feature} refused it, or a DLL it loads (it exits {:#x}). {}",
            zkminer_prover_protocol::types::SP1_SERVER_CANNOT_RUN,
            server.display(),
            code.unwrap_or_default() as u32,
            zkminer_prover_protocol::windows_program::APPLICATION_CONTROL_REMEDY,
        ));
    }
    let seen = if let Some(status) = code.and_then(loader_status) {
        format!("cannot start: Windows ends it with {status}")
    } else if low.contains("error while loading shared libraries")
        || low.contains("cannot open shared object file")
        || low.contains("symbol lookup error")
        || low.contains("glibc_")
    {
        format!("cannot start: {}", stderr.trim())
    } else if printed.is_empty() {
        match code {
            Some(0) => "prints no version".to_string(),
            Some(code) => format!(
                "exits with {code} ({:#x}) and prints no version",
                code as u32
            ),
            None => "is ended by a signal and prints no version".to_string(),
        }
    } else {
        format!("reports version {printed:?}")
    };
    Some(format!(
        "{}: {} {seen}, not version {want:?}, the one this worker was built with. Install the \
         sp1-gpu-server shipped beside this worker (built from the same hemilabs/sp1 commit)",
        zkminer_prover_protocol::types::SP1_SERVER_CANNOT_RUN,
        server.display()
    ))
}

/// The status Windows' loader ends a program with when it cannot start it (an NTSTATUS, as the
/// program's exit code), by name and meaning; `None` for any other code.
fn loader_status(code: i32) -> Option<&'static str> {
    Some(match code as u32 {
        0xC000_0135 => "STATUS_DLL_NOT_FOUND (0xC0000135): a DLL it needs was not found",
        0xC000_0139 => {
            "STATUS_ENTRYPOINT_NOT_FOUND (0xC0000139): a DLL it loads lacks a function it needs"
        }
        0xC000_0138 => {
            "STATUS_ORDINAL_NOT_FOUND (0xC0000138): a DLL it loads lacks a function it needs"
        }
        0xC000_007B => {
            "STATUS_INVALID_IMAGE_FORMAT (0xC000007B): it, or a DLL it loads, is not a 64-bit \
             Windows program"
        }
        0xC000_0142 => "STATUS_DLL_INIT_FAILED (0xC0000142): a DLL it loads failed to start",
        0xC000_012F => "STATUS_INVALID_IMAGE_NOT_MZ (0xC000012F): it is not a Windows program",
        0xC000_0428 => {
            "STATUS_INVALID_IMAGE_HASH (0xC0000428): Windows' code integrity refused it or a DLL \
             it loads"
        }
        0xC000_0145 => "STATUS_APP_INIT_FAILURE (0xC0000145): it failed to initialize",
        _ => return None,
    })
}

/// [`version_refusal`] for a `--version` run, with on Windows the DLL that `server` imports and
/// that is in none of the places Windows looks (its own directory, its `<name>-lib` directory, which
/// the worker puts first on the server's `PATH`, the system directory, `PATH`), when it exited
/// STATUS_DLL_NOT_FOUND and one can be named.
fn server_refusal(
    server: &std::path::Path,
    code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Option<String> {
    let refusal = version_refusal(server, code, stdout, stderr)?;
    #[cfg(windows)]
    if code.map(|code| code as u32) == Some(0xC000_0135) {
        if let Some(dll) = missing_dll(server) {
            return Some(format!("{refusal} ({dll} is the DLL it cannot find)"));
        }
    }
    Some(refusal)
}

/// The first DLL `server` imports by name that is in none of the places Windows looks for it when
/// the worker starts `server`, if one can be told (API sets and the system's known DLLs are always
/// found).
#[cfg(windows)]
fn missing_dll(server: &std::path::Path) -> Option<String> {
    use std::path::{Path, PathBuf};
    let image = std::fs::read(server).ok()?;
    let imports = zkminer_prover_protocol::windows_program::imported_dlls(&image)?;
    let mut places: Vec<PathBuf> = server.parent().map(Path::to_path_buf).into_iter().collect();
    if let Some(lib) = bundled_server::server_lib_dir() {
        places.push(lib);
    }
    places.push(PathBuf::from(std::env::var_os("SystemRoot")?).join("System32"));
    places.extend(std::env::var_os("PATH").map_or_else(Vec::new, |path| {
        std::env::split_paths(&path).collect::<Vec<_>>()
    }));
    imports.into_iter().find(|dll| {
        let api_set = dll.to_ascii_lowercase();
        !(api_set.starts_with("api-ms-") || api_set.starts_with("ext-ms-"))
            && !places.iter().any(|place| place.join(dll).is_file())
    })
}

/// True if the kernel driver reports at least one NVIDIA GPU, independent of nvidia-smi.
///
/// The same fallback the host-side detector uses. Present even in a container granted
/// compute capability but no CUDA user-space utilities.
#[cfg(not(windows))]
fn nvidia_gpu_in_proc() -> bool {
    match std::fs::read_dir("/proc/driver/nvidia/gpus") {
        Ok(mut d) => d.any(|e| e.is_ok()),
        // NotFound is real evidence: the driver is not loaded. Anything else — EMFILE under the
        // fd pressure this project documents, EACCES, EIO — means we could not LOOK, and folding
        // that into "there is no GPU" hands `sp1_usability` an `Err`, which is a permanent
        // decline for the process. That would undo the whole point of treating EMFILE as
        // transient two screens away.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            tracing::warn!(
                "could not read /proc/driver/nvidia/gpus ({e}); assuming a GPU IS present rather \
                 than declining SP1 permanently on an answer we do not have"
            );
            true
        }
    }
}

/// Windows has no `/proc` (a path rooted at `/` there is relative to the current drive, whose
/// root any local account may create folders in), so the second witness is the miner's own
/// discovery: it gives a worker a CUDA device id ([`CUDA_DEVICE_ID_ENV`]) only for a card
/// `nvidia-smi` listed. For such a worker an unanswered `nvidia-smi` here cannot tell that the card
/// is gone, and like the unreadable `/proc` above that is not evidence of absence: `true`, no
/// decline (a card really gone fails its first proof). A worker given none was started with no
/// NVIDIA card seen: `false`, and it declines as it did.
#[cfg(windows)]
fn nvidia_gpu_in_proc() -> bool {
    started_for_a_card(std::env::var(CUDA_DEVICE_ID_ENV).ok().as_deref())
}

/// What a decline for "no NVIDIA GPU" rests on, as it says: nvidia-smi and the second witness
/// [`nvidia_gpu_in_proc`] asks.
#[cfg(not(windows))]
const NO_NVIDIA_GPU_SEEN: &str = "neither nvidia-smi nor /proc/driver/nvidia/gpus reports one";
#[cfg(windows)]
const NO_NVIDIA_GPU_SEEN: &str =
    "nvidia-smi named none, and the miner gave this worker no card its discovery found";

/// Whether the miner gave this worker a CUDA device id (`value`, [`CUDA_DEVICE_ID_ENV`]).
#[cfg(any(windows, test))]
fn started_for_a_card(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim().parse::<u32>().is_ok())
}

#[cfg(test)]
mod second_witness_tests {
    /// Windows' stand-in for `/proc/driver/nvidia/gpus`: a card id the miner gave this worker,
    /// which it gives only for a card its discovery listed.
    #[test]
    fn only_a_card_id_from_the_miner_witnesses_a_card() {
        assert!(super::started_for_a_card(Some("0")));
        assert!(super::started_for_a_card(Some(" 3 ")));
        assert!(!super::started_for_a_card(None));
        assert!(!super::started_for_a_card(Some("")));
        assert!(!super::started_for_a_card(Some("cpu")));
    }
}

#[cfg(test)]
mod handshake_budget_tests {
    use super::*;

    /// The handshake's probes (nvidia-smi, `--version`, `--capabilities`) answer inside the host's
    /// cap however long each takes: each is taken to use its whole timeout, the runner's whole tail
    /// and a spawn of the whole allowance, from any start-up time that leaves room for the answer.
    /// A worker that starts quickly gives the first two probes all they ask for.
    #[test]
    fn the_handshake_budget_is_not_oversubscribed() {
        let answered_at = |startup: Duration| {
            let mut elapsed = startup;
            for want in [NVIDIA_SMI_TIMEOUT, PROBE_TIMEOUT, PROBE_TIMEOUT] {
                if let Some(timeout) = handshake_probe_timeout(want, elapsed) {
                    assert!(timeout <= want);
                    elapsed += SPAWN_ALLOWANCE + timeout + proc::max_overhead();
                }
            }
            elapsed + HANDSHAKE_ANSWER_RESERVE
        };
        for ms in (0..=proc::HANDSHAKE_TIMEOUT.as_millis() as u64).step_by(100) {
            let startup = Duration::from_millis(ms);
            if startup + HANDSHAKE_ANSWER_RESERVE <= proc::HANDSHAKE_TIMEOUT {
                let at = answered_at(startup);
                assert!(
                    at <= proc::HANDSHAKE_TIMEOUT,
                    "{startup:?}: answered at {at:?}"
                );
            }
        }
        assert_eq!(
            handshake_probe_timeout(NVIDIA_SMI_TIMEOUT, Duration::from_millis(300)),
            Some(NVIDIA_SMI_TIMEOUT)
        );
        assert_eq!(
            handshake_probe_timeout(PROBE_TIMEOUT, Duration::from_millis(800)),
            Some(PROBE_TIMEOUT)
        );
        assert_eq!(
            handshake_probe_timeout(PROBE_TIMEOUT, proc::HANDSHAKE_TIMEOUT),
            None
        );
    }
}

/// Cap SP1's core element threshold to a value this host's memory budget can actually carry.
///
/// Lives in `zkminer-prover-protocol` (`sp1_element_threshold_for_host_scale`, where the measurements
/// behind it are recorded) so the dispatcher computes exactly the threshold this worker will settle on
/// — it needs that figure to decide how much room to make for this worker on a shared card.
///
/// Caveat on the measured timings there: the test program is fibonacci(100), 5,466 cycles, so those
/// 55-58s are almost entirely the fixed Groth16 wrap (~23s reading the R1CS, ~5s solving 15.9M
/// constraints). The shard-count cost of a lower threshold barely registers there and WILL be larger
/// on a real job of millions of cycles. Treat the ordering as established and the magnitude as
/// unpriced.
fn sp1_element_threshold_for(scale: f64) -> Option<u64> {
    zkminer_prover_protocol::types::sp1_element_threshold_for_host_scale(scale)
}

/// Settle `SP1_GPU_ELEMENT_THRESHOLD` and SP1's two VRAM savers (`SP1_GPU_DROP_LDES`,
/// `SP1_GPU_RECOMPUTE_FIRST_LAYER`), the knobs measured to decide whether a proof completes at all
/// rather than merely slower.
///
/// Independent bounds, and the smallest wins:
///
/// * the HOST's memory, via `scale` — measured on this box, the wrap stage died at 18.0 GiB of
///   heap plus 7.0 GiB of shared memory against a 25.1 GiB per-worker ceiling;
/// * the card's record: a card whose SP1 proof once ran out of GPU memory carries a cap from the
///   dispatcher (`ZKMINER_SP1_ELEMENT_THRESHOLD_CAP`, `sp1_card_cap`);
/// * the CARD's FREE memory. SP1's own `local_gpu_opts` sizes from `cuda_memory_info().1`, the
///   card's TOTAL, discarding the free figure returned beside it, and runs a 24 GB-class card
///   without its savers. On a card it shares — a display, an idle risc0 worker's Groth16 cache —
///   that commits to a configuration larger than what is actually free and fails part-way
///   through, after the job is claimed and the collateral bonded. The dispatcher measures what is
///   free and passes it in `CUDA_VRAM_AVAILABLE_BYTES_ENV`; this turns it into the configuration
///   that fits on this vendor's server (`SP1_GPU_SERVER_NAME`), by the tables the dispatcher
///   predicts it with (`sp1_worker_sizing`).
///
/// The fork treats the threshold as a CAP on its own tier choice, never a raise, so the worst it
/// can do is leave performance on the table. That direction also matters for soundness: the shape
/// allow-list is enumerated against the compile-time `PADDED_ELEMENT_THRESHOLD`, so a value below
/// the constant yields shapes the circuit already accepts while one above it does not. The savers
/// change only how a shard is held on the card, not what is proved.
///
/// What `apply_sp1_element_threshold` sets when the operator has not: the threshold, and the savers
/// when the worker sets them (`None`: the server's own), or `None` when nothing bounds it.
fn element_threshold_to_apply(
    scale: f64,
    available_vram: Option<u64>,
    total_vram: Option<u64>,
    card_cap_raw: Option<&str>,
    gpu: zkminer_prover_protocol::types::Sp1Gpu,
    operator_lean: Option<bool>,
) -> Option<(u64, Option<bool>)> {
    let card_cap = zkminer_prover_protocol::types::sp1_card_cap(card_cap_raw, gpu, total_vram);
    let cap = [sp1_element_threshold_for(scale), card_cap]
        .into_iter()
        .flatten()
        .min();
    zkminer_prover_protocol::types::sp1_worker_sizing(
        gpu,
        total_vram,
        cap,
        available_vram,
        operator_lean,
    )
}

fn apply_sp1_element_threshold(scale: f64, available_vram: Option<u64>, total_vram: Option<u64>) {
    use zkminer_prover_protocol::types as t;
    // Never override what the operator set by hand: a threshold leaves everything to them, savers
    // only themselves.
    if std::env::var(zkminer_prover_protocol::types::SP1_ELEMENT_THRESHOLD_ENV).is_ok() {
        return;
    }
    let gpu = t::Sp1Gpu::from_server_name(std::env::var("SP1_GPU_SERVER_NAME").ok().as_deref());
    let operator_lean = t::sp1_operator_lean(|name| std::env::var(name).ok(), gpu, total_vram);
    // A card whose SP1 proof once ran out of GPU memory carries a cap from the dispatcher
    // (`sp1_shard_caps`), which it also applies when it predicts this worker's configuration
    // (`SizingCap`).
    let card_cap_raw =
        std::env::var(zkminer_prover_protocol::types::SP1_ELEMENT_THRESHOLD_CAP_ENV).ok();
    let card_cap = t::sp1_card_cap(card_cap_raw.as_deref(), gpu, total_vram);
    // For the log line only. The configuration itself comes from `sp1_worker_sizing`, the shared
    // function whose inputs the dispatcher reads too when it predicts this worker's configuration.
    let from_host = sp1_element_threshold_for(scale);
    let from_vram = available_vram.map(|a| {
        let cap = [
            from_host,
            card_cap,
            total_vram.map(t::sp1_fork_threshold_for_total_vram),
        ]
        .into_iter()
        .flatten()
        .min();
        match t::sp1_config_for_available_vram(gpu, total_vram, a, cap, operator_lean) {
            Some(c) => c.to_string(),
            None => format!(
                "{} ({} MiB free is below every measured configuration; using the smallest)",
                t::sp1_smallest_measured_config(gpu, total_vram, cap, operator_lean),
                a / (1024 * 1024)
            ),
        }
    });
    let Some((threshold, lean)) = element_threshold_to_apply(
        scale,
        available_vram,
        total_vram,
        card_cap_raw.as_deref(),
        gpu,
        operator_lean,
    ) else {
        return;
    };
    // Only lower the fork's own default. Where the table measures the default itself (the B70's 402M,
    // its server's own tier) and the card has room for it, the server is left to choose it.
    const DEFAULT_THRESHOLD: u64 = 402_653_184;
    if threshold < DEFAULT_THRESHOLD {
        // SAFETY: single-threaded startup, before any prover, server or thread exists.
        unsafe { std::env::set_var(t::SP1_ELEMENT_THRESHOLD_ENV, threshold.to_string()) };
    }
    let savers = match (lean, operator_lean) {
        (Some(lean), None) => {
            let value = if lean { "1" } else { "0" };
            // SAFETY: as above.
            unsafe {
                std::env::set_var(t::SP1_DROP_LDES_ENV, value);
                std::env::set_var(t::SP1_RECOMPUTE_FIRST_LAYER_ENV, value);
            }
            if lean {
                "on"
            } else {
                "off"
            }
        }
        (_, Some(_)) => "as the operator set them",
        (None, None) => "the server's own choice",
    };
    tracing::info!(
        "SP1 tuning on the {gpu:?} server: SP1_GPU_ELEMENT_THRESHOLD={threshold} (default \
         {DEFAULT_THRESHOLD}), VRAM savers {savers} — host budget allows {}, free VRAM allows {}{}",
        from_host
            .map(|t| t.to_string())
            .unwrap_or_else(|| "no limit".into()),
        from_vram.unwrap_or_else(|| "unknown".into()),
        card_cap
            .map(|c| format!(
                ", this card's record allows {c} (a proof here ran out of GPU memory)"
            ))
            .unwrap_or_default(),
    );
}

/// The environment variable sp1-gpu-server reads for its progress file (`sp1_prover::worker`'s
/// `PROGRESS_FILE_ENV`). A string here: the server is a separate binary of the fork, which may not
/// have it, and then nothing is written.
const SP1_PROGRESS_FILE_ENV: &str = "SP1_PROGRESS_FILE";

/// `--install-artifacts` (`zkminer_prover_protocol::types::INSTALL_ARTIFACTS_ARG`): the warm-up's
/// installs (`warmup::warm_up`, which uses no GPU), its progress and outcome written to `out` as a
/// `Warmup`'s are. The exit status: 0 once installed.
fn install_artifacts(mut out: impl io::Write) -> i32 {
    if let Some(failure) = bundled_server::install_failure() {
        tracing::warn!("{failure}");
    }
    let resp = match warmup::warm_up(&mut |status, done_bytes, total_bytes| {
        // A closed pipe is reported by the final answer's write below.
        let _ = write_message(
            &mut out,
            &WorkerResponse::SetupProgress {
                request_id: 0,
                status: status.to_string(),
                done_bytes,
                total_bytes,
            },
        );
    }) {
        Ok(report) => WorkerResponse::WarmupDone {
            request_id: 0,
            summary: report.summary,
            groth16_helper: report.groth16_helper,
        },
        Err(e) => WorkerResponse::Error {
            request_id: 0,
            kind: ErrorKind::Internal,
            message: format!("installing the SP1 Groth16 artifacts failed: {e:#}"),
        },
    };
    let installed = matches!(resp, WorkerResponse::WarmupDone { .. });
    match write_message(&mut out, &resp) {
        Ok(()) if installed => 0,
        _ => 1,
    }
}

/// This worker's progress file in `dir`: one per worker process, so two cards' servers never share
/// one (the miner's Windows sweep of dead workers' files knows the name).
fn progress_file_in(dir: &std::path::Path) -> std::path::PathBuf {
    dir.join(format!("zkminer-sp1-progress-{}.txt", std::process::id()))
}

/// The most of the progress file that is read: the server writes one line of a few hundred bytes.
/// A longer file is not the server's (on Windows another Low-integrity worker can write in the
/// directory it is in) and is skipped, never read whole.
const MAX_PROGRESS_FILE: u64 = 4096;

/// The server's counts in the progress file at `path`, if it holds a line that reads as such.
fn read_progress_file(path: &std::path::Path) -> Option<KindCounts> {
    use std::io::Read;
    let mut line = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_PROGRESS_FILE + 1)
        .read_to_string(&mut line)
        .ok()?;
    if line.len() as u64 > MAX_PROGRESS_FILE {
        return None;
    }
    parse_progress_line(&line)
}

/// The IPC writer, shared between the worker loop and the progress poller.
type IpcOut = std::sync::Arc<std::sync::Mutex<Box<dyn io::Write + Send>>>;

static IPC_OUT: std::sync::OnceLock<IpcOut> = std::sync::OnceLock::new();

/// A handle on the shared IPC writer. Each message is written under its own lock: the poller holds
/// it for a whole message (`write_message` through `report`), and the loop writes nothing while a
/// poller runs.
struct SharedOut(IpcOut);

impl io::Write for SharedOut {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).flush()
    }
}

/// One kind's task counts in the server's progress file: (done, submitted).
type KindCounts = HashMap<String, (u32, u32)>;

/// Parses the server's progress line (`proof=<id> KIND=done/submitted ...`). `None` for a line it
/// cannot read, e.g. one caught half written.
fn parse_progress_line(line: &str) -> Option<KindCounts> {
    let mut words = line.split_whitespace();
    words.next()?.strip_prefix("proof=")?;
    let mut counts = HashMap::new();
    for word in words {
        let (kind, ratio) = word.split_once('=')?;
        let (done, submitted) = ratio.split_once('/')?;
        counts.insert(
            kind.to_string(),
            (done.parse().ok()?, submitted.parse().ok()?),
        );
    }
    Some(counts)
}

/// Where a proof is, from the server's task counts (protocol 16): `Prove` with the shards proven
/// and submitted (the total final once execution is done) until the wrap starts, then `Finish`,
/// from the shrink's submission (the benchmark's wrap time covers the shrink and the Groth16 or
/// PLONK wrap). The host weighs the stages by the job and the card; the worker only says where it
/// is.
fn stage_report(counts: &KindCounts) -> zkminer_prover_protocol::StageReport {
    use zkminer_prover_protocol::{ProveStage, StageReport};
    let get = |k: &str| counts.get(k).copied().unwrap_or((0, 0));
    let wrapping = ["SHRINK_WRAP", "GROTH16_WRAP", "PLONK_WRAP"]
        .iter()
        .any(|k| get(k).1 > 0);
    if wrapping {
        return StageReport {
            stage: ProveStage::Finish,
            done: 0,
            total: 0,
            total_final: true,
        };
    }
    let (done, submitted) = get("PROVE_SHARD");
    StageReport {
        stage: ProveStage::Prove,
        done: done.min(submitted),
        total: submitted,
        total_final: get("CORE_EXECUTE").0 > 0,
    }
}

/// Reads the server's progress file while a proof runs and sends the host a `Progress` when it
/// moves. Stopped and joined on drop.
struct ProgressPoller {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ProgressPoller {
    fn start(request_id: u64) -> Self {
        let path = std::env::var_os(SP1_PROGRESS_FILE_ENV).map(std::path::PathBuf::from);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (Some(path), Some(out)) = (path, IPC_OUT.get().cloned()) else {
            return Self { stop, thread: None };
        };
        // A previous proof's counts must not read as this one's.
        let _ = std::fs::remove_file(&path);
        let flag = stop.clone();
        let thread = std::thread::Builder::new()
            .name("sp1-progress".into())
            .spawn(move || {
                let send = |report: zkminer_prover_protocol::StageReport| {
                    let msg = WorkerResponse::ProveStage { request_id, report };
                    let _ = write_message(&mut SharedOut(out.clone()), &msg);
                };
                // Until the server writes its first counts: the proving key, the first tasks.
                let mut last = zkminer_prover_protocol::StageReport {
                    stage: zkminer_prover_protocol::ProveStage::Setup,
                    done: 0,
                    total: 0,
                    total_final: true,
                };
                send(last);
                while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(500));
                    let Some(counts) = read_progress_file(&path) else {
                        continue;
                    };
                    let report = stage_report(&counts);
                    if report == last || flag.load(std::sync::atomic::Ordering::Relaxed) {
                        continue;
                    }
                    last = report;
                    send(report);
                }
            })
            .ok();
        Self { stop, thread }
    }
}

impl Drop for ProgressPoller {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn run_worker_loop(ipc_stdout: impl io::Write + Send + 'static) -> Result<()> {
    // macOS (ZS3d): read on a thread of its own, so the loop can adapt between jobs.
    #[cfg(not(target_os = "macos"))]
    let mut stdin = BufReader::new(io::stdin().lock());
    #[cfg(target_os = "macos")]
    let commands = spawn_command_reader();
    // Shared, so the progress poller can report while a proof runs (see `ProgressPoller`).
    let shared: IpcOut =
        std::sync::Arc::new(std::sync::Mutex::new(Box::new(BufWriter::new(ipc_stdout))));
    let _ = IPC_OUT.set(shared.clone());
    let mut stdout = SharedOut(shared);

    // Lazy-init the CUDA prover on first Prove/Benchmark command, not at startup.
    // CudaProver initialization is expensive (spawns sp1-gpu-server, CUDA context)
    // and would block the handshake response if done before the message loop.
    //
    // `held.pk_cache` keeps one proving key per unique ELF. The key depends only on the program, so
    // reusing it across proofs of the same ELF avoids a costly setup() every call AND stops leaking a
    // fresh GPU-resident key per proof (the old code mem::forget'd the key each time). VRAM is now
    // bounded to O(unique ELFs) instead of O(proofs).
    let mut held = ServerHolders::new();
    // macOS (ZS9): when the server runs (persistent or per job), and the server the handshake
    // starts in the background. See `server_lifecycle`.
    #[cfg(target_os = "macos")]
    let lifecycle = server_lifecycle::lifecycle();
    #[cfg(target_os = "macos")]
    let mut prewarm: server_lifecycle::Prewarm<sp1_sdk::blocking::CudaProver> =
        server_lifecycle::Prewarm::idle();
    // Lazy CPU prover used ONLY for the pre-claim EXECUTE (cycle-measurement) path. SP1 execution is
    // pure CPU emulation, so measuring on a `CpuProver` yields the identical cycle count the CUDA
    // prover would while never spinning up `sp1-gpu-server` — keeping the sizing path as cheap as
    // risc0's. See `run_execute_sp1`.
    let mut cpu_executor: Option<sp1_sdk::blocking::CpuProver> = None;
    // Set when the connection to the server is lost, which ends the loop. See `ServerLost`.
    let mut server_lost: Option<anyhow::Error> = None;
    // Which card this worker drives, chosen by the dispatcher.
    //
    // NOT `CUDA_VISIBLE_DEVICES`. The SDK sets that itself on the `sp1-gpu-server` child from the id
    // given here, and reaches that child over a per-device socket `/tmp/sp1-cuda-<id>.sock`. If the
    // dispatcher had filtered OUR view instead, the runtime would renumber the surviving card to
    // ordinal 0, the id the SDK derives and the id the server is told would disagree, and the server
    // — which asserts "Expected only one CUDA device as a u32" — exits within seconds. That was the
    // failure that made SP1 look unpinnable, and it is why the device arrives in a variable of our
    // own while the CUDA runtime keeps seeing every card.
    //
    // Absent or unparsable means "let the SDK choose", which is device 0 — the previous behaviour, so
    // a worker started by hand or by an older dispatcher is unaffected.
    let cuda_device_id: Option<u32> = std::env::var(CUDA_DEVICE_ID_ENV)
        .ok()
        .and_then(|v| v.trim().parse().ok());
    let host_budget: Option<u64> = std::env::var(HOST_MEM_BUDGET_ENV)
        .ok()
        .and_then(|v| v.trim().parse().ok());
    let vram_bytes: Option<u64> = std::env::var(CUDA_VRAM_BYTES_ENV)
        .ok()
        .and_then(|v| v.trim().parse().ok());
    // What is actually FREE on this card, which is what the sizing must use. Falls back to the
    // capacity figure when the dispatcher did not measure it (an older dispatcher, or a card
    // `nvidia-smi` could not read), which is the behaviour that predates this variable.
    let available_vram: Option<u64> = std::env::var(CUDA_VRAM_AVAILABLE_BYTES_ENV)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .or(vram_bytes);
    let sp1_scale = sp1_memory_scale(host_budget);
    tracing::info!(
        "SP1 memory scale {:.2} (host budget {}, card VRAM {})",
        sp1_scale,
        host_budget
            .map(|b| format!("{:.1} GiB", b as f64 / 1024.0 / 1024.0 / 1024.0))
            .unwrap_or_else(|| "unknown".into()),
        vram_bytes
            .map(|b| format!("{:.1} GB", b as f64 / 1e9))
            .unwrap_or_else(|| "unknown".into()),
    );
    // Each vendor's server has its own measured tables, and the operator's savers pick among them
    // (`sp1_measured_configs`), as the dispatcher sizes it (`SizingCap`).
    apply_sp1_worker_tuning(sp1_scale, available_vram, vram_bytes);
    #[cfg(windows)]
    windows_tuning::apply_sycl_wrap_persistent_pk(vram_bytes);
    #[cfg(windows)]
    windows_tuning::apply_cuda_groth16_helper();
    #[cfg(windows)]
    windows_tuning::apply_hip_readbacks();
    match cuda_device_id {
        Some(id) => tracing::info!("SP1 worker will drive CUDA device {id}"),
        None => tracing::info!(
            "no {CUDA_DEVICE_ID_ENV} set; the SP1 SDK will choose its own CUDA device (0)"
        ),
    }
    // Scale SP1's memory appetite to the machine it is actually on.
    //
    // WHAT THIS DOES AND DOES NOT FIX. It does NOT lower `sp1-gpu-server`'s hard VRAM floor (more than
    // 10 GiB in the fork this repo pins, 24 GB upstream — see `min_vram_bytes_for_backend`):
    // that is a tier check on the device, made before any proving option exists, and
    // `SP1CoreOpts` never even crosses into the server crate. A card below the floor is refused
    // whatever we set, which is why the dispatcher declines to create a slot there at all.
    //
    // What it does address is the limit that actually bound on this box, measured with
    // SP1 pinned to the 24,564 MiB RTX 4090. The core proof and the Groth16 witness completed; the
    // worker then died in the wrap at 18.0 GiB of heap plus 7.0 GiB of shared memory — 25.0 GiB
    // against a 25.1 GiB per-worker ceiling, killed by its own cgroup (CONSTRAINT_MEMCG) rather than
    // by the host. So on a 28 GiB box SP1 is HOST-memory-bound, not VRAM-bound, once it is on a card
    // its server will accept.
    //
    // AND WHAT IT DOES NOT REACH, measured the same day by running it both ways. With the tuning
    // below applied (SHARD_SIZE 2^23, 3 core workers, 6 recursion provers) the worker died at
    // `anon-rss 18909692kB, shmem-rss 7329476kB` — BYTE-IDENTICAL to the untuned run's
    // `18911064kB / 7329476kB`, on the same 15,965,950 constraints. The tuning changed nothing,
    // because the phase that fails is the Groth16 WRAP, whose cost is fixed by the circuit:
    // `~/.sp1/circuits/groth16/v6.0.0` holds a 5.9 GB proving key and a 2.4 GB R1CS, ~8 GB of
    // artifacts loaded every time, and the 7.0 GiB of shared memory is that key mapped in. No shard
    // size or worker count moves it.
    //
    // So this tuning helps a host where the CORE and RECURSION phases bind — they are the ones it
    // scales, and both already completed here. It does not make SP1 fit a small host: the wrap alone
    // sets a floor above this 28 GiB box's 25.1 GiB per-worker ceiling, on either card. Anyone
    // reading this hoping to run SP1 on 16 GiB should know that up front.
    //
    // The levers are the stage concurrency and queue depths the prover uses, which is what drives
    // both figures: `DEFAULT_NUM_CORE_WORKERS = 4`, `DEFAULT_NUM_RECURSION_PROVER_WORKERS = 8` and
    // their buffer depths (`sp1/crates/prover/src/worker/config.rs`). Every one is read from the
    // environment, and the server inherits our environment — and SP1's own source carries
    // `TODO: base default values on system information`, i.e. upstream agrees these should scale
    // with the machine and currently do not. Plus `SP1CoreOpts::shard_size`, cycles per shard, on
    // our side of the SDK.
    //
    // DIRECTION IS ONE-WAY. The factor is clamped to at most 1.0, so this can only ever reduce the
    // defaults. Scaling them UP on a bigger machine might well be correct, but nothing here has
    // measured that, and a guess in that direction risks the freeze this whole subsystem exists to
    // prevent. The floor of 1 per stage keeps every pipeline stage alive.
    //
    // `ZKMINER_SP1_NO_AUTOTUNE=1` disables it, for bisecting a proving failure against stock SDK
    // behaviour.
    // Host budget the STOCK defaults are assumed to need, and how far below it the defaults are
    // scaled: `SP1_REFERENCE_BUDGET_BYTES` and `SP1_MIN_SCALE` in `zkminer-prover-protocol`, shared so
    // the dispatcher can predict the tier this worker settles on.
    fn sp1_memory_scale(host_budget: Option<u64>) -> f64 {
        zkminer_prover_protocol::types::sp1_memory_scale(
            host_budget,
            // The flag rules (`env_flag`), as the dispatcher reads it to predict this tier.
            zkminer_prover_protocol::env_flag::flag(
                zkminer_prover_protocol::types::SP1_NO_AUTOTUNE_ENV,
                false,
            )
            .0,
        )
    }

    /// Apply the scaled stage concurrency to our own environment, which the forked
    /// `sp1-gpu-server` inherits.
    ///
    /// `set_var` is sound here: this runs once, before any prover or server exists, on the single
    /// thread that has not yet spawned anything.
    fn apply_sp1_worker_tuning(scale: f64, available_vram: Option<u64>, total_vram: Option<u64>) {
        // On a Mac the Metal server's settings own these knobs (SP1 Metal port ZS3, Z10: one
        // budget for unified memory). The CUDA tables' element-threshold cap and the scaled
        // `SP1_WORKER_*` counts would override the 2^27 / 2^28 rows whose measured footprints the
        // choice at server start is made from. What an operator set by hand still reaches the
        // server, which reads it.
        if cfg!(target_os = "macos") {
            tracing::info!(
                "SP1 on Metal: the CUDA host and VRAM tuning is not applied; the server's Metal \
                 settings (SP1_METAL_TIER_SETTINGS, chosen at server start) size it"
            );
            return;
        }
        // The element threshold is settled FIRST and unconditionally, because the two inputs are
        // independent: a host with plenty of RAM gives `scale >= 1.0` and no host-derived threshold,
        // while the card it is attached to may still be half full. Returning early on `scale` alone —
        // which is what this did — skipped the VRAM cap in exactly the case it exists for.
        apply_sp1_element_threshold(scale, available_vram, total_vram);
        if scale >= 1.0 {
            return;
        }
        // (variable, SDK default). Scaled together so the pipeline stays balanced — shrinking the
        // provers without shrinking the queues that feed them just moves the backlog.
        let knobs: &[(&str, usize)] = &[
            // The executor's shared-memory trace ring. Included, but MEASURED NOT TO HELP here —
            // recorded because the arithmetic is seductive and the measurement is the only thing that
            // settles it.
            //
            // The theory: `TRACE_CHUNK_SLOTS` slots of a fixed 2 GiB each
            // (`MINIMAL_TRACE_CHUNK_THRESHOLD = 2147483648 / size_of::<MemValue>()`, so slots ×
            // that × size_of is exactly 2 GiB per slot), i.e. 10 GiB at the default 5. It survives
            // the GPU override, unlike `SHARD_SIZE` — `local_gpu_opts` rewrites only `shard_size`,
            // `sharding_threshold.element_threshold` and `global_dependencies_opt`. (That was an
            // older SP1. At sp1 9a0de74 a proving slot is 256 MiB, `MINIMAL_TRACE_CHUNK_THRESHOLD`
            // = 16,777,216 entries of 16 B, so about 1.4 GiB at the default 5; and the execute
            // before the proof stages the gas-estimation ring, `GAS_TRACE_CHUNK_SLOTS` slots of
            // ~2.2 GiB, which this knob does not reach.)
            //
            // The measurement, on the 4090 across three runs: `shmem-rss` in the OOM record was
            // 7,329,476 kB at slots=5, at slots=4, and at an explicit slots=2 — byte-identical every
            // time. So whatever that ~7.0 GiB is, this knob does not reach it, and `anon-rss` sat at
            // ~18.0 GiB throughout as well. Env-level tuning does not move this workload.
            //
            // Kept anyway: it is honest about the cap on hosts where the ring IS the binding cost, it
            // costs nothing when it is not, and the next person deserves to know it was tried.
            ("TRACE_CHUNK_SLOTS", 5),
            // NO `SHARD_SIZE` HERE, and it is worth saying why, because it is the obvious knob.
            //
            // `SP1CoreOpts::default()` does read `SHARD_SIZE` from the environment, so setting it
            // looks like it works — and on the CPU path it would. On the GPU path it is inert:
            // `sp1-gpu/crates/prover_components/src/builder.rs::local_gpu_opts` calls
            // `SP1CoreOpts::default()` and then immediately overwrites `opts.shard_size = 1 << 24`
            // unconditionally, before handing the result to `with_core_opts`. The server decides its
            // own shard size and its own `sharding_threshold` from the card's VRAM tier, and neither
            // can be influenced from outside. Setting it would only log a change that does not happen.
            //
            // The same goes for `ELEMENT_THRESHOLD`, which is the knob that would actually matter —
            // overwritten by the tier on the same lines. And it must never be raised anyway: the
            // recursion shape allow-list is enumerated against the compile-time
            // `PADDED_ELEMENT_THRESHOLD`, so a larger value produces a shape the circuit cannot
            // accept, while lowering stays inside the enumerated set.
            ("SP1_WORKER_NUM_CORE_WORKERS", 4),
            ("SP1_WORKER_CORE_BUFFER_SIZE", 4),
            ("SP1_WORKER_NUM_RECURSION_PROVER_WORKERS", 8),
            ("SP1_WORKER_RECURSION_PROVER_BUFFER_SIZE", 8),
            ("SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS", 4),
            ("SP1_WORKER_RECURSION_EXECUTOR_BUFFER_SIZE", 4),
            ("SP1_WORKER_NUM_SPLICING_WORKERS", 2),
            ("SP1_WORKER_SPLICING_BUFFER_SIZE", 2),
            ("SP1_WORKER_NUM_DEFERRED_WORKERS", 4),
            ("SP1_WORKER_DEFERRED_BUFFER_SIZE", 2),
        ];
        for (name, default) in knobs {
            // Never override what the operator set by hand.
            if std::env::var(name).is_ok() {
                continue;
            }
            let floor = if *name == "TRACE_CHUNK_SLOTS" { 2 } else { 1 };
            let scaled = (((*default as f64) * scale).round() as usize).max(floor);
            if scaled < *default {
                tracing::info!("SP1 tuning: {name}={scaled} (default {default})");
                // SAFETY: single-threaded startup, before any prover, server or thread exists.
                unsafe { std::env::set_var(name, scaled.to_string()) };
            }
        }
    }

    macro_rules! get_prover {
        ($p:expr) => {
            match $p {
                Some(ref mut p) => Ok(p),
                None => {
                    // macOS (ZS9): the server the handshake started in the background, waited
                    // for; a fresh start only if it gave none.
                    #[cfg(target_os = "macos")]
                    let built = match prewarm.take() {
                        Some(prewarmed) => Ok(prewarmed),
                        None => build_prover(cuda_device_id),
                    };
                    #[cfg(not(target_os = "macos"))]
                    let built = build_prover(cuda_device_id);
                    match built {
                        Ok(built) => Ok($p.insert(built)),
                        Err(msg) => Err(msg),
                    }
                }
            }
        };
    }

    loop {
        // macOS (ZS3d): while no command is waiting, act on the runtime adaptation (a tier switch,
        // a pause, a resume): between jobs, never during one.
        #[cfg(target_os = "macos")]
        let next = loop {
            match commands.recv_timeout(ADAPT_TICK) {
                Ok(next) => break next,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    adapt_between_jobs(
                        &mut held,
                        &mut prewarm,
                        &mut cpu_executor,
                        lifecycle,
                        cuda_device_id,
                        false,
                    );
                    // ZS11: a background start deferred while RISC Zero held the GPU.
                    prewarm_if_deferred(&held, &mut prewarm, lifecycle, cuda_device_id);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    break Err(zkminer_prover_protocol::FrameError::UnexpectedEof)
                }
            }
        };
        #[cfg(not(target_os = "macos"))]
        let next = read_message(&mut stdin);
        let cmd: WorkerCommand = match next {
            Ok(cmd) => cmd,
            Err(zkminer_prover_protocol::FrameError::UnexpectedEof) => {
                tracing::info!("Host closed stdin, shutting down");
                break;
            }
            // Not a shutdown: the exit code says so (0 is what a worker asked to stop returns).
            Err(e) => anyhow::bail!("cannot read the miner's command: {e}"),
        };
        // macOS (ZS3): a CPU prover the previous command flagged is built by now, or not coming.
        #[cfg(target_os = "macos")]
        metal_tier::command_arrived();

        match cmd {
            WorkerCommand::Hello { protocol_version } => {
                tracing::info!("Hello from host (protocol v{protocol_version})");
                // Refuse the handshake rather than advertise a capability we do not have.
                // Answering HelloAck here is what let the miner claim SP1 jobs it could
                // not prove -- see `sp1_usability`. Reported as an Error so the host logs
                // the REASON and skips sp1 instead of silently advertising it.
                //
                // Deliberately not a new HelloAck field: the codec is bincode, which is
                // not self-describing, so adding one is a wire break between a new host
                // and an older worker. This uses existing protocol surface.
                // Every worker runs guests, so every worker must have been built with the executor
                // zk-miner runs (`executor_build`). A measure-only worker never proves (it sizes on
                // the CPU executor), so the GPU usability probe is irrelevant and must not gate — or
                // forkserver-probe from — its handshake. A normal (proving) worker is still gated by
                // the probe.
                let usable = executor_build::check_worker().and_then(|()| {
                    if sp1_measure_only() {
                        Ok(())
                    } else {
                        sp1_usability()
                    }
                });
                if let Err(reason) = usable {
                    tracing::error!(
                        "SP1 is NOT usable on this host, so this worker will not \
                         advertise it: {reason}"
                    );
                    let resp = WorkerResponse::Error {
                        request_id: 0,
                        kind: ErrorKind::ResourceExhausted,
                        message: format!("sp1 unavailable on this host: {reason}"),
                    };
                    write_message(&mut stdout, &resp)?;
                    return Err(HandshakeDeclined.into());
                }
                let resp = WorkerResponse::HelloAck {
                    protocol_version: PROTOCOL_VERSION,
                    backend: BACKEND_SP1.to_string(),
                    sdk_version: format!("sp1-sdk {}", sp1_sdk::SP1_CIRCUIT_VERSION),
                    worker_version: WORKER_VERSION.to_string(),
                };
                write_message(&mut stdout, &resp)?;
                // macOS (ZS9): the handshake passed (the kill switch and the Mac checks of
                // `sp1_usability`), so start the server in the background now: the first job then
                // finds it running, its prover built and its pipeline states made.
                // macOS (ZS3d): adapt the server's settings to the memory available from now on (a
                // proving worker only; off when the operator forced a setting). Before the prewarm,
                // so that its server start is the adaptation's first.
                #[cfg(target_os = "macos")]
                if !sp1_measure_only() {
                    metal_tier::adapt_start();
                }
                #[cfg(target_os = "macos")]
                start_prewarm(
                    &held,
                    &mut prewarm,
                    lifecycle,
                    cuda_device_id,
                    "after the handshake",
                    true,
                );
            }

            // Which card this worker's server will open (protocol 24), asked right after the
            // handshake: the miner refuses a worker that is not on its slot's card alone.
            WorkerCommand::Devices => {
                let resp = WorkerResponse::Devices {
                    seen: server_devices_seen(cuda_device_id),
                };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::Capabilities => {
                let (gpu_available, gpu_name) = detect_gpu();
                let resp = WorkerResponse::CapabilitiesReport {
                    backend: BACKEND_SP1.to_string(),
                    version: sp1_sdk::SP1_CIRCUIT_VERSION.to_string(),
                    supported_benchmarks: vec![
                        BENCH_SHA256_CHAIN.to_string(),
                        BENCH_ECDSA_VERIFY.to_string(),
                        BENCH_BIGINT_MUL.to_string(),
                        BENCH_MEMORY_MERKLE.to_string(),
                        BENCH_CHACHA_MIX.to_string(),
                        zkminer_prover_protocol::BENCH_ZKOP_MIX.to_string(),
                    ],
                    gpu_available,
                    gpu_name,
                };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::Benchmark { programs, .. } => {
                tracing::info!("Running benchmarks...");
                if sp1_measure_only() {
                    // Benchmarking builds the CudaProver (forks sp1-gpu-server) — exactly what a
                    // measure-only worker must never do. Refuse on the protocol; the dispatcher never
                    // sends this to the measure slot, so this is defense in depth against a misroute.
                    let resp = WorkerResponse::Error {
                        request_id: 0,
                        kind: ErrorKind::Internal,
                        message: "measure-only SP1 worker does not benchmark".to_string(),
                    };
                    write_message(&mut stdout, &resp)?;
                    continue;
                }
                // R2 (ZS4): only Metal compress is benchmarked. Refused before this arm builds a
                // prover, so the host fails this slot's benchmark with the reason instead of pricing
                // it. The worker's background prewarm (after the handshake and after the warm-up)
                // may already have started the hybrid server for jobs; it is not used here.
                if let Some(why) = hybrid_benchmark_refusal() {
                    tracing::error!("{why}");
                    let resp = WorkerResponse::Error {
                        request_id: 0,
                        kind: ErrorKind::Internal,
                        message: why,
                    };
                    write_message(&mut stdout, &resp)?;
                    continue;
                }
                #[cfg(target_os = "macos")]
                metal_start::log_power_state("benchmark");
                // macOS (ZS3d): a downshift or a pause decided while idle is applied first.
                #[cfg(target_os = "macos")]
                adapt_between_jobs(
                    &mut held,
                    &mut prewarm,
                    &mut cpu_executor,
                    lifecycle,
                    cuda_device_id,
                    true,
                );
                #[cfg(target_os = "macos")]
                release_cpu_prover_in_the_way(&mut held, &mut prewarm, &mut cpu_executor);
                // macOS (ZS3d): from here to the end of the job the adaptation's samples count only
                // against the level (the Groth16 helper's phase inflates the reading).
                #[cfg(target_os = "macos")]
                let _proof_running = metal_tier::proof_running();
                match get_prover!(held.prover) {
                    Ok(p) => {
                        if let Err(refused) = guest_may_run(0, true) {
                            write_message(&mut stdout, &refused)?;
                            continue;
                        }
                        canary_or_decline(&*p);
                        let run = run_benchmarks(
                            p,
                            &mut held.benchmark_keys,
                            &programs,
                            &mut |entry, program_index, total| {
                                // A closed pipe is reported by the final result's write below.
                                let _ = write_message(
                                    &mut stdout,
                                    &WorkerResponse::BenchmarkProgress {
                                        entry: entry.clone(),
                                        program_index,
                                        total_programs: total,
                                    },
                                );
                            },
                        );
                        // Answered even when the server is gone. What completed stands, and the host
                        // then recycles this slot as after any benchmark, waiting for its memory to
                        // come back before the next card's turn. A worker that just exited would
                        // skip both.
                        //
                        // Zero rows is a failure, and an answer of zero rows hides it: the host
                        // skips an empty result without a word.
                        let resp = if run.out_of_memory {
                            let message = format!(
                                "an SP1 benchmark ran out of GPU memory at this shard size: {}",
                                run.failed.join("; ")
                            );
                            tracing::error!("{message}");
                            WorkerResponse::Error {
                                request_id: 0,
                                kind: ErrorKind::ResourceExhausted,
                                message,
                            }
                        } else if run.results.is_empty() {
                            let message =
                                format!("no SP1 benchmark completed: {}", run.failed.join("; "));
                            tracing::error!("{message}");
                            WorkerResponse::Error {
                                request_id: 0,
                                kind: ErrorKind::Internal,
                                message,
                            }
                        } else {
                            WorkerResponse::BenchmarkResult {
                                results: run.results,
                            }
                        };
                        write_message(&mut stdout, &resp)?;
                        if let Some(lost) = run.server_lost {
                            server_lost = Some(lost);
                            break;
                        }
                        // macOS (ZS9): a per-job worker ends its server after each job.
                        #[cfg(target_os = "macos")]
                        if server_lifecycle::retire_after_job(lifecycle) {
                            retire_server(&mut held, "per-job lifecycle, after a benchmark");
                        }
                    }
                    Err(message) => {
                        log_server_refusal(&message);
                        let resp = WorkerResponse::Error {
                            request_id: 0,
                            kind: ErrorKind::Internal,
                            message,
                        };
                        write_message(&mut stdout, &resp)?;
                    }
                }
            }

            WorkerCommand::Prove {
                request_id,
                elf,
                input_data,
                po2: _, // SP1 does not use segment sizing
                program_id,
                witness,
                measured,
                output,
            } => {
                tracing::info!("Proving request {request_id} ({} bytes ELF)", elf.len());
                // A witness-construction job (protocol 22): its input is read from its bundle and
                // checked before anything else is paid for; a command that breaks the witness
                // contract, or an input that is not the bundle's, is refused here (typed).
                let witness_input = match witness
                    .as_ref()
                    .map(|w| witness_prove::read_input(w, &input_data, output))
                {
                    None => None,
                    Some(Ok(input)) => Some(input),
                    Some(Err(refusal)) => {
                        let resp = WorkerResponse::Error {
                            request_id,
                            kind: refusal.kind(),
                            message: refusal.to_string(),
                        };
                        write_message(&mut stdout, &resp)?;
                        continue;
                    }
                };
                if sp1_measure_only() {
                    // Proving builds the CudaProver (forks sp1-gpu-server) — exactly what a
                    // measure-only worker must never do. Refuse on the protocol; the dispatcher never
                    // routes a Prove to the measure slot, so this is defense in depth against a misroute.
                    let resp = WorkerResponse::Error {
                        request_id,
                        kind: ErrorKind::Internal,
                        message: "measure-only SP1 worker does not prove".to_string(),
                    };
                    write_message(&mut stdout, &resp)?;
                    continue;
                }
                // macOS (ZS3): a CPU prover held from an earlier `Execute` is dropped first when it is
                // what keeps every server setting out.
                // macOS (ZS3d): a downshift or a pause decided while idle is applied first.
                #[cfg(target_os = "macos")]
                adapt_between_jobs(
                    &mut held,
                    &mut prewarm,
                    &mut cpu_executor,
                    lifecycle,
                    cuda_device_id,
                    true,
                );
                // macOS (ZS13b): this proof's guest memory, as the dispatcher charged it, counts in
                // the choice of the server's setting until the job is answered; a running server it
                // does not fit beside is ended first.
                #[cfg(target_os = "macos")]
                let _guest = make_room_for_guest(&mut held, &mut prewarm);
                #[cfg(target_os = "macos")]
                release_cpu_prover_in_the_way(&mut held, &mut prewarm, &mut cpu_executor);
                // macOS (ZS3d): from here to the end of the job the adaptation's samples count only
                // against the level (the Groth16 helper's phase inflates the reading).
                #[cfg(target_os = "macos")]
                let _proof_running = metal_tier::proof_running();
                // The server first, then the confinement: once confined, this worker can start none.
                let prover_for_proof = match get_prover!(held.prover) {
                    Ok(p) => p,
                    Err(message) => {
                        // A DECLINE, answered on the protocol, rather than a panic the dispatcher can
                        // only read as "the worker vanished". See `build_prover`.
                        log_server_refusal(&message);
                        // macOS (ZS11, fix round 1): a refusal while the adaptation is paused (it
                        // was, or this very start's refusal paused it; not a decline) is marked for
                        // the dispatcher before it is sent, so it is a free wait there. Told by this
                        // worker's own state, not by the message's text alone.
                        #[cfg(target_os = "macos")]
                        if metal_tier::refused_as_paused(&message) {
                            metal_coexist::note_refused_while_paused(request_id);
                        }
                        let resp = WorkerResponse::Error {
                            request_id,
                            kind: ErrorKind::Internal,
                            message,
                        };
                        write_message(&mut stdout, &resp)?;
                        continue;
                    }
                };
                if let Err(refused) = guest_may_run(request_id, true) {
                    write_message(&mut stdout, &refused)?;
                    continue;
                }
                canary_or_decline(&*prover_for_proof);
                // Announce proof START so the miner can move the job from Queued to Proving.
                // Without this the job displays "Queued (waiting for GPU)" for the whole proof.
                let started = WorkerResponse::Progress {
                    request_id,
                    fraction: 0.0,
                    elapsed_secs: 0.0,
                    segments: None,
                };
                write_message(&mut stdout, &started)?;
                // `run_proof`'s prove-only SDK calls — `setup` (vkey/pk derivation) and
                // the GPU `prove` — run on the fully attacker-controlled ELF and are NOT exercised by
                // the Execute measurement gate, so a crafted ELF that executes cleanly (hence measures
                // feasible and gets CLAIMED) can still panic here. The Execute arm already wraps its
                // SDK calls in catch_unwind for exactly this reason; the Prove arm must too, or the
                // worker dies on a CLAIMED job, the dispatcher charges a healthy slot, the retry loop
                // crashes every GPU, and the program is never classed bad. A caught panic is a bad job.
                // Reports the server's task counts while the proof runs; stopped (and joined) before
                // the answer is written.
                let poller = ProgressPoller::start(request_id);
                let outcome =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                        || match &witness_input {
                            None => run_proof(
                                prover_for_proof,
                                &mut held.pk_cache,
                                &elf,
                                &input_data,
                                program_id,
                                measured,
                            )
                            .map(witness_prove::WitnessOutcome::Proved),
                            Some(input) => run_witness_proof(
                                prover_for_proof,
                                &mut held.pk_cache,
                                &elf,
                                input,
                                program_id,
                            ),
                        },
                    ));
                drop(poller);
                match outcome {
                    Ok(Ok(witness_prove::WitnessOutcome::Proved((
                        journal,
                        seal,
                        duration_secs,
                        cycles,
                    )))) => {
                        let resp = WorkerResponse::ProofResult {
                            request_id,
                            journal,
                            seal,
                            duration_secs,
                            cycles,
                            succinct: None,
                        };
                        write_message(&mut stdout, &resp)?;
                    }
                    Ok(Ok(witness_prove::WitnessOutcome::Diverged(d))) => {
                        tracing::warn!(
                            "witness proof {request_id}: the execution did not reproduce its bundle \
                             (a {}-byte journal, exit code {}); nothing was proven",
                            d.journal_len,
                            d.exit_code
                        );
                        let resp = WorkerResponse::JournalDiverged {
                            request_id,
                            journal: d.journal,
                            journal_len: d.journal_len,
                            journal_sha256: d.journal_sha256,
                            exit_kind: d.exit_kind,
                            exit_code: d.exit_code,
                            cycles: d.cycles,
                        };
                        write_message(&mut stdout, &resp)?;
                    }
                    Err(panic) => {
                        let text = panic_text(&*panic);
                        let resp = if is_executor_environment_fault(&text) {
                            environment_fault_or_decline(&*prover_for_proof, &text);
                            WorkerResponse::Error {
                                request_id,
                                kind: ErrorKind::Internal,
                                message: format!(
                                    "SP1's executor could not be set up for this proof: {text}"
                                ),
                            }
                        } else {
                            // Ambiguous, not the job's: a panic in the prove path can be the
                            // card's or the client's as well as the guest's, so it gets a second
                            // card before anyone is blamed.
                            WorkerResponse::Error {
                                request_id,
                                kind: ErrorKind::ProofFailed,
                                message: "SP1 prover panicked on this ELF (malformed or hostile \
                                          program, or a fault of this card)"
                                    .to_string(),
                            }
                        };
                        write_message(&mut stdout, &resp)?;
                    }
                    Ok(Err(e)) if e.is::<ServerLost>() => {
                        // No answer: the host reads the EOF as this worker dying, which it is, and
                        // retries on a new one. The job is not at fault unless it does this to every
                        // server it is retried on, which the host's count of failed attempts sees as
                        // for any other failure.
                        server_lost = Some(e);
                        break;
                    }
                    Ok(Err(e)) => {
                        // Bounded as it is formatted (`bounded_error_message`).
                        let msg =
                            zkminer_prover_protocol::bounded_error_message(format_args!("{e:#}"));
                        // The vkey-binding bails are THIS binary's own host-authored strings, not
                        // guest text (the executor's errors are a typed enum with no free-form guest
                        // field), so matching them is safe — unlike matching the guest-controlled
                        // `message` body, which nothing here does. Check them BEFORE is_gpu_oom so a
                        // permanent program-level mismatch is reported as such and never misread as a
                        // transient GPU OOM.
                        if is_executor_environment_fault(&msg) {
                            // Its executor could not be set up: this worker's fault, not the job's.
                            environment_fault_or_decline(&*prover_for_proof, &msg);
                        }
                        let kind = prove_error_kind(&msg);
                        // The server named the cause (`failure-cause-v1`): its kind, by type.
                        let kind = typed_failure_kind(&e).unwrap_or(kind);
                        let resp = WorkerResponse::Error {
                            request_id,
                            kind,
                            message: msg,
                        };
                        write_message(&mut stdout, &resp)?;
                    }
                }
                // macOS (ZS9): a per-job worker ends its server after each job, once answered.
                #[cfg(target_os = "macos")]
                if server_lifecycle::retire_after_job(lifecycle) {
                    retire_server(&mut held, "per-job lifecycle, after a proof");
                }
            }

            WorkerCommand::Cancel { request_id } => {
                tracing::info!("Cancel requested for {request_id}");
                let resp = WorkerResponse::Cancelled { request_id };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::CalibrateSegmentLimit { request_id, .. } => {
                tracing::warn!("CalibrateSegmentLimit not supported by SP1");
                let resp = WorkerResponse::Error {
                    request_id,
                    kind: ErrorKind::Internal,
                    message: "SP1 does not support segment limit calibration".to_string(),
                };
                write_message(&mut stdout, &resp)?;
            }

            // A measurement, and a deep check (protocol 26), which executes the job again with the
            // deeper layers of the check the host sized for it: one path, but for what the check
            // runs.
            cmd @ (WorkerCommand::Execute { .. } | WorkerCommand::Sp1DeepCheck { .. }) => {
                let (request_id, elf, input_data, check) = match cmd {
                    WorkerCommand::Execute {
                        request_id,
                        elf,
                        input_data,
                        // NOT used on the SP1 sizing path: deriving SP1's vkey needs `setup`,
                        // which is ~minutes on CPU and would blow the host's measure watchdog. The
                        // binding is enforced host-side (registry byte-binding → measure-ELF ==
                        // prove-ELF) and on the prove path's vkey gate instead. See
                        // `run_execute_sp1`.
                        program_id: _,
                        // risc0's segment size; SP1 shards on its own.
                        po2: _,
                        // The measurement's layers of the pre-claim provability check
                        // (`provability`).
                        sp1_check,
                    } => (
                        request_id,
                        elf,
                        input_data,
                        provability::CheckOpts::measurement(sp1_check),
                    ),
                    WorkerCommand::Sp1DeepCheck {
                        request_id,
                        elf,
                        input_data,
                        request,
                    } => {
                        tracing::info!(
                            "Sp1DeepCheck request {request_id}: precompile check {}, full check \
                             under {} CPU-s with {} records",
                            request.precompile_check,
                            request.full_check_cpu_secs,
                            request.full_check_records
                        );
                        (
                            request_id,
                            elf,
                            input_data,
                            provability::CheckOpts::with_layers(request),
                        )
                    }
                    _ => unreachable!("matched above"),
                };
                // Real cycle measurement for SP1, matching risc0's Execute arm, so the miner sizes
                // SP1 jobs on a measured count rather than the submitter-declared `expectedCycles`.
                // Runs on the CPU executor (no gpu-server), built once per worker: by the host's
                // `Warmup` before the first request (below), else here.
                tracing::info!(
                    "Execute (sizing) request {request_id} ({} bytes ELF)",
                    elf.len()
                );
                // A crafted ELF is refused from its program headers alone, before the server, the
                // confinement or the CPU prover (about 7 GiB, built on a worker's first request) is
                // paid for. `run_execute_sp1` checks again, for any other caller.
                if let Err(e) = refuse_oversized_elf(&elf) {
                    write_message(
                        &mut stdout,
                        &WorkerResponse::Error {
                            request_id,
                            kind: ErrorKind::InvalidInput,
                            message: e.to_string(),
                        },
                    )?;
                    continue;
                }
                // A worker that proves starts its server before it confines itself (which takes
                // `connect` away); one that only measures keeps no socket at all.
                let keep_server = !sp1_measure_only();
                // macOS (ZS9): not confined, so it needs no server first, and it neither starts
                // one nor waits for the prewarm (a CPU command must not wait for a GPU setup). A
                // persistent worker with no server prewarms in the background instead, if it fits.
                #[cfg(target_os = "macos")]
                let keep_server = keep_server && {
                    make_room_for_cpu_prover(&mut held, &mut prewarm, cpu_executor.is_none());
                    start_prewarm(
                        &held,
                        &mut prewarm,
                        lifecycle,
                        cuda_device_id,
                        "beside a CPU command",
                        false,
                    );
                    false
                };
                if keep_server {
                    if let Err(message) = get_prover!(held.prover) {
                        log_server_refusal(&message);
                        write_message(
                            &mut stdout,
                            &WorkerResponse::Error {
                                request_id,
                                kind: ErrorKind::Internal,
                                message,
                            },
                        )?;
                        continue;
                    }
                }
                if let Err(refused) = guest_may_run(request_id, keep_server) {
                    write_message(&mut stdout, &refused)?;
                    continue;
                }
                let Some(cpu) = cpu_prover(&mut cpu_executor) else {
                    let resp = WorkerResponse::Error {
                        request_id,
                        kind: ErrorKind::Internal,
                        message: "failed to initialise the SP1 CPU executor for sizing".to_string(),
                    };
                    write_message(&mut stdout, &resp)?;
                    continue;
                };
                canary_or_decline(cpu);
                // The ELF bytes are fully attacker-controlled, and SP1's parser/executor
                // (`Elf::from` / `setup` / `execute().run()`) CAN panic on a malformed registered ELF
                // rather than returning Err. A panic unwinding out of the loop would have the
                // dispatcher score a HEALTHY proving slot as failed — the very outcome the executor
                // builder above is wrapped to avoid. Contain the attacker-data path too: a caught
                // panic is a property of the job (InvalidInput), not of this worker.
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_execute_sp1(cpu, &elf, &input_data, &check)
                }));
                match outcome {
                    Ok(Ok((cycles, journal, duration_secs, peak_host_bytes, check))) => {
                        tracing::info!(
                            "Execute {request_id}: {cycles} cycles in {duration_secs:.2}s, peak \
                             host {} MiB",
                            peak_host_bytes / (1024 * 1024)
                        );
                        let resp = WorkerResponse::ExecuteResult {
                            request_id,
                            cycles,
                            duration_secs,
                            journal_len: journal.len() as u64,
                            peak_host_bytes,
                            // One no fulfil could carry is reported by its length alone.
                            journal: (journal.len() <= EXECUTE_JOURNAL_MAX_BYTES)
                                .then_some(journal),
                            // Nothing the guest reads is host entropy: an SP1 guest's `sys_rand` is an
                            // in-guest PRNG with a fixed seed (sp1-zkvm `syscalls/sys.rs`, PRNG_SEED),
                            // and the executor answers every syscall from the stdin (HINT_LEN /
                            // HINT_READ), the run itself, or a hook, which is a fixed function of what
                            // the guest wrote to it. The proof nonce is not visible to the guest.
                            host_entropy_reads: Some(0),
                            // SP1 runs once: it has no segment size for a guest to steer on.
                            user_cycles: None,
                            keccak_cycles: None,
                            sp1_check: Some(check),
                        };
                        write_message(&mut stdout, &resp)?;
                    }
                    Ok(Err(e)) => {
                        // Bounded as it is formatted (`bounded_error_message`).
                        let msg =
                            zkminer_prover_protocol::bounded_error_message(format_args!("{e:#}"));
                        // Execution failure is NOT proof failure: the guest may trip the cycle cap
                        // (canonicalized to "exceeded cycle limit …", which the host classifies as
                        // too-heavy), fail the vkey bind, or simply error on this input. All are
                        // properties of the job, not of this worker, so report InvalidInput and keep
                        // the healthy worker alive. Unless the executor itself could not be set up,
                        // before the guest ran: that is this worker's.
                        let kind = if is_executor_environment_fault(&msg) {
                            environment_fault_or_decline(cpu, &msg);
                            ErrorKind::Internal
                        } else {
                            ErrorKind::InvalidInput
                        };
                        let resp = WorkerResponse::Error {
                            request_id,
                            kind,
                            message: msg,
                        };
                        write_message(&mut stdout, &resp)?;
                    }
                    Err(panic) => {
                        // A panic in the attacker-data path: same InvalidInput classification, worker
                        // stays alive (the loop continues; the slot is not scored failed). Unless the
                        // executor itself could not be set up, as above.
                        let text = panic_text(&*panic);
                        let resp = if is_executor_environment_fault(&text) {
                            environment_fault_or_decline(cpu, &text);
                            WorkerResponse::Error {
                                request_id,
                                kind: ErrorKind::Internal,
                                message: format!(
                                    "SP1's executor could not be set up for sizing: {text}"
                                ),
                            }
                        } else {
                            WorkerResponse::Error {
                                request_id,
                                kind: ErrorKind::InvalidInput,
                                message: "SP1 executor panicked while sizing this ELF (malformed \
                                          or hostile program)"
                                    .to_string(),
                            }
                        };
                        write_message(&mut stdout, &resp)?;
                    }
                }
            }

            WorkerCommand::ProgramId { request_id, elf } => {
                // The verifying-key hash, from SP1's `setup` on the same lazily built CPU prover the
                // sizing path uses: no `sp1-gpu-server`, no CUDA. Minutes of CPU, which is why
                // `Execute` does not do it; a caller that needs the binding asks for it once per ELF.
                tracing::info!(
                    "ProgramId request {request_id} ({} bytes ELF): SP1 setup on the CPU",
                    elf.len()
                );
                // A crafted ELF is refused from its program headers alone, before the server, the
                // confinement or the CPU prover (about 7 GiB, built on a worker's first request) is
                // paid for. `sp1_program_id` checks again, for any other caller.
                if let Err(e) = refuse_oversized_elf(&elf) {
                    write_message(
                        &mut stdout,
                        &WorkerResponse::Error {
                            request_id,
                            kind: ErrorKind::InvalidInput,
                            message: e.to_string(),
                        },
                    )?;
                    continue;
                }
                // A worker that proves starts its server before it confines itself (which takes
                // `connect` away); one that only measures keeps no socket at all.
                let keep_server = !sp1_measure_only();
                // macOS (ZS9): not confined, so it needs no server first, and it neither starts
                // one nor waits for the prewarm (a CPU command must not wait for a GPU setup). A
                // persistent worker with no server prewarms in the background instead, if it fits.
                #[cfg(target_os = "macos")]
                let keep_server = keep_server && {
                    make_room_for_cpu_prover(&mut held, &mut prewarm, cpu_executor.is_none());
                    start_prewarm(
                        &held,
                        &mut prewarm,
                        lifecycle,
                        cuda_device_id,
                        "beside a CPU command",
                        false,
                    );
                    false
                };
                if keep_server {
                    if let Err(message) = get_prover!(held.prover) {
                        log_server_refusal(&message);
                        write_message(
                            &mut stdout,
                            &WorkerResponse::Error {
                                request_id,
                                kind: ErrorKind::Internal,
                                message,
                            },
                        )?;
                        continue;
                    }
                }
                if let Err(refused) = guest_may_run(request_id, keep_server) {
                    write_message(&mut stdout, &refused)?;
                    continue;
                }
                let Some(cpu) = cpu_prover(&mut cpu_executor) else {
                    let resp = WorkerResponse::Error {
                        request_id,
                        kind: ErrorKind::Internal,
                        message: "failed to initialise the SP1 CPU prover for setup".to_string(),
                    };
                    write_message(&mut stdout, &resp)?;
                    continue;
                };
                canary_or_decline(cpu);
                let started = Instant::now();
                // Submitter-controlled bytes reach `setup`, which can panic on a malformed ELF: a
                // caught panic is a property of the ELF (InvalidInput), as on the Execute arm.
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    sp1_program_id(cpu, &elf)
                }));
                let resp = match outcome {
                    Ok(Ok(program_id)) => {
                        let duration_secs = started.elapsed().as_secs_f64();
                        tracing::info!("ProgramId {request_id}: setup took {duration_secs:.1}s");
                        WorkerResponse::ProgramIdResult {
                            request_id,
                            program_id,
                            duration_secs,
                        }
                    }
                    Ok(Err(e)) => WorkerResponse::Error {
                        request_id,
                        kind: ErrorKind::InvalidInput,
                        message: zkminer_prover_protocol::bounded_error_message(format_args!(
                            "{e:#}"
                        )),
                    },
                    Err(_) => WorkerResponse::Error {
                        request_id,
                        kind: ErrorKind::InvalidInput,
                        message: "SP1 setup panicked on this ELF (malformed or hostile program)"
                            .to_string(),
                    },
                };
                write_message(&mut stdout, &resp)?;
            }

            // The RISC Zero Keccak STARK stage's CPU unit commands (protocol 20): not an SP1 worker's.
            WorkerCommand::PqParams { request_id }
            | WorkerCommand::Rewrap { request_id, .. }
            | WorkerCommand::Grind { request_id, .. }
            | WorkerCommand::GrindNonce { request_id, .. } => {
                let resp = WorkerResponse::Error {
                    request_id,
                    kind: ErrorKind::InvalidInput,
                    message: "an SP1 worker does not run the RISC Zero Keccak stage".to_string(),
                };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::Warmup { request_id } if sp1_measure_only() => {
                // A measure-only worker proves nothing, so it needs no Groth16 artifacts: its one
                // setup is the CPU prover its `Execute` and `ProgramId` run on, about 170
                // CPU-seconds and a 7.4 GB peak (38 s with five free cores, 92 s with two, nearly
                // three minutes with one), built here, outside any request's watchdog. The miner
                // asks before the first sizing request of each spawn (`set_up_measure_slot`);
                // `zkminer simulate` before READY and before a request whose worker was respawned.
                //
                // Then what its first sizing request would do before it ran a guest: the worker
                // confines itself and runs its executor's canary. Done here, while nothing of a
                // requester's has reached this process, because the miner believes an exit with
                // `WORKER_EXIT_DECLINED` only from a worker it has sent no guest: one that ran a
                // guest may have been taken over by it, and exits as that guest likes.
                let started = Instant::now();
                let resp = if let Some(cpu) = cpu_prover(&mut cpu_executor) {
                    if let Err(refused) = guest_may_run(request_id, false) {
                        write_message(&mut stdout, &refused)?;
                        continue;
                    }
                    canary_or_decline(cpu);
                    WorkerResponse::WarmupDone {
                        request_id,
                        summary: format!(
                            "CPU prover ready in {:.1}s",
                            started.elapsed().as_secs_f64()
                        ),
                        groth16_helper: false,
                    }
                } else {
                    WorkerResponse::Error {
                        request_id,
                        kind: ErrorKind::Internal,
                        message: "failed to initialise the SP1 CPU executor for sizing".to_string(),
                    }
                };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::Warmup { request_id } => {
                // macOS (ZS9): the circuit preparation below (12-14 GiB at peak on a host that
                // has not built the stripped circuit yet) never runs beside a server (8.1 GiB
                // prewarmed, 5.1 GiB after a job): a prewarm in flight is ended without waiting for
                // its setup, and a held server is retired. Both are prewarmed again after.
                #[cfg(target_os = "macos")]
                {
                    prewarm.abandon("before the warm-up's circuit preparation");
                    retire_server(&mut held, "before the warm-up's circuit preparation");
                }
                // Outside any proof's watchdog: the artifact download alone can take minutes.
                tracing::info!("warming up: Groth16 circuit artifacts and helper setup");
                // Test aid (ZS4, a Mac only): `ZKMINER_TEST_FORCE_FAIL=warmup` fails it before any
                // work. Elsewhere `force_fail_knob` is `None` and the warm-up runs as before.
                let forced = forced_failure_in(force_fail_knob().as_deref(), "warmup");
                let warmed = match forced {
                    Some(forced) => Err(anyhow::anyhow!("{forced}")),
                    None => warmup::warm_up(&mut |status, done_bytes, total_bytes| {
                        // A closed pipe is reported by the final answer's write below.
                        let _ = write_message(
                            &mut stdout,
                            &WorkerResponse::SetupProgress {
                                request_id,
                                status: status.to_string(),
                                done_bytes,
                                total_bytes,
                            },
                        );
                    }),
                };
                let resp = match warmed {
                    Ok(report) => {
                        tracing::info!("warm-up done: {}", report.summary);
                        WorkerResponse::WarmupDone {
                            request_id,
                            summary: report.summary,
                            groth16_helper: report.groth16_helper,
                        }
                    }
                    Err(e) => {
                        tracing::error!("warm-up failed: {e:#}");
                        WorkerResponse::Error {
                            request_id,
                            kind: ErrorKind::Internal,
                            message: format!("sp1 warm-up failed: {e:#}"),
                        }
                    }
                };
                write_message(&mut stdout, &resp)?;
                #[cfg(target_os = "macos")]
                start_prewarm(
                    &held,
                    &mut prewarm,
                    lifecycle,
                    cuda_device_id,
                    "after the warm-up",
                    true,
                );
            }

            WorkerCommand::Shutdown => {
                tracing::info!("Shutdown requested, exiting");
                break;
            }
        }
    }

    // macOS (ZS9): a server still starting in the background is ended without waiting for its
    // setup (the dispatcher's shutdown waits 5 s before it kills the group). An error return
    // above ends it the same way, when `prewarm` is dropped.
    #[cfg(target_os = "macos")]
    prewarm.abandon("the worker is exiting");
    // `held` is dropped on the way out, which releases the GPU, and ends the server: without that,
    // a clean exit would leave it running, holding ~18.6 GB of VRAM. After a lost connection too,
    // as a server can close its connection and live on.
    match server_lost {
        Some(lost) => Err(lost),
        None => Ok(()),
    }
}

fn detect_gpu() -> (bool, Option<String>) {
    detect_gpu_within(NVIDIA_SMI_TIMEOUT)
}

/// The PCI address of the card this worker's server will open (`WorkerCommand::Devices`), by the
/// server it runs (`warmup::server_name`). The CUDA server is given CUDA device `cuda_device_id`
/// by the SDK (`CUDA_VISIBLE_DEVICES` on the server, under the `CUDA_DEVICE_ORDER` it inherits), so
/// that device is asked of the CUDA driver; the HIP and SYCL servers pin themselves with the
/// `HIP_VISIBLE_DEVICES` / `ZE_AFFINITY_MASK` this worker has too, so its own HIP runtime or Level
/// Zero loader shows what they will. No answer for the Metal server (not on PCI), or a worker the
/// miner gave no card.
fn server_devices_seen(cuda_device_id: Option<u32>) -> Result<Vec<String>, String> {
    use zkminer_prover_protocol::gpu_devices as gpu;
    match warmup::server_name().as_str() {
        "sp1-gpu-server" => {
            let id = cuda_device_id.ok_or("this worker was given no CUDA device")?;
            gpu::cuda::pci_bus_id(id).map(|pci| pci.into_iter().collect())
        }
        "sp1-gpu-server-hip" => gpu::hip::pci_bus_ids(),
        "sp1-gpu-server-sycl" => gpu::ze::pci_bus_ids(),
        other => Err(format!("{other} does not open a PCI device")),
    }
}

/// [`detect_gpu`], giving `nvidia-smi` `timeout`.
fn detect_gpu_within(timeout: Duration) -> (bool, Option<String>) {
    // A Mac has no nvidia-smi to ask: its one GPU is the Apple GPU, which the Metal build of the
    // server drives (SP1 Metal port ZS1). An unsupported Mac reports none; `metal_device` says why.
    #[cfg(target_os = "macos")]
    if let Ok(gpu) = metal_device::support() {
        return (true, Some(gpu.name.clone()));
    }
    // Bounded, because this is the OTHER fork inside the Hello handshake and the one most
    // likely to hang: `nvidia-smi` blocks in the driver after an Xid, a bus fall-off or an
    // ECC remap. Bounding the `sp1-gpu-server` probe while leaving this unbounded would have
    // left the handshake — and with it the process-wide spawner thread — wedgeable anyway.
    let (outcome, stdout) = proc::output_with_timeout_capturing_stdout(
        zkminer_prover_protocol::trust::nvidia_smi()
            .args(["--query-gpu=name", "--format=csv,noheader,nounits"]),
        timeout,
        16 * 1024,
    );
    if let Outcome::Ran { success: true, .. } = outcome {
        let name = stdout.trim().to_string();
        if !name.is_empty() {
            return (true, Some(name));
        }
    } else {
        // Absence of an answer is not absence of a GPU; `sp1_usability` cross-checks
        // /proc/driver/nvidia/gpus for exactly this reason.
        tracing::warn!("nvidia-smi did not answer ({}) ", outcome.describe());
    }
    (false, None)
}

/// Cycle cap for the pre-claim EXECUTE (sizing) path, mirroring the risc0 worker's
/// `execute_session_cycle_limit`. The guest here runs UNCLAIMED and submitter-controlled, so a
/// runaway is a free DoS lever and the result is only a sizing estimate. In the pinned build the cap
/// surfaces from the executor as the string `"cycle limit reached"` (NOT the `ExceededCycleLimit`
/// variant), which `canonicalize_sp1_execute_error` rewrites to the canonical "exceeded cycle limit …"
/// so the host classifies it as "too heavy" and negative-caches it — rather than the guest running
/// until the host's ~120 s measure watchdog SIGKILLs the worker. (A watchdog SIGKILL is now ALSO
/// negative-cached host-side — see the dispatcher's `execute_cycles` timeout branch — so a guest too
/// slow to trip the cap inside the window is still never re-measured forever.) The default (2e9)
/// matches risc0's and is ~21× the largest proof observed on this market (~9.3e7 cycles), so it cannot
/// false-cap a real job. Override with `ZKMINER_SP1_EXECUTE_MAX_CYCLES` (0 = unlimited, which removes
/// this protection — rely on the watchdog-timeout negative-cache instead).
fn sp1_execute_cycle_limit() -> Option<u64> {
    parse_sp1_execute_cycle_limit(
        std::env::var("ZKMINER_SP1_EXECUTE_MAX_CYCLES")
            .ok()
            .as_deref(),
    )
}

/// Pure parser behind [`sp1_execute_cycle_limit`], split out so the cap logic is testable without
/// mutating process-global env. `None` env → default; `Some("0")` → unlimited; a non-numeric value →
/// default (fail safe: keep the cap rather than silently removing it).
fn parse_sp1_execute_cycle_limit(raw: Option<&str>) -> Option<u64> {
    const DEFAULT: u64 = 2_000_000_000;
    match raw {
        Some(s) => match s.trim().parse::<u64>() {
            Ok(0) => None,
            Ok(n) => Some(n),
            Err(_) => Some(DEFAULT),
        },
        None => Some(DEFAULT),
    }
}

/// What an SP1 execution costs to prove, in the unit every SP1 figure the host sizes with is in (the
/// measurement, a proof's reported cycles, the benchmark throughput): SP1's gas, which weights each
/// operation by what it costs to prove. The instruction count counts a precompile call (keccak,
/// sha, bigint) as one instruction, though it proves as far more, so a guest that loops one measured
/// cheap, was claimed, and overran its proving budget on every attempt. For code without precompiles
/// the two are close (within 0.89 to 1.06 of each other on the benchmark programs). The instruction
/// count only where gas was not computed (it is unless an execution turns it off, which none here
/// does).
fn sp1_proving_cost(report: &sp1_sdk::ExecutionReport) -> u64 {
    report
        .gas()
        .unwrap_or_else(|| report.total_instruction_count())
}

/// A benchmark row's cycles: [`sp1_proving_cost`], except `zkop-mix`'s, whose zkOP/s score divides
/// `ZKOP_MIX_SP1_CYCLES`, an instruction count, by its proof's time and checks the row against it.
/// That row sizes nothing (the host leaves it out of every throughput), so its unit is the score's.
fn benchmark_cycles(program: &str, report: &sp1_sdk::ExecutionReport) -> u64 {
    if program == BENCH_ZKOP_MIX {
        report.total_instruction_count()
    } else {
        sp1_proving_cost(report)
    }
}

/// Execute the guest WITHOUT proving, returning its proving cost — the pre-claim sizing path for
/// SP1, the analogue of the risc0 worker's `run_execute`. The figure is [`sp1_proving_cost`], the
/// SAME quantity `run_proof` reports and the SP1 benchmark suite measures throughput in, so it
/// feeds the deadline/look-ahead math in matching units. This lets the miner size an SP1 job on a
/// MEASURED cost instead of the submitter-declared `expectedCycles`, closing the input-flood
/// under-sizing vector for SP1, and a precompile-heavy guest no longer measures as cheap as its
/// instruction count.
///
/// Runs on a lightweight `CpuProver`, never the CUDA prover: SP1 execution is pure CPU emulation and
/// the cycle count is deterministic in (program, input) whichever prover runs it, so routing it to the
/// CPU keeps the measurement as cheap as risc0's and never spins up `sp1-gpu-server`.
///
/// Program-id (vkey) binding is NOT done here, deliberately. For SP1 `programId` is the
/// verifying-key hash, whose ONLY derivation is `setup` — and `setup` is empirically ~minutes on the
/// CPU even for a tiny program, so doing it per measurement would blow the host's ~120 s measure
/// watchdog (every first sighting would time out → the job would be wrongly marked unmeasurable and
/// never claimed) AND hand a permissionless submitter a trivial CPU-DoS lever. Instead the binding is
/// split: the HOST refuses to size/claim an SP1 job whose registry entry carries no byte binding
/// (`elf_hash` + URI `content_hash` both unset), which guarantees measure-ELF == prove-ELF (so the
/// measured count is the proved cost — no deadline under-size/slash); and the authoritative
/// `vkey == programId` gate stays on the PROVE path (`run_proof`), where `setup` runs anyway and is
/// pk-cached. A served-consistent decoy whose vkey != programId therefore still sizes correctly and
/// at worst fails to prove → collateral release (bounded), never a forged or under-sized claim.
/// Does this `/proc/<pid>/comm` belong to SP1's native-executor runner child? `/proc/<pid>/comm`
/// truncates to 15 chars. The runner ships two ways: the DEFAULT embedded build extracts it as
/// `sp1-native-runner-bin-<hash>` (→ comm `sp1-native-runn`, SP1 `runner/src/lib.rs:65`), and an
/// operator override (`SP1_CORE_RUNNER_OVERRIDE_BINARY`) runs the `sp1-core-executor-runner-binary`
/// crate (→ `sp1-core-execut`). Match BOTH — matching only `sp1-core` (as an earlier version did)
/// silently never fired for the shipped embedded runner. The measure worker is server-less, so its
/// only `sp1-*` child is this runner; no gpu-server to confuse it.
#[cfg(any(target_os = "linux", test))]
fn is_sp1_executor_runner_comm(comm: &str) -> bool {
    let c = comm.trim_end();
    c.starts_with("sp1-native") || c.starts_with("sp1-core")
}

/// Current summed RESIDENT set (VmRSS, in KiB) of this worker's SP1 native-executor runner
/// child/children — where the guest actually runs. VmRSS (not RssAnon) on purpose: it includes the
/// /dev/shm-mapped guest image, which is real physical RAM and the balloon the host must account for.
/// Scoped to OUR direct children (ppid == our pid) so a sibling measure worker's child is never
/// counted. One process normally; summed for robustness.
#[cfg(target_os = "linux")]
fn sp1_executor_child_rss_kb(our_pid: u32) -> u64 {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return 0;
    };
    let mut sum = 0u64;
    for e in entries.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm")) else {
            continue;
        };
        if !is_sp1_executor_runner_comm(&comm) {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        if ppid_from_proc_stat(&stat) != Some(our_pid as i32) {
            continue;
        }
        if let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
            sum = sum.saturating_add(vmrss_kb(&status).unwrap_or(0));
        }
    }
    sum
}

/// The `VmRSS` line of a `/proc/<pid>/status`, in KiB.
#[cfg(target_os = "linux")]
fn vmrss_kb(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|kb| kb.parse().ok())
}

/// This worker's own resident set in KiB (0 when it cannot be read: then only the runner child's
/// counts, as before).
#[cfg(target_os = "linux")]
fn own_rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| vmrss_kb(&status))
        .unwrap_or(0)
}

/// Hands the heap's free memory back to the system (glibc keeps what a guest freed, and the next
/// guest's growth would then not show in the resident set: `with_peak_rss_sampling`).
#[cfg(target_os = "linux")]
fn release_free_heap() {
    #[cfg(target_env = "gnu")]
    // SAFETY: `malloc_trim` takes the allocator's own locks; it only returns free pages.
    unsafe {
        libc::malloc_trim(0);
    }
}

/// Run `f` while a background thread samples the peak resident footprint of the guest, and return
/// `(f's result, peak_host_bytes)`. The host reserves this peak PLUS the warm `sp1-gpu-server`'s
/// resident before claiming, so a guest whose execute is too heavy to prove beside the server is
/// declined at claim time rather than OOM-ing the box at prove time (finding H1). macOS and Windows
/// have their own readings (below); elsewhere 0 = "unknown".
///
/// Where the guest runs depends on SP1's executor: the portable one (what zk-miner builds:
/// `executor_build`) runs it in this process, and the native one in a runner child
/// (`sp1_executor_child_rss_kb`). The footprint is the larger of the child's resident set and what
/// this process's grew by while `f` ran.
#[cfg(target_os = "linux")]
fn with_peak_rss_sampling<T>(f: impl FnOnce() -> T) -> (T, u64) {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    let our_pid = std::process::id();
    release_free_heap();
    let baseline_kb = own_rss_kb();
    let sample =
        move || sp1_executor_child_rss_kb(our_pid).max(own_rss_kb().saturating_sub(baseline_kb));
    let peak_kb = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (peak_kb, stop) = (peak_kb.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                peak_kb.fetch_max(sample(), Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(50));
            }
            // One final sample after the stop flag, to catch a peak reached just before `f` returns.
            peak_kb.fetch_max(sample(), Ordering::Relaxed);
        })
    };
    // Stop + join via Drop, so a PANIC out of `f` (hostile ELFs panic SP1's parser/executor, which the
    // caller catches with `catch_unwind`) still tears the sampler down. Without this the unwind would
    // skip the stop/join and leak one /proc-scanning thread per panic-inducing submission — an
    // unbounded-thread DoS a permissionless submitter could drive.
    struct SamplerGuard {
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for SamplerGuard {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
    let mut guard = SamplerGuard {
        stop: stop.clone(),
        handle: Some(sampler),
    };
    let out = f();
    // Normal path: stop + join NOW (runs the thread's final sample) so we read the settled peak; the
    // guard's Drop then no-ops (handle already taken).
    guard.stop.store(true, Ordering::Relaxed);
    if let Some(h) = guard.handle.take() {
        let _ = h.join();
    }
    // What the guest freed, back to the system rather than kept by an idle worker.
    release_free_heap();
    (out, peak_kb.load(Ordering::Relaxed).saturating_mul(1024))
}

/// macOS (ZS2, Z8): how far the worker's whole group grew during `f`, over its footprint when `f`
/// started (`macos_procs::with_peak_footprint_sampling`). The portable executor runs in this
/// process, so the growth stands where Linux has the executor child's RSS: not the `CpuProver`
/// built before it, nor a warm server the host already counts.
#[cfg(target_os = "macos")]
fn with_peak_rss_sampling<T>(f: impl FnOnce() -> T) -> (T, u64) {
    macos_procs::with_peak_footprint_sampling(f)
}

/// Windows: how far this worker's private commit rose while `f` ran: its peak (`PeakPagefileUsage`,
/// the system's own high-water mark, so nothing between two samples is missed) over what it held
/// when `f` started, and never 0, which the miner reads as "not measured". A measure worker answers
/// one guest, its CPU prover built before, so the rise is the guest's: its pages, the host buffers
/// its `write`s built, its public values. Commit counts an allocation whole when it is made, touched
/// or not, so a buffer the run had no time to fill counts too. The peak is the process's whole
/// life's: a set-up that once peaked higher than the run adds that difference, never less than the
/// run took. Not the pagefile-backed sections SP1's executor maps its gas trace chunks in, which are
/// the measurement's own, not the guest's at prove time. 0 only when the figures cannot be read.
#[cfg(windows)]
fn with_peak_rss_sampling<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let before = private_commit();
    let out = f();
    let peak = before
        .zip(private_commit())
        .map_or(0, |((held, _), (_, peak))| windows_commit_rise(held, peak));
    (out, peak)
}

/// What [`with_peak_rss_sampling`] reports on Windows: the rise of the peak over what was `held`
/// when the run started, at least 1 byte.
#[cfg_attr(not(windows), allow(dead_code))]
fn windows_commit_rise(held: u64, peak: u64) -> u64 {
    peak.saturating_sub(held).max(1)
}

/// Windows: this process's private commit now and at its peak (`PagefileUsage`,
/// `PeakPagefileUsage`), in bytes.
#[cfg(windows)]
fn private_commit() -> Option<(u64, u64)> {
    /// `PROCESS_MEMORY_COUNTERS`.
    #[repr(C)]
    #[derive(Default)]
    struct Counters {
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
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut std::ffi::c_void,
            counters: *mut Counters,
            cb: u32,
        ) -> i32;
    }
    let mut c = Counters {
        cb: std::mem::size_of::<Counters>() as u32,
        ..Default::default()
    };
    // SAFETY: the pseudo-handle of this process needs no closing; `c` is sized by `cb`.
    if unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) } == 0 {
        return None;
    }
    Some((c.pagefile_usage as u64, c.peak_pagefile_usage as u64))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn with_peak_rss_sampling<T>(f: impl FnOnce() -> T) -> (T, u64) {
    (f(), 0)
}

/// The CPU prover the sizing paths (`Execute`, `ProgramId`) run on, built on first use (the measure
/// worker's `Warmup`, which the host sends before a spawn's first sizing request): never the CUDA
/// prover, so neither path starts `sp1-gpu-server`. Built defensively: a panic yields `None`, which
/// the caller answers as `Internal` rather than letting it unwind out of the loop and have the
/// dispatcher score a healthy slot as failed.
fn cpu_prover(
    slot: &mut Option<sp1_sdk::blocking::CpuProver>,
) -> Option<&sp1_sdk::blocking::CpuProver> {
    if slot.is_none() {
        let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            sp1_sdk::blocking::ProverClient::builder().cpu().build()
        }))
        .ok()?;
        *slot = Some(built);
    }
    slot.as_ref()
}

/// The most bytes an ELF's loadable segments may span in memory, summed over every `PT_LOAD`: 1 GiB.
///
/// SP1's ELF decoder (`Program::from`, which `execute` and `setup` run in this process) inserts one
/// map entry per 8 bytes of each segment's `p_memsz`, zero-filled past its file bytes, and checks
/// the size only against 2^48-1. So a few hundred bytes of crafted ELF, measured before any claim,
/// ask for more memory than the host has, outside every limit: the runner child's memory monitor
/// starts later, and the measure worker has no memory ceiling on Windows or macOS. 1 GiB of segments
/// decodes to a few GiB, inside the measurement's charge; a real guest's text, data and bss are
/// megabytes (its heap is not a segment).
const SP1_MAX_LOADABLE_BYTES: u64 = 1 << 30;

/// Refuse an ELF whose loadable segments would decode past [`SP1_MAX_LOADABLE_BYTES`], from its
/// program headers alone, before the SDK sees it. An ELF whose headers cannot be read here is refused
/// too: the decoder parses the same fields, so one it accepts is one this reads. Then what the
/// decoder would spend on the rest of the file before it decodes any of it, which is outside the
/// verifying key (`zkminer_prover_protocol::elf_intake::sp1_refusal`): a symbol lookup that reads
/// more than 256 MiB (a padded symbol table makes it last minutes, on every decode), or segments
/// that overlap. The miner refuses such an ELF before it sends it; this is the worker's own check.
fn refuse_oversized_elf(elf: &[u8]) -> anyhow::Result<()> {
    let total = elf_loadable_bytes(elf)
        .ok_or_else(|| anyhow::anyhow!("invalid ELF: its program headers cannot be read"))?;
    if total > SP1_MAX_LOADABLE_BYTES {
        anyhow::bail!(
            "invalid ELF: its loadable segments span {total} bytes in memory, over the {} byte limit",
            SP1_MAX_LOADABLE_BYTES
        );
    }
    if let Some(why) = zkminer_prover_protocol::elf_intake::sp1_refusal(elf) {
        anyhow::bail!("{why}");
    }
    Ok(())
}

/// The sum of `p_memsz` over the `PT_LOAD` program headers of a little-endian ELF32 or ELF64, or
/// `None` if the header or a program header lies outside `elf`, or the sum overflows.
fn elf_loadable_bytes(elf: &[u8]) -> Option<u64> {
    const PT_LOAD: u64 = 1;
    let u16_at = |o: usize| -> Option<u64> {
        Some(u16::from_le_bytes(elf.get(o..o.checked_add(2)?)?.try_into().ok()?) as u64)
    };
    let u32_at = |o: usize| -> Option<u64> {
        Some(u32::from_le_bytes(elf.get(o..o.checked_add(4)?)?.try_into().ok()?) as u64)
    };
    let u64_at = |o: usize| -> Option<u64> {
        Some(u64::from_le_bytes(
            elf.get(o..o.checked_add(8)?)?.try_into().ok()?,
        ))
    };
    if elf.get(0..4)? != b"\x7fELF" || *elf.get(5)? != 1 {
        return None; // not an ELF, or not little-endian
    }
    // (e_phoff, e_phentsize, e_phnum) and, in a program header, (p_type, p_memsz), per class.
    let (phoff, phentsize, phnum, memsz_at, wide) = match *elf.get(4)? {
        1 => (u32_at(0x1C)?, u16_at(0x2A)?, u16_at(0x2C)?, 0x14, false),
        2 => (u64_at(0x20)?, u16_at(0x36)?, u16_at(0x38)?, 0x28, true),
        _ => return None,
    };
    let min_entry = if wide { 0x38 } else { 0x20 };
    if phentsize < min_entry {
        return None;
    }
    let mut total: u64 = 0;
    for i in 0..phnum {
        let at = usize::try_from(phoff.checked_add(i.checked_mul(phentsize)?)?).ok()?;
        if u32_at(at)? != PT_LOAD {
            continue;
        }
        let memsz_off = at.checked_add(memsz_at)?;
        let memsz = if wide {
            u64_at(memsz_off)?
        } else {
            u32_at(memsz_off)?
        };
        total = total.checked_add(memsz)?;
    }
    Some(total)
}

/// The SP1 program id of `elf`: its verifying-key hash, in the order `vk.bytes32()` writes it (the
/// order the prove path's binding gate decodes). Through `bytes32()`, never `bytes32_raw()`, which
/// panics on a digest that is not exactly 31 big-endian bytes (see `decode_hex32`).
fn sp1_program_id(cpu: &sp1_sdk::blocking::CpuProver, elf: &[u8]) -> anyhow::Result<[u8; 32]> {
    use sp1_sdk::blocking::{Elf, Prover};
    use sp1_sdk::{HashableKey, ProvingKey};
    refuse_oversized_elf(elf)?;
    let pk = cpu
        .setup(Elf::from(elf))
        .map_err(|e| anyhow::anyhow!("SP1 setup: {e}"))?;
    decode_hex32(&pk.verifying_key().bytes32())
        .ok_or_else(|| anyhow::anyhow!("could not parse the SP1 vkey hash of this ELF"))
}

fn run_execute_sp1(
    cpu: &sp1_sdk::blocking::CpuProver,
    elf: &[u8],
    input_data: &[u8],
    check: &provability::CheckOpts,
) -> anyhow::Result<(
    u64,
    Vec<u8>,
    f64,
    u64,
    zkminer_prover_protocol::sp1_check::Sp1CheckSummary,
)> {
    use sp1_sdk::blocking::{Prover, SP1Stdin};

    refuse_oversized_elf(elf)?;
    // A measure worker measures one guest and is replaced: below the proofs' priority for all of
    // it, its threads and the check's. (A prove worker that measures keeps its priority.)
    if std::env::var_os(zkminer_prover_protocol::types::SP1_MEASURE_ONLY_ENV).is_some() {
        provability::lower_priority();
    }
    let started = Instant::now();

    let mut stdin = SP1Stdin::new();
    // One input element, consumed by a single `io::read_vec` in the guest — matching `run_proof`.
    stdin.write_slice(input_data);

    // What the SDK's `execute(..).cycle_limit(..).run()` does, through the node it calls: that call
    // drops the digest the guest committed its public values under, which is checked below.
    let mut context = sp1_sdk::SP1ContextBuilder::new();
    if let Some(limit) = sp1_execute_cycle_limit() {
        context.max_cycles(limit);
    }
    // The pre-claim provability check, in this same execution: the shape pass at every tier a card
    // of this host may step down to, completeness and the final-state memory check; in a deep check
    // also the precompile check and the full check at the depth and caps the host chose
    // (`provability`).
    provability::request_check(&mut context, check);
    let context = context.build();
    let runtime = sizing_runtime()?;
    // Gas calculation MUST stay enabled (the builder default). With `.calculate_gas(false)`
    // the pinned SP1 build NEVER sets the executor's final VM state — `GasExecutingWorker::call`
    // short-circuits (crates/prover/src/worker/prover/execute.rs:92) so `final_vm_state` stays unset
    // and `execute_with_options`'s `.ok_or(anyhow!("Failed to extract public value digest"))?`
    // (execute.rs:321) returns Err for EVERY guest. Gas accumulation is also what populates
    // `opcode_counts`, i.e. `total_instruction_count()`, and gas is what the job is sized by
    // (`sp1_proving_cost`). So we do NOT disable it.
    let (run_result, peak_host_bytes) =
        with_peak_rss_sampling(|| runtime.block_on(cpu.inner().execute(elf, stdin, context)));
    let (public_values, committed_digest, report) =
        run_result.map_err(|e| canonicalize_sp1_execute_error(&e.to_string()))?;
    refuse_unprovable_exit(report.exit_code)?;
    refuse_non_sha256_commitment(&public_values, &committed_digest)?;
    refuse_deferred_proofs(&report)?;
    provability::log_report(report.provability_report.as_ref());
    // Its verdict: a refusal of any layer, or a layer asked for that did not run, refuses the job
    // before any claim; a cap is reported for the host to route (`provability::read_report`). Not
    // `refuse_unprovable`, which also refuses at a cap.
    let summary = provability::read_report(
        report.provability_report.as_ref(),
        check,
        started.elapsed().as_secs_f64(),
    )
    .map_err(|why| anyhow::anyhow!("{UNPROVABLE}: {why}"))?;
    // The public values the guest commits here are byte-identical to the journal the
    // later Groth16 proof carries (both are a deterministic function of (ELF, input), and the host's
    // elf_hash gate makes measure-ELF == prove-ELF). The host checks the job's journal binding
    // against them, and refuses to CLAIM a program whose journal alone would OOG-revert fulfillJob,
    // instead of learning either only after a full proof is wasted. `.to_vec()` matches how
    // `run_proof` extracts the journal.
    Ok((
        sp1_proving_cost(&report),
        public_values.to_vec(),
        started.elapsed().as_secs_f64(),
        peak_host_bytes,
        summary,
    ))
}

/// A measured guest that halted with a non-zero exit code (its own `exit(n)`, or a panic) runs to
/// the end like one that succeeded, but no proof of it is accepted: the SDK's `verify` refuses an
/// exit code other than 0, and so does the on-chain verifier. Without this it would be measured
/// clean, claimed, and fail every proof attempt. Refused at measurement, as the risc0 worker refuses
/// a session that did not halt with 0.
fn refuse_unprovable_exit(exit_code: u64) -> anyhow::Result<()> {
    anyhow::ensure!(
        exit_code == 0,
        "{UNPROVABLE_EXIT} {exit_code}: no proof of it verifies"
    );
    Ok(())
}

/// The on-chain SP1 verifier recomputes `sha256(publicValues)` and checks the proof against that.
/// A guest may instead commit its public values under Blake3, which the SDK's `verify` also accepts:
/// such a job would be measured, claimed, proven and verified here, and its fulfil would revert.
/// The digest a guest commits is fixed by its execution, so it is refused at measurement: here,
/// `committed_digest` is what the measured execution committed.
fn refuse_non_sha256_commitment(
    public_values: &sp1_sdk::SP1PublicValues,
    committed_digest: &[u8; 32],
) -> anyhow::Result<()> {
    anyhow::ensure!(
        public_values.hash() == committed_digest,
        "{NOT_SHA256_DIGEST}, which the on-chain verifier does not accept"
    );
    Ok(())
}

/// After a proof: whether the digest its Groth16 public inputs commit to (`public_inputs[1]`, a
/// decimal) is the masked SHA-256 of its public values (`hash_bn254`), the one value the on-chain
/// verifier accepts. The measurement refuses another digest before any claim
/// ([`refuse_non_sha256_commitment`]); this holds a job that reached a proof without one.
fn proof_commits_sha256(proof: &sp1_sdk::SP1ProofWithPublicValues) -> bool {
    let sp1_sdk::SP1Proof::Groth16(groth16) = &proof.proof else {
        return false;
    };
    let sha256 = proof.public_values.hash_bn254();
    groth16
        .public_inputs
        .get(1)
        .and_then(|committed| committed.parse().ok())
        == Some(sha256)
}

/// The phrase of `run_proof`'s refusal of a proof whose public values are not committed under
/// SHA-256; the prove path reports it as [`ErrorKind::InvalidInput`] (see [`prove_error_kind`]).
const NOT_SHA256_COMMITTED: &str = "SP1 proof's public values are not committed under SHA-256";

/// The start of [`refuse_unprovable_exit`]'s refusal.
const UNPROVABLE_EXIT: &str = "the guest halted with exit code";

/// The start of [`refuse_non_sha256_commitment`]'s refusal.
const NOT_SHA256_DIGEST: &str =
    "the guest commits its public values under a digest other than SHA-256";

/// The start of [`refuse_deferred_proofs`]'s refusal.
const DEFERRED_PROOFS: &str = "the guest verifies another SP1 proof (verify_sp1_proof)";

/// Refuses an execution whose guest verified another SP1 proof (`verify_sp1_proof`): its committed
/// deferred-proofs digest is not zero, so its proof needs those proofs, which a job's input never
/// carries; the executor treats the verification as a no-op, so the run itself looks clean. `None`
/// (an executor that does not keep the digest: the native one) says nothing.
fn refuse_deferred_proofs(report: &sp1_sdk::ExecutionReport) -> anyhow::Result<()> {
    if let Some(digest) = report.deferred_proofs_digest {
        anyhow::ensure!(
            digest.iter().all(|w| *w == 0),
            "{DEFERRED_PROOFS}: its proof needs the proofs it verifies, which a job's input does \
             not carry"
        );
    }
    Ok(())
}

/// The start of [`refuse_unprovable`]'s refusal.
const UNPROVABLE: &str = "the guest does something no proof can carry";

/// Refuses an execution the executor found no proof can carry, though it ran to a clean halt: a
/// raw ecall or access the AIR rejects (a commit past the digest or repeated, an address below
/// 2^16, a jump between instructions, a hint over memory in use, a precompile input out of its
/// field, an untrusted-program ELF, ...; `sp1_core_executor::unprovable` names them). Its proof
/// would fail after the job was locked. `NotTracked` (an executor that does not check: the native
/// one) says nothing.
fn refuse_unprovable(report: &sp1_sdk::ExecutionReport) -> anyhow::Result<()> {
    if let Some(reason) = report.provability.unprovable_reason() {
        anyhow::bail!("{UNPROVABLE}: {reason}");
    }
    Ok(())
}

/// How the prove path reports a failure of `run_proof` (its message, `msg`), from this binary's own
/// phrases, never a guest's (the executor's errors are a typed enum with no free-form guest field):
/// - this worker's executor could not be set up: [`ErrorKind::Internal`];
/// - the served ELF's verifying key is not the job's programId: [`ErrorKind::ProgramMismatch`],
///   which the host records against the program (no job of it can be fulfilled);
/// - the job's own execution is unprovable (a non-zero exit, found by the execute before the proof),
///   or commits its public values under a digest the chain does not accept (Blake3, found before or
///   after the proof): [`ErrorKind::InvalidInput`]. That is this job's input, not its program: the
///   same program may commit under SHA-256 for another input, and its verifying key is the job's;
/// - a GPU out of memory: [`ErrorKind::ResourceExhausted`]; else [`ErrorKind::ProofFailed`].
fn prove_error_kind(msg: &str) -> ErrorKind {
    if is_executor_environment_fault(msg) {
        ErrorKind::Internal
    } else if msg.contains("does not match job programId")
        || msg.contains("could not parse SP1 vkey hash")
    {
        ErrorKind::ProgramMismatch
    } else if msg.starts_with(NOT_SHA256_COMMITTED)
        || msg.starts_with(UNPROVABLE_EXIT)
        || msg.starts_with(NOT_SHA256_DIGEST)
        || msg.starts_with(DEFERRED_PROOFS)
        || msg.starts_with(UNPROVABLE)
        // `refuse_oversized_elf`'s refusals, before the SDK has read the ELF: the bytes' fault,
        // and every card would refuse them alike.
        || msg.starts_with("invalid ELF: ")
    {
        ErrorKind::InvalidInput
    } else if is_gpu_oom(msg) || msg.contains("allocation failed") {
        // GPU OOM: tag as ResourceExhausted so the dispatcher kills + respawns this worker (and its
        // gpu-server) with clean VRAM, and retries one shard size smaller. "allocation failed" is
        // slop's panic when the server's device allocator gives up.
        ErrorKind::ResourceExhausted
    } else if msg.contains("serialize") || msg.contains("bincode") {
        ErrorKind::Internal
    } else {
        ErrorKind::ProofFailed
    }
}

/// The kind a failed proof is answered with when its server named the cause (`failure-cause-v1`):
/// `job` releases after this attempt, `ambiguous` gets another card, `resource` takes the
/// out-of-memory path, `hardware` has the host prove the job again on the same card before it
/// counts against the card (`sp1_check::error_kind_for`). `None`: no typed cause, and
/// [`prove_error_kind`]'s reading of this binary's own phrases stands.
fn typed_failure_kind(e: &anyhow::Error) -> Option<ErrorKind> {
    e.downcast_ref::<provability::ServerProofFailed>()
        .map(|t| zkminer_prover_protocol::sp1_check::error_kind_for(t.failure.cause))
}

/// The runtime the measurement's execution runs on (`run_execute_sp1`), made on first use: the SDK's
/// blocking calls run on a runtime of their own, which is not reachable from here.
fn sizing_runtime() -> anyhow::Result<&'static tokio::runtime::Runtime> {
    static RUNTIME: std::sync::OnceLock<Result<tokio::runtime::Runtime, String>> =
        std::sync::OnceLock::new();
    RUNTIME
        .get_or_init(|| tokio::runtime::Runtime::new().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| anyhow::anyhow!("{SIZING_RUNTIME_FAILED}: {e}"))
}

/// The start of `sizing_runtime`'s error: the worker's fault, not the job's
/// (`is_executor_environment_fault`).
const SIZING_RUNTIME_FAILED: &str = "could not start the runtime SP1 executions run on";

/// True iff an SP1 `execute().run()` error string denotes the cycle cap being tripped
/// (the guest is too heavy to size). The pinned build signals the cap from the gas accumulator as the
/// bare string `"cycle limit reached"` (execute.rs:206) — NOT the `ExceededCycleLimit` variant, which
/// is only produced on the distributed-controller path — so the host's "exceeded cycle limit" match
/// would miss it. Match every wording the build and SDK can emit.
fn is_sp1_cycle_cap_trip(msg: &str) -> bool {
    let m = msg.to_lowercase();
    m.contains("cycle limit reached")
        || m.contains("exceeded cycle limit")
        || m.contains("exceededcyclelimit")
}

/// Canonicalize an SP1 execute error so the host's `measure_cycles` classifier recognizes
/// a cycle-cap trip as "too heavy" (and negative-caches it) regardless of SP1's internal wording. A
/// non-cap error is passed through unchanged (the host leaves it transient).
fn canonicalize_sp1_execute_error(raw: &str) -> anyhow::Error {
    if is_sp1_cycle_cap_trip(raw) {
        anyhow::anyhow!("exceeded cycle limit (SP1 executor: {raw})")
    } else {
        anyhow::anyhow!("{raw}")
    }
}

/// The execution before a proof, checked as the measurement checks it: capped at the measurement's
/// cycle limit, and refused when no proof of it can be accepted (a non-zero exit, or public values
/// committed under a digest other than SHA-256), before a Groth16 proof is spent on it. A lock taken
/// on a measurement that did not check these (an older worker's, recovered across an upgrade) fails
/// here, in an execute's time.
fn execute_before_proof<P: sp1_sdk::blocking::Prover>(
    prover: &P,
    elf: &[u8],
    stdin: &sp1_sdk::SP1Stdin,
) -> Result<(sp1_sdk::SP1PublicValues, sp1_sdk::ExecutionReport)> {
    let mut context = sp1_sdk::SP1ContextBuilder::new();
    if let Some(limit) = sp1_execute_cycle_limit() {
        context.max_cycles(limit);
    }
    let context = context.build();
    let (public_values, committed_digest, report) = sizing_runtime()?
        .block_on(prover.inner().execute(elf, stdin.clone(), context))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    refuse_unprovable_exit(report.exit_code)?;
    refuse_non_sha256_commitment(&public_values, &committed_digest)?;
    refuse_deferred_proofs(&report)?;
    refuse_unprovable(&report)?;
    Ok((public_values, report))
}

/// The proving key of `elf` (cached per ELF, see `pk_cache` in `run_worker_loop`), bound to the job's
/// on-chain `program_id`: refused when its verifying-key hash is not it. Shared by the inline and
/// the witness prove paths.
fn bound_proving_key<'a>(
    prover: &sp1_sdk::blocking::CudaProver,
    pk_cache: &'a mut PkCache,
    elf: &[u8],
    program_id: Option<[u8; 32]>,
) -> Result<&'a CudaPk> {
    use sp1_sdk::blocking::{Elf, Prover};
    use sp1_sdk::HashableKey;

    // Get-or-create the proving key for this ELF. The key depends only on the
    // program (not the input), so it's cached and reused across proofs — no per-proof
    // setup() and no per-proof GPU-key leak. See `pk_cache` in run_worker_loop.
    let key = elf_hash(elf);
    if pk_cache.contains(&key) {
        pk_cache.touch(&key);
    } else {
        let pk = prover
            .setup(Elf::from(elf))
            .map_err(|e| server_error(prover, e))?;
        // LRU-evict to bound host RAM + VRAM; free each evicted key's GPU memory in a runtime.
        for evicted in pk_cache.insert(key, pk) {
            tracing::info!(
                "Evicting a cached SP1 proving key (cap {})",
                pk_cache_capacity()
            );
            evict_key(evicted)?;
        }
    }
    let pk = pk_cache.get(&key).expect("pk was just inserted or touched");

    // Bind the served ELF to the job's on-chain programId. For SP1 the programId IS
    // the verifying-key hash, so an ELF whose vkey hash != programId can never produce a proof the
    // on-chain SP1 verifier accepts — proving it just burns a full GPU proof + fulfill gas on a
    // guaranteed revert. Reject BEFORE proving, in the order the chain reads it
    // (`vkey_matches_program_id`). Default-on; ZKMINER_SP1_SKIP_PROGRAM_ID_CHECK=1 disables.
    if let Some(pid) = program_id {
        let skip = zkminer_prover_protocol::env_flag::flag(PROGRAM_ID_CHECK_ENV, false).0;
        if !skip {
            // Use bytes32() (a 0x-prefixed 64-hex string, zero-padded) and decode it, NOT
            // bytes32_raw(): the latter does `result[1..].copy_from_slice(&digest.to_bytes_be())`,
            // which PANICS unless the big-endian digest is exactly 31 bytes — a condition a
            // submitter-crafted ELF (hence vkey) can violate, crashing the worker. bytes32() formats
            // via `format!("0x{:0>64}", …)` and never panics.
            match decode_hex32(&pk.verifying_key().bytes32()) {
                Some(vk_hash) => {
                    if !vkey_matches_program_id(&vk_hash, &pid) {
                        anyhow::bail!(
                            "ELF vkey hash does not match job programId (served ELF is not the \
                             registered program) — refusing to prove"
                        );
                    }
                }
                None => {
                    // The SDK returned a vkey string we can't parse to 32 bytes; refuse rather than
                    // prove an unverifiable binding (a legit program's vkey always parses).
                    anyhow::bail!(
                        "could not parse SP1 vkey hash for programId binding — refusing to prove"
                    );
                }
            }
        }
    }

    Ok(pk)
}

fn run_proof(
    prover: &sp1_sdk::blocking::CudaProver,
    pk_cache: &mut PkCache,
    elf: &[u8],
    input_data: &[u8],
    program_id: Option<[u8; 32]>,
    measured: Option<zkminer_prover_protocol::MeasuredRun>,
) -> Result<(Vec<u8>, Vec<u8>, f64, u64)> {
    use sp1_sdk::blocking::{ProveRequest, Prover, SP1Stdin};

    // Checked as on every other path before the SDK decodes the ELF, which a proof does at least
    // twice (its key's set-up, then the prover's own). The miner checked these bytes when it
    // fetched them; this is the worker's own check.
    refuse_oversized_elf(elf)?;

    let mut stdin = SP1Stdin::new();
    // NOTE: this pushes the ENTIRE input as ONE SP1 input element (SP1Stdin.buffer
    // is a Vec<Vec<u8>> and the read syscall consumes one element per read). Guests
    // must therefore read the whole blob once (io::read_vec) and parse fields from
    // it — NOT call io::read::<u32>() per field, since the 2nd such read would find
    // no element and halt (empty journal). See guests/sp1/*/src/main.rs.
    stdin.write_slice(input_data);

    // What the proof must commit, and what it costs. A job this host measured comes with what the
    // measurement found (`measured`): it executed this ELF on this input (the host's measurement is
    // keyed by both), capped and checked as `execute_before_proof` would, so it is not executed
    // again. Otherwise (a job recovered after a restart, an older host) execute first. Cap the cycles
    // exactly as the MEASURE path does (`run_execute_sp1`): without it this prove-time execute was the
    // one SP1 run with no cycle bound, so a claimed-but-hostile guest could spin the executor far past
    // the measured budget on the prove worker (where it stacks on the warm sp1-gpu-server). The same
    // ELF+input measured feasible, so the cap never trips a legitimate claimed job.
    let (public_values, cycles) = match measured {
        Some(measured) => {
            tracing::info!(
                "proving as measured ({} cycles, a {}-byte journal), without executing it again",
                measured.cycles,
                measured.journal.len()
            );
            (measured.journal, measured.cycles)
        }
        None => {
            let (public_values, report) = execute_before_proof(prover, elf, &stdin)?;
            (public_values.to_vec(), sp1_proving_cost(&report))
        }
    };

    let pk = bound_proving_key(prover, pk_cache, elf, program_id)?;

    // Generate Groth16 proof for on-chain verification.
    // The SP1 on-chain verifier expects: vkey_hash[0..4] || encoded_groth16_proof
    let start = Instant::now();
    let proof = prover
        .prove(pk, stdin)
        .groth16()
        .run()
        .map_err(|e| server_error(prover, e))?;
    let duration_secs = start.elapsed().as_secs_f64();

    // The proof must be of THIS job's input, which `verify` below cannot say: a valid proof of another
    // input passes it, and the SDK's requests carry no id. Execution (above, or the measurement's) saw
    // what this input commits. Before `verify`, because a proof of another program would otherwise
    // read as an invalid one. A guest that commits differently from run to run fails this too, and
    // its job then fails its attempts like any other.
    if proof.public_values.to_vec() != public_values {
        return Err(anyhow::Error::new(ServerLost {
            detail: "the proof it returned is not of this job's input".to_string(),
        }));
    }

    // Verify proof locally before returning — catches GPU output corruption.
    if let Err(e) = prover.verify(&proof, pk.verifying_key(), None) {
        return Err(anyhow::anyhow!(
            "Proof verification FAILED — SP1 proof is invalid: {e}"
        ));
    }
    // `verify` also accepts public values committed under Blake3, which the on-chain verifier does
    // not: such a proof would only revert at fulfil (`proof_commits_sha256`).
    if !proof_commits_sha256(&proof) {
        anyhow::bail!("{NOT_SHA256_COMMITTED}: the on-chain verifier would reject it");
    }

    let journal = proof.public_values.to_vec();
    // Use bytes() which produces the on-chain format: vkey_hash[..4] || proof_bytes
    let seal = proof.bytes();

    Ok((journal, seal, duration_secs, cycles))
}

/// The proof of a witness job (owner decision 6; see `witness_prove`): the input read and checked
/// already (`input`), the guest executed again on it with the job's nonce, under exactly the cap its
/// sandboxed simulation ran under (the job's, never `ZKMINER_SP1_EXECUTE_MAX_CYCLES`: a cap of this
/// worker's own could refuse, after the lock, a run the simulation accepted), and refused as an
/// inline execution is when no proof of it can be accepted (public values not under SHA-256); a run
/// that stops at or goes over that cap, whose public values do not hash to the bundle's journal, or
/// that exits non-zero, is the divergence answered instead of any proof. Then the Groth16 proof with the nonce,
/// held to the executed public values, verified, committing SHA-256, and carrying the job's nonce
/// word. Errors are classified as an inline proof's (`prove_error_kind`).
fn run_witness_proof(
    prover: &sp1_sdk::blocking::CudaProver,
    pk_cache: &mut PkCache,
    elf: &[u8],
    input: &witness_prove::WitnessInput,
    program_id: Option<[u8; 32]>,
) -> Result<witness_prove::WitnessOutcome> {
    use sp1_sdk::blocking::{ProveRequest, Prover, SP1Stdin};
    refuse_oversized_elf(elf)?;
    // One element, as the sandboxed execute and the measurement wrote it.
    let mut stdin = SP1Stdin::new();
    stdin.write_slice(&input.input);

    let mut context = sp1_sdk::SP1ContextBuilder::new();
    context.max_cycles(zkminer_prover_protocol::sp1_witness_instruction_cap(
        input.max_cycles,
    ));
    if let Some(nonce) = input.proof_nonce {
        context.proof_nonce(nonce);
    }
    let context = context.build();
    let program = sp1_core_executor::Program::from(elf)
        .map_err(|e| anyhow::anyhow!("failed to disassemble the guest: {e}"))?;
    // Under the simulation's options (`witness_execute_opts`), not this node's: they come from the
    // environment, where an operator's gas-chunking or shard variables would change the metered
    // cost. The guest-memory limit is this worker's `MEMORY_LIMIT` (the dispatcher's
    // `sp1_prove_worker_memory_limit`): at least the simulation's (the miner re-simulates a bundle
    // that records more), so a guest that ran there runs here.
    let opts = witness_execute::witness_execute_opts(
        sp1_core_executor::SP1CoreOpts::default().memory_limit,
    );
    let run = sizing_runtime()?.block_on(sp1_prover::worker::execute_with_options(
        std::sync::Arc::new(program),
        stdin.clone(),
        context,
        opts,
        sp1_prover::worker::SP1ExecutorConfig::default(),
    ));
    let (public_values, committed_digest, report) = match run {
        Ok(out) => out,
        // The cap the simulation finished within: this run is not the simulation's.
        Err(e) if is_sp1_cycle_cap_trip(&e.to_string()) => {
            return Ok(witness_prove::WitnessOutcome::Diverged(
                witness_prove::over_the_cap(zkminer_prover_protocol::sp1_witness_instruction_cap(
                    input.max_cycles,
                )),
            ));
        }
        Err(e) => return Err(canonicalize_sp1_execute_error(&e.to_string())),
    };
    let cycles = sp1_proving_cost(&report);
    if cycles > input.max_cycles {
        return Ok(witness_prove::WitnessOutcome::Diverged(
            witness_prove::over_the_cap(cycles),
        ));
    }
    if let Some(d) = witness_prove::divergence(
        &public_values.to_vec(),
        report.exit_code,
        cycles,
        &input.expect_journal_sha256,
    ) {
        return Ok(witness_prove::WitnessOutcome::Diverged(d));
    }
    refuse_non_sha256_commitment(&public_values, &committed_digest)?;
    refuse_deferred_proofs(&report)?;
    refuse_unprovable(&report)?;
    let public_values = public_values.to_vec();

    let pk = bound_proving_key(prover, pk_cache, elf, program_id)?;
    let start = Instant::now();
    let mut request = prover.prove(pk, stdin).groth16();
    if let Some(nonce) = input.proof_nonce {
        request = request.with_proof_nonce(nonce);
    }
    let proof = request.run().map_err(|e| server_error(prover, e))?;
    let duration_secs = start.elapsed().as_secs_f64();
    // As for an inline proof: of this job's input (the execution above saw what it commits), valid,
    // and committing SHA-256, the only digest the on-chain verifier accepts.
    if proof.public_values.to_vec() != public_values {
        return Err(anyhow::Error::new(ServerLost {
            detail: "the proof it returned is not of this job's input".to_string(),
        }));
    }
    if let Err(e) = prover.verify(&proof, pk.verifying_key(), None) {
        return Err(anyhow::anyhow!(
            "Proof verification FAILED — SP1 proof is invalid: {e}"
        ));
    }
    if !proof_commits_sha256(&proof) {
        anyhow::bail!("{NOT_SHA256_COMMITTED}: the on-chain verifier would reject it");
    }
    let seal = proof.bytes();
    // The router checks the seal's nonce word against getProofNonce before the verifier: a proof
    // without the job's would revert after the fulfil's gas.
    if let Some(nonce) = input.proof_nonce {
        witness_prove::check_seal_nonce(&seal, nonce)?;
    }
    Ok(witness_prove::WitnessOutcome::Proved((
        public_values,
        seal,
        duration_secs,
        cycles,
    )))
}

/// What a benchmark run came to.
struct BenchmarkRun {
    /// A row per program that completed.
    results: Vec<BenchmarkEntry>,
    /// "program: why", per program that did not.
    failed: Vec<String>,
    /// A [`ServerLost`], which ended the run where it happened. `results` still holds what came
    /// before, and a row whose wrap alone was lost.
    server_lost: Option<anyhow::Error>,
    /// A program ran out of GPU memory (`prove_error_kind`), which also ended the run: the
    /// card cannot hold this shard size, the programs after it would fail the same way, and rows
    /// measured at a size that does not fit are no measurement of the card. Answered as an
    /// out-of-memory, for the host to measure again one shard size smaller.
    out_of_memory: bool,
}

/// Run the zkOP/s scoring proofs, adding their row to `run`. For `--benchmark`: under a host, the
/// host asks for each scoring proof itself.
fn score_zkop_mix(
    prover: &sp1_sdk::blocking::CudaProver,
    keys: &mut Vec<CudaPk>,
    run: &mut BenchmarkRun,
) {
    use zkminer_prover_protocol::{measure_zkop_mix, ZKOP_MIX_SP1_CYCLES};
    let mut failure = None;
    let scored = measure_zkop_mix(|iterations| {
        match benchmark_program(
            prover,
            BENCH_ZKOP_MIX,
            ZKOP_MIX_SP1_GUEST_ELF,
            &iterations.to_le_bytes(),
            0.0,
            false,
            false,
            keys,
            &mut run.server_lost,
        ) {
            Ok(entry) => Some(entry),
            Err(e) => {
                failure = Some(e);
                None
            }
        }
    });
    match (scored, failure) {
        (Some(entry), _) if entry.cycles == ZKOP_MIX_SP1_CYCLES => run.results.push(entry),
        // The score divides a fixed cycle count by this proof's time, so it only means anything
        // for the program that count was measured on.
        (Some(entry), _) => {
            let message = format!(
                "{BENCH_ZKOP_MIX}: {} cycles where {ZKOP_MIX_SP1_CYCLES} were expected",
                entry.cycles
            );
            tracing::error!("{message}; not reporting a zkOP/s score");
            run.failed.push(message);
        }
        (None, Some(e)) => {
            tracing::error!("{BENCH_ZKOP_MIX}: {e:#}");
            run.failed.push(format!("{BENCH_ZKOP_MIX}: {e:#}"));
            if e.is::<ServerLost>() {
                run.server_lost = Some(e);
            }
        }
        (None, None) => {}
    }
}

/// The embedded guest a benchmark request names, or `None` for a name this build has no guest for.
fn benchmark_guest(name: &str) -> Option<&'static [u8]> {
    let elf = match name {
        BENCH_SHA256_CHAIN => SHA256_CHAIN_SP1_GUEST_ELF,
        BENCH_ECDSA_VERIFY => ECDSA_VERIFY_SP1_GUEST_ELF,
        BENCH_BIGINT_MUL => BIGINT_MUL_SP1_GUEST_ELF,
        BENCH_MEMORY_MERKLE => MEMORY_MERKLE_SP1_GUEST_ELF,
        BENCH_CHACHA_MIX => CHACHA_MIX_SP1_GUEST_ELF,
        BENCH_ZKOP_MIX => ZKOP_MIX_SP1_GUEST_ELF,
        zkminer_prover_protocol::BENCH_WARMUP => FIBONACCI_SP1_GUEST_ELF,
        _ => return None,
    };
    (!elf.is_empty()).then_some(elf)
}

/// Prove each of `programs`, calling `on_done(entry, 1-based program index, total)` after each that
/// proved. The suite is the host's; see `zkminer_prover_protocol::suite`. The keys it sets up go into
/// `keys` and stay resident: each holds the client, and through it the server, so they belong with
/// whatever releases those.
fn run_benchmarks(
    prover: &sp1_sdk::blocking::CudaProver,
    keys: &mut Vec<CudaPk>,
    programs: &[BenchmarkProgramSpec],
    on_done: &mut dyn FnMut(&BenchmarkEntry, u32, u32),
) -> BenchmarkRun {
    let mut run = BenchmarkRun {
        results: Vec::new(),
        failed: Vec::new(),
        server_lost: None,
        out_of_memory: false,
    };
    let total = programs.len() as u32;
    for (idx, spec) in programs.iter().enumerate() {
        let name = spec.name.as_str();
        let Some(elf) = benchmark_guest(name) else {
            tracing::warn!("{name}: no guest for it in this build; skipped");
            continue;
        };
        match benchmark_program(
            prover,
            name,
            elf,
            &spec.input,
            spec.weight,
            spec.precompile,
            spec.measure_wrap,
            keys,
            &mut run.server_lost,
        ) {
            Ok(entry) => {
                on_done(&entry, idx as u32 + 1, total);
                run.results.push(entry);
            }
            Err(e) => {
                tracing::error!("{name}: {e:#}");
                let message = format!("{name}: {e:#}");
                run.out_of_memory |=
                    matches!(prove_error_kind(&message), ErrorKind::ResourceExhausted);
                run.failed.push(message);
                if e.is::<ServerLost>() {
                    run.server_lost = Some(e);
                }
            }
        }
        if run.server_lost.is_some() || run.out_of_memory {
            break;
        }
    }
    run
}

#[allow(clippy::too_many_arguments)]
fn benchmark_program(
    prover: &sp1_sdk::blocking::CudaProver,
    name: &str,
    elf: &[u8],
    input: &[u8],
    weight: f64,
    precompile: bool,
    // Also prove this program in Groth16 mode and report the wrap; the suite asks for it on one
    // program. See `zkminer_prover_protocol::benchmark_suite`.
    measure_wrap: bool,
    // Where the key goes, as soon as there is one; see `run_benchmarks`.
    keys: &mut Vec<CudaPk>,
    // Set if the server is lost in the wrap, when the row itself is still good.
    server_lost: &mut Option<anyhow::Error>,
) -> Result<BenchmarkEntry> {
    use sp1_sdk::blocking::{Elf, ProveRequest, Prover, SP1Stdin};

    // Test aid (ZS4, a Mac only): fail this step before the GPU sees it. See `FORCE_FAIL_ENV`.
    if let Some(forced) = forced_benchmark_failure(force_fail_knob().as_deref(), name) {
        anyhow::bail!("{forced}");
    }

    let mut stdin = SP1Stdin::new();
    stdin.write_slice(input);

    // Execute to get real cycle count
    let (_, report) = prover
        .execute(Elf::from(elf), stdin.clone())
        .run()
        .map_err(|e| anyhow::anyhow!("execute failed: {e}"))?;
    let cycles = benchmark_cycles(name, &report);

    // Key setup OUTSIDE the timed region. It is not proving, and production caches the key per ELF
    // (`pk_cache` in `run_worker_loop`) so never pays it per proof. In practice the cost is
    // almost entirely a FIRST-CALL warm-up, not per-program key generation: 5.37 s and 5.46 s for the
    // first program on each card, then 0.02-0.03 s for every one after. Inside the stopwatch it was
    // most of why a 9,966-cycle fibonacci "took" 6 s, and it landed on whichever program ran first.
    let started = Instant::now();
    // At once into `keys`, which is released in a runtime however this ends. A local here would be
    // dropped outside one by a panic, panicking again while unwinding, which aborts.
    keys.push(
        prover
            .setup(Elf::from(elf))
            .map_err(|e| server_error(prover, e))?,
    );
    let pk = keys.last().expect("just pushed");
    let setup_secs = started.elapsed().as_secs_f64();

    // STARK: the core shard proofs and the recursion that compresses them into one constant-size
    // proof. This used to run in the SDK's default Core mode, which stops before the recursion — and
    // the recursion scales with shard count, so it belongs here rather than with the wrap.
    // The power state over the timed proof (ZS4): read before the stopwatch starts and merged with
    // a reading after it stops, outside the timed region.
    let power_before = bench_power_state();
    let started = Instant::now();
    let proof = prover
        .prove(pk, stdin.clone())
        .compressed()
        .run()
        .map_err(|e| server_error(prover, e).context("prove failed"))?;
    let duration_secs = started.elapsed().as_secs_f64();
    let power_state = bench_power_state_over(name, power_before);

    // Verify the proof locally — catches GPU output corruption before polluting
    // the benchmark cache with invalid throughput numbers.
    if let Err(e) = prover.verify(&proof, pk.verifying_key(), None) {
        anyhow::bail!(
            "proof verification FAILED — benchmark proof is invalid, skipping entry: {e}"
        );
    }

    // The Groth16 wrap, by DIFFERENCE. `sp1-gpu-server` runs the whole pipeline as one request —
    // its wire API is `Setup`, `ProveWithMode` and `Destroy`, nothing that takes a compressed proof
    // and wraps it — so the wrap cannot be timed on its own from here. Proving the same program again
    // in Groth16 mode and subtracting the compressed run isolates it, at the cost of one extra STARK.
    // That cost is why this runs on one program per slot: the wrap proves a fixed circuit with a
    // fixed key (`~/.sp1/circuits/groth16/*/groth16_pk.bin`), so one measurement stands for all.
    let wrap_secs = if measure_wrap {
        let started = Instant::now();
        match prover.prove(pk, stdin).groth16().run() {
            Ok(g) => {
                let total = started.elapsed().as_secs_f64();
                if let Err(e) = prover.verify(&g, pk.verifying_key(), None) {
                    tracing::error!(
                        "{name}: Groth16 proof verification FAILED — not reporting a wrap time: {e}"
                    );
                    None
                } else if total < duration_secs {
                    // The Groth16 run includes the same STARK, so it cannot be FASTER than the
                    // compressed run alone. If it is, the difference is noise, not a measurement.
                    tracing::warn!(
                        "{name}: Groth16 run ({total:.2}s) finished faster than its own STARK \
                         ({duration_secs:.2}s); not reporting a wrap time"
                    );
                    None
                } else {
                    Some(total - duration_secs)
                }
            }
            Err(e) => {
                let e = server_error(prover, e);
                tracing::error!("{name}: Groth16 prove failed — not reporting a wrap time: {e}");
                if e.is::<ServerLost>() {
                    *server_lost = Some(e);
                }
                None
            }
        }
    } else {
        None
    };

    let throughput = cycles as f64 / duration_secs;

    match wrap_secs {
        Some(w) => tracing::info!(
            "{name}: {cycles} cycles — STARK {duration_secs:.2}s ({throughput:.0} c/s), Groth16 \
             wrap {w:.2}s by difference, key setup {setup_secs:.2}s not counted, verified"
        ),
        None => tracing::info!(
            "{name}: {cycles} cycles — STARK {duration_secs:.2}s ({throughput:.0} c/s), key setup \
             {setup_secs:.2}s not counted, verified"
        ),
    }

    Ok(BenchmarkEntry {
        program_name: name.to_string(),
        prover_backend: BACKEND_SP1.to_string(),
        cycles,
        duration_secs,
        throughput,
        weight,
        precompile,
        wrap_secs,
        // Protocol v12 of the macOS line, v17 since W11-ON37 (W7-M11): the Mac's power state over
        // the STARK, as the RISC Zero Metal worker reports it (SP1 Metal port ZS4); `None` off a Mac.
        power_state,
    })
}

#[cfg(test)]
mod windows_peak_tests {
    /// The rise a Windows measure worker reports: its private commit's peak over what it held when
    /// the run started, and never 0 (which the miner reads as "not measured").
    #[test]
    fn the_rise_is_the_peak_over_the_start_and_never_zero() {
        assert_eq!(super::windows_commit_rise(8 << 30, 9 << 30), 1 << 30);
        assert_eq!(super::windows_commit_rise(8 << 30, 8 << 30), 1);
        assert_eq!(super::windows_commit_rise(8 << 30, 7 << 30), 1);
    }

    /// On Windows a run that commits 256 MiB reports at least that, from the system's own peak:
    /// an allocation counts when it is made, so this holds even for memory never touched.
    #[cfg(windows)]
    #[test]
    fn a_run_that_commits_memory_reports_it() {
        const SIZE: usize = 256 << 20;
        let (len, peak) = super::with_peak_rss_sampling(|| {
            let buffer: Vec<u8> = Vec::with_capacity(SIZE);
            std::hint::black_box(buffer).capacity()
        });
        assert_eq!(len, SIZE);
        assert!(peak >= SIZE as u64, "{peak}");
        let (_, idle) = super::with_peak_rss_sampling(|| ());
        assert!(idle >= 1);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod orphan_reap_tests {
    use super::ppid_from_proc_stat;

    /// `comm` may contain spaces and parentheses, so the ppid must be located relative to
    /// the LAST ')' and never by counting whitespace fields from the start.
    #[test]
    fn ppid_is_parsed_past_a_hostile_comm() {
        // Ordinary case.
        assert_eq!(
            ppid_from_proc_stat("123 (sp1-gpu-server) S 1 123 123 0 -1 4194560"),
            Some(1)
        );
        // Live owner.
        assert_eq!(
            ppid_from_proc_stat("200 (sp1-gpu-server) S 199 200 200 0 -1 0"),
            Some(199)
        );
        // comm containing spaces AND parens — counting fields from the left gives the
        // wrong answer here, which would make us kill a server that has a live owner.
        assert_eq!(
            ppid_from_proc_stat("77 (we (are) evil) S 42 77 77 0 -1 0"),
            Some(42)
        );
        // comm containing a digit that could be mistaken for the ppid.
        assert_eq!(
            ppid_from_proc_stat("88 (proc 1 2 3) R 55 88 88 0 -1 0"),
            Some(55)
        );
    }

    #[test]
    fn malformed_stat_yields_none_rather_than_a_wrong_kill() {
        assert_eq!(ppid_from_proc_stat(""), None);
        assert_eq!(ppid_from_proc_stat("no parens here"), None);
        assert_eq!(ppid_from_proc_stat("1 (x)"), None);
        assert_eq!(ppid_from_proc_stat("1 (x) S"), None);
        assert_eq!(ppid_from_proc_stat("1 (x) S notanumber"), None);
    }

    /// The real shape, read from this process: our own ppid must parse correctly.
    #[test]
    fn it_agrees_with_the_kernel_for_this_process() {
        let stat = std::fs::read_to_string("/proc/self/stat").expect("read /proc/self/stat");
        let parsed = ppid_from_proc_stat(&stat).expect("parse");
        let expected = unsafe { libc::getppid() };
        assert_eq!(parsed, expected, "parsed ppid must match getppid()");
    }
}

/// What the orphan reaper unlinks, which is decided the same on every host.
#[cfg(test)]
mod orphan_socket_tests {
    use super::server_socket_of_environ;

    /// A server whose worker kept its socket in a directory of its own leaves nothing for another
    /// worker to remove: that directory goes with its worker, and no path in a directory is unlinked
    /// on the word of a process's environment. One with no directory named listened in `/tmp`, and
    /// its socket there is removed as before.
    #[test]
    fn only_an_orphans_socket_in_tmp_is_removed() {
        let path = |env: &[u8]| server_socket_of_environ(env).map(|p| p.display().to_string());
        assert_eq!(
            path(b"SP1_GPU_SERVER_NAME=sp1-gpu-server-hip\0CUDA_VISIBLE_DEVICES=2\0").as_deref(),
            Some("/tmp/sp1-gpu-server-hip-2.sock")
        );
        for dir in ["/tmp/zkminer-sp1-4242-AbCdEf", "/", "/etc", "relative"] {
            let env = format!(
                "CUDA_VISIBLE_DEVICES=2\0SP1_GPU_SERVER_SOCKET_DIR={dir}\0\
                 SP1_GPU_SERVER_NAME=zkminer-confined-sp1-gpu-server-hip\0"
            );
            assert_eq!(path(env.as_bytes()), None, "{dir}");
        }
        // Not UTF-8: a directory named all the same.
        assert_eq!(
            path(b"CUDA_VISIBLE_DEVICES=2\0SP1_GPU_SERVER_SOCKET_DIR=/tmp/\xff\0"),
            None
        );
        // An empty value names none, as the SDK reads it.
        assert_eq!(
            path(b"CUDA_VISIBLE_DEVICES=1\0SP1_GPU_SERVER_SOCKET_DIR=\0").as_deref(),
            Some("/tmp/sp1-cuda-1.sock")
        );
        // A variable that only begins the same is another variable.
        assert_eq!(
            path(b"CUDA_VISIBLE_DEVICES=1\0SP1_GPU_SERVER_SOCKET_DIRECTORY=/x\0").as_deref(),
            Some("/tmp/sp1-cuda-1.sock")
        );
        assert_eq!(
            format!("{}=", crate::confinement::SOCKET_DIR_ENV),
            "SP1_GPU_SERVER_SOCKET_DIR="
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod orphan_exit_tests {
    use super::{
        has_finished_exiting, parent_means_orphan, server_socket_of_environ, server_socket_path,
    };
    use std::path::PathBuf;

    /// A `/proc/<pid>/stat` line with this state and thread count.
    fn stat(comm: &str, state: &str, threads: u32) -> String {
        format!(
            "4242 ({comm}) {state} 1 4242 4242 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 {threads} 0 99 0 0"
        )
    }

    /// The rule the wait depends on, from the trace of a real 24 GB process: a leader is `Z` while
    /// its threads still hold the socket, which it goes on accepting on until they are done.
    #[test]
    fn a_zombie_leader_with_threads_left_is_still_exiting() {
        assert!(!has_finished_exiting(&stat("sp1-gpu-server", "Z", 8)));
        assert!(!has_finished_exiting(&stat("sp1-gpu-server", "Z", 2)));
        assert!(has_finished_exiting(&stat("sp1-gpu-server", "Z", 1)));
        // The kernel reports 0 threads for a task already being released.
        assert!(has_finished_exiting(&stat("sp1-gpu-server", "Z", 0)));
        assert!(has_finished_exiting(&stat("sp1-gpu-server", "X", 1)));
        // Running, sleeping, or stuck in a driver.
        for state in ["R", "S", "D"] {
            assert!(
                !has_finished_exiting(&stat("sp1-gpu-server", state, 1)),
                "{state}"
            );
        }
    }

    /// `comm` can contain anything, including what looks like the rest of the line.
    #[test]
    fn the_exit_check_is_not_fooled_by_a_hostile_comm() {
        assert!(!has_finished_exiting(&stat("a) Z 1 1 1", "S", 3)));
        assert!(has_finished_exiting(&stat("a) S 1 1 1", "Z", 1)));
    }

    /// What it cannot read it must not call finished: that would skip the wait.
    #[test]
    fn a_malformed_stat_is_not_finished() {
        assert!(!has_finished_exiting(""));
        assert!(!has_finished_exiting("no parenthesis Z 1"));
        assert!(!has_finished_exiting("4242 (x) Z"));
        assert!(!has_finished_exiting(
            "4242 (x) Z 1 4242 4242 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 many"
        ));
    }

    /// Against the kernel, on a real child that stays a zombie because this test has not reaped it.
    #[test]
    fn a_real_zombie_reads_as_finished_and_a_live_process_does_not() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let path = format!("/proc/{}/stat", child.id());
        assert!(!has_finished_exiting(
            &std::fs::read_to_string(&path).unwrap()
        ));
        unsafe { libc::kill(child.id() as i32, libc::SIGKILL) };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !has_finished_exiting(&std::fs::read_to_string(&path).unwrap()) {
            assert!(
                std::time::Instant::now() < deadline,
                "never read as finished"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        child.wait().unwrap();
        // And this multi-threaded process, the test harness, is plainly alive.
        assert!(!has_finished_exiting(
            &std::fs::read_to_string("/proc/self/stat").unwrap()
        ));
    }

    #[test]
    fn the_socket_name_is_the_sdks() {
        let _env = crate::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let saved = std::env::var("SP1_GPU_SERVER_NAME").ok();
        for name in [
            "",
            "sp1-gpu-server",
            "sp1-gpu-server-hip",
            "sp1-gpu-server-sycl",
        ] {
            std::env::set_var("SP1_GPU_SERVER_NAME", name);
            for device in [0, 1, 7] {
                assert_eq!(
                    server_socket_path(name, device).unwrap(),
                    sp1_cuda::client::socket_path(device),
                    "{name:?} {device}"
                );
            }
        }
        std::env::remove_var("SP1_GPU_SERVER_NAME");
        assert_eq!(
            server_socket_path("sp1-gpu-server", 0).unwrap(),
            sp1_cuda::client::socket_path(0)
        );
        match saved {
            Some(v) => std::env::set_var("SP1_GPU_SERVER_NAME", v),
            None => std::env::remove_var("SP1_GPU_SERVER_NAME"),
        }
    }

    /// The path this makes is then unlinked, and the name came out of a process's environment.
    #[test]
    fn a_name_cannot_point_the_unlink_elsewhere() {
        assert_eq!(server_socket_path("../../home/user/x", 0), None);
        assert_eq!(server_socket_path("/etc/x", 0), None);
    }

    #[test]
    fn an_orphans_socket_is_read_from_its_environment() {
        let path =
            |env: &[u8]| server_socket_of_environ(env).map(|p: PathBuf| p.display().to_string());
        // The bug this replaces: only the CUDA name was ever removed, so the HIP and SYCL servers'
        // sockets stayed for the next client to connect into.
        assert_eq!(
            path(b"A=1\0SP1_GPU_SERVER_NAME=sp1-gpu-server-hip\0CUDA_VISIBLE_DEVICES=2\0B=2\0")
                .as_deref(),
            Some("/tmp/sp1-gpu-server-hip-2.sock")
        );
        assert_eq!(
            path(b"CUDA_VISIBLE_DEVICES=0\0SP1_GPU_SERVER_NAME=sp1-gpu-server-sycl\0").as_deref(),
            Some("/tmp/sp1-gpu-server-sycl-0.sock")
        );
        assert_eq!(
            path(b"CUDA_VISIBLE_DEVICES=1\0").as_deref(),
            Some("/tmp/sp1-cuda-1.sock")
        );
        // One non-UTF-8 entry does not stop the scan.
        assert_eq!(
            path(b"LS_COLORS=\xff\xfe\0CUDA_VISIBLE_DEVICES=3\0").as_deref(),
            Some("/tmp/sp1-cuda-3.sock")
        );
        // Cannot tell: nothing is removed. Empty is what an exiting process reads as.
        assert_eq!(path(b""), None);
        assert_eq!(path(b"A=1\0"), None);
        assert_eq!(path(b"CUDA_VISIBLE_DEVICES=GPU-abc\0"), None);
        assert_eq!(path(b"CUDA_VISIBLE_DEVICES=0,1\0"), None);
        assert_eq!(
            path(b"SP1_GPU_SERVER_NAME=a/b\0CUDA_VISIBLE_DEVICES=0\0"),
            None
        );
    }

    /// Spares a server with a live owner, however that owner is named.
    #[test]
    fn only_a_gone_owner_makes_an_orphan() {
        assert!(parent_means_orphan(1, Some("systemd\n")));
        assert!(parent_means_orphan(1, Some("docker-init\n")));
        assert!(parent_means_orphan(1, None));
        // The user manager, which an orphan goes to on a desktop or from a user unit.
        assert!(parent_means_orphan(3198, Some("systemd\n")));
        assert!(!parent_means_orphan(4242, Some("zkminer-prove-s\n")));
        assert!(!parent_means_orphan(4242, Some("my-sp1-app\n")));
        assert!(!parent_means_orphan(4242, Some("systemd-run\n")));
        // A parent that exited between the two reads: next time round it reads as an orphan.
        assert!(!parent_means_orphan(4242, None));
    }

    /// A worker that waits at startup is SIGKILLed by the host when the wait outlasts what remains
    /// of `HANDSHAKE_TIMEOUT`, and only by a host with a large enough orphan, so this is easily
    /// missed. And one that never waits connects to the dying server again.
    #[test]
    fn the_wait_is_ahead_of_the_server_and_outside_the_handshake() {
        let source = include_str!("main.rs");
        let main_fn = source.split_once("\nfn main() {").unwrap().1;
        let main_fn = &main_fn[..main_fn.find("\nfn ").unwrap()];
        assert!(main_fn.contains("reap_orphaned_gpu_servers(our_cuda_device, Duration::ZERO)"));
        assert!(!main_fn.contains("ORPHAN_EXIT_WAIT"));

        let build = source.split_once("\nfn build_prover(").unwrap().1;
        let build = &build[..build.find("\nfn ").unwrap()];
        let wait = build
            .find("reap_orphaned_gpu_servers(cuda_device_id, ORPHAN_EXIT_WAIT)")
            .expect("build_prover must wait for orphans");
        let start = build
            .find(".build()")
            .expect("build_prover builds the prover");
        assert!(
            wait < start,
            "the wait must come before the SDK starts a server"
        );
        let refused = build
            .find("if network_denied()")
            .expect("a confined worker starts no server");
        let shim = build
            .find("confinement::server_routed_through_shim()")
            .expect("build_prover checks the server runs confined");
        assert!(
            refused < start && shim < start,
            "the server must only ever start through the confining shim"
        );
    }

    /// Every arm that hands a requester's ELF to the SDK confines the worker first (after starting
    /// the server, for a worker that proves).
    #[test]
    fn every_guest_command_confines_the_worker_first() {
        let source = include_str!("main.rs");
        let worker_loop = source.split_once("\nfn run_worker_loop(").unwrap().1;
        let worker_loop = &worker_loop[..worker_loop.find("\nfn ").unwrap()];
        for (arm, sdk_call) in [
            ("WorkerCommand::Execute {", "run_execute_sp1("),
            ("WorkerCommand::ProgramId {", "sp1_program_id("),
            ("WorkerCommand::Prove {", "run_proof("),
        ] {
            let body = worker_loop.split_once(arm).unwrap().1;
            let confine = body.find("guest_may_run(request_id,").expect(arm);
            let cpu = body.find("cpu_prover(").unwrap_or(usize::MAX);
            let call = body.find(sdk_call).expect(sdk_call);
            assert!(confine < cpu.min(call), "{arm}");
            // The server is started (`get_prover!`) before, never after: once confined, the worker
            // could not connect to it.
            let gpu = body.find("get_prover!(").expect(arm);
            assert!(gpu < confine, "{arm}");
        }
    }
}

/// ZS9 (SP1 Metal port): the server lifecycle is wired where `server_lifecycle` says it is.
#[cfg(all(test, target_os = "macos"))]
mod macos_zs9_tests {
    /// The body of `fn <name>(` up to the next top-level item.
    fn body_of<'a>(source: &'a str, name: &str) -> &'a str {
        let body = source
            .split_once(&format!("\nfn {name}("))
            .unwrap_or_else(|| panic!("no fn {name}"))
            .1;
        &body[..body.find("\n}\n").unwrap()]
    }

    /// The text of the worker loop's arm `arm`, up to the next arm.
    fn arm_of<'a>(worker_loop: &'a str, arm: &str) -> &'a str {
        let body = worker_loop
            .split_once(arm)
            .unwrap_or_else(|| panic!("no arm {arm}"))
            .1;
        &body[..body
            .find("\n            WorkerCommand::")
            .unwrap_or(body.len())]
    }

    fn worker_loop() -> &'static str {
        body_of(include_str!("main.rs"), "run_worker_loop")
    }

    fn before(text: &str, first: &str, second: &str) -> bool {
        match (text.find(first), text.find(second)) {
            (Some(a), Some(b)) => a < b,
            _ => false,
        }
    }

    /// The server's prewarm variable is set while `main` has one thread, before the guard's.
    #[test]
    fn the_prewarm_variable_is_set_before_any_thread() {
        let main_fn = body_of(include_str!("main.rs"), "main");
        assert!(before(
            main_fn,
            "server_lifecycle::apply_server_prewarm_env()",
            "macos_procs::start_guard("
        ));
    }

    /// The background start comes after the handshake's answer, which a declined worker (the kill
    /// switch, an unsupported Mac) never reaches, and only as the lifecycle allows.
    #[test]
    fn the_handshake_starts_the_prewarm_only_after_it_passed() {
        let hello = arm_of(worker_loop(), "WorkerCommand::Hello {");
        assert!(before(hello, "sp1_usability()", "WorkerResponse::HelloAck"));
        assert!(before(
            hello,
            "return Err(HandshakeDeclined.into());",
            "WorkerResponse::HelloAck"
        ));
        assert!(before(hello, "WorkerResponse::HelloAck", "start_prewarm("));
        // Only as the lifecycle and the knob allow, never in a measuring worker, and only into
        // the memory available then.
        let start = body_of(include_str!("main.rs"), "start_prewarm");
        assert!(before(start, "prewarm_at_handshake(", "prewarm.start("));
        assert!(start.contains("sp1_measure_only()"));
        assert!(before(
            start,
            "prewarm_fits(server_lifecycle::available_bytes())",
            "prewarm.start("
        ));
        // Never beside a client of `held` (so ending an abandoned prewarm's servers ends no other).
        assert!(before(start, "held.prover.is_some()", "prewarm.start("));
        assert!(before(start, "held.pk_cache.is_empty()", "prewarm.start("));
    }

    /// A command that needs the server takes the prewarmed one before it would start another.
    #[test]
    fn a_command_takes_the_prewarmed_server_first() {
        let lp = worker_loop();
        let mac = lp.split_once("macro_rules! get_prover").unwrap().1;
        assert!(before(
            mac,
            "prewarm.take()",
            "build_prover(cuda_device_id)"
        ));
    }

    /// A per-job worker ends its server after each proof and benchmark, once answered. The CPU-only
    /// commands neither start a server nor wait for the prewarm (they may start one in the
    /// background).
    #[test]
    fn a_per_job_worker_ends_its_server_after_each_job() {
        let lp = worker_loop();
        let prove = arm_of(lp, "WorkerCommand::Prove {");
        let retire = prove
            .rfind("retire_server(&mut held")
            .expect("Prove retires");
        assert!(prove.rfind("write_message(").unwrap() < retire);
        assert!(prove.find("run_proof(").unwrap() < retire);
        assert!(prove[..retire].contains("retire_after_job(lifecycle)"));
        let bench = arm_of(lp, "WorkerCommand::Benchmark {");
        assert!(before(bench, "BenchmarkResult", "retire_server(&mut held"));
        assert!(before(
            bench,
            "server_lost = Some(lost);",
            "retire_server(&mut held"
        ));
        for arm in ["WorkerCommand::Execute {", "WorkerCommand::ProgramId {"] {
            let body = arm_of(lp, arm);
            let mac = body
                .split_once("let keep_server = keep_server && {")
                .unwrap_or_else(|| panic!("{arm}: no macOS keep_server"))
                .1;
            let mac = &mac[..mac.find("};").unwrap()];
            assert!(mac.contains("start_prewarm("), "{arm}");
            assert!(mac.trim_end().ends_with("false"), "{arm}");
            assert!(
                before(body, "keep_server && {", "if keep_server {"),
                "{arm}"
            );
        }
    }

    /// The Warmup's circuit preparation never runs beside a server: a prewarm in flight is ended
    /// and a held server retired before it, and the server is prewarmed again after it. The exit
    /// ends a prewarm without waiting for its setup.
    #[test]
    fn the_warmup_runs_without_a_server_and_the_exit_ends_the_prewarm() {
        let lp = worker_loop();
        let warmup = lp
            .split_once("WorkerCommand::Warmup { request_id } => {")
            .unwrap()
            .1;
        let warmup = &warmup[..warmup.find("WorkerCommand::Shutdown").unwrap()];
        assert!(before(warmup, "prewarm.abandon(", "warmup::warm_up("));
        assert!(before(
            warmup,
            "retire_server(&mut held",
            "warmup::warm_up("
        ));
        assert!(before(warmup, "warmup::warm_up(", "start_prewarm("));
        let tail = &lp[lp
            .rfind("prewarm.abandon(\"the worker is exiting\")")
            .unwrap()..];
        assert!(tail.contains("match server_lost"));
        assert!(!lp.contains("adopt_prewarm"));
    }

    /// A retirement reads the server processes before it ends them, and waits for them after.
    #[test]
    fn a_retirement_waits_for_the_servers_it_ends() {
        let retire = body_of(include_str!("main.rs"), "retire_server");
        assert!(before(
            retire,
            "server_processes(",
            "std::mem::replace(held"
        ));
        assert!(before(retire, "std::mem::replace(held", "end_processes("));
    }

    /// SEC1 S6: a server whose device failed at the prewarm's setup is ended, never kept.
    #[test]
    fn the_prewarm_never_keeps_a_server_whose_device_failed() {
        let prewarm = body_of(include_str!("main.rs"), "prewarm_server");
        let failed = prewarm
            .split_once("ServerProbe::DeviceFailed(found) => {")
            .unwrap()
            .1;
        let failed = &failed[..failed.find("ServerProbe::Other").unwrap()];
        assert!(failed.contains("drop_on_runtime(prover)"));
        assert!(failed.contains("end_processes("));
        assert!(failed.contains("\n            None\n"));
    }

    /// The vkey binding is unchanged: checked against the job's programId before the proof. The
    /// check is `bound_proving_key`'s (protocol 22), which both prove paths take their key from
    /// before they prove.
    #[test]
    fn the_vkey_is_still_bound_to_the_program_id_before_proving() {
        let source = include_str!("main.rs");
        let bound = source
            .split_once("\nfn bound_proving_key<")
            .expect("no fn bound_proving_key")
            .1;
        let bound = &bound[..bound.find("\n}\n").unwrap()];
        assert!(before(
            bound,
            "vkey_matches_program_id(&vk_hash, &pid)",
            "Ok(pk)"
        ));
        for path in ["run_proof", "run_witness_proof"] {
            assert!(
                before(
                    body_of(source, path),
                    "bound_proving_key(prover, pk_cache, elf, program_id)?",
                    ".prove(pk, stdin)"
                ),
                "{path} proves without the bound key"
            );
        }
    }
}

/// ZS3d (SP1 Metal port): the runtime adaptation acts only between jobs, where the worker loop
/// waits for a command or is about to start a job, and switches through ZS9's planned restart.
/// SP1 Metal port ZS11: no background server start while RISC Zero work holds the Apple GPU, and
/// the starting marker for the one under way.
#[cfg(all(test, target_os = "macos"))]
mod macos_zs11_tests {
    fn body_of<'a>(source: &'a str, name: &str) -> &'a str {
        let body = source
            .split_once(&format!("\nfn {name}("))
            .unwrap_or_else(|| panic!("no fn {name}"))
            .1;
        &body[..body.find("\n}\n").unwrap()]
    }

    fn before(text: &str, first: &str, second: &str) -> bool {
        match (text.find(first), text.find(second)) {
            (Some(a), Some(b)) => a < b,
            _ => false,
        }
    }

    /// `start_prewarm` defers before it reads the memory or starts anything, and a start it makes
    /// carries its starting marker into the prewarm thread (dropped when the start has ended).
    #[test]
    fn a_background_start_waits_for_the_gpu_and_is_marked_while_it_runs() {
        let f = body_of(include_str!("main.rs"), "start_prewarm");
        // Not while paused either (before anything is read or started).
        assert!(before(
            f,
            "metal_tier::paused_now()",
            "metal_coexist::gpu_busy()"
        ));
        assert!(before(f, "metal_tier::paused_now()", "prewarm.start("));
        assert!(before(f, "metal_coexist::gpu_busy()", "prewarm_fits("));
        assert!(before(f, "metal_coexist::gpu_busy()", "prewarm.start("));
        let busy = f.split_once("metal_coexist::gpu_busy()").unwrap().1;
        let busy = &busy[..busy.find("return;").unwrap()];
        assert!(busy.contains("metal_coexist::defer()"), "{busy}");
        assert!(busy.contains("drop(starting)"), "{busy}");
        // Fix round 1: the starting marker is written before the busy marker is read (each side
        // writes its own before it reads the other's), and after the pause check.
        assert!(before(
            f,
            "metal_coexist::Starting::begin(",
            "metal_coexist::gpu_busy()"
        ));
        assert!(before(
            f,
            "metal_tier::paused_now()",
            "metal_coexist::Starting::begin("
        ));
        assert!(f.contains("metal_coexist::starting_bytes(metal_tier::largest_start_setting())"));
        assert!(before(
            f,
            "metal_coexist::Starting::begin(",
            "prewarm.start("
        ));
        let start = f.split_once("prewarm.start(").unwrap().1;
        assert!(before(
            start,
            "let _starting = starting;",
            "prewarm_server("
        ));
    }

    /// Fix round 1: a `Prove` refused while paused is marked for the dispatcher before the refusal
    /// is sent (the dispatcher's free wait needs the marker for this request).
    #[test]
    fn a_refusal_while_paused_is_marked_before_it_is_sent() {
        let lp = body_of(include_str!("main.rs"), "run_worker_loop");
        let prove = lp.split_once("WorkerCommand::Prove {").unwrap().1;
        let refusal = prove.split_once("Err(message) => {").unwrap().1;
        let refusal = &refusal[..refusal.find("continue;").unwrap()];
        assert!(before(
            refusal,
            "metal_tier::refused_as_paused(&message)",
            "metal_coexist::note_refused_while_paused(request_id)"
        ));
        assert!(before(
            refusal,
            "metal_coexist::note_refused_while_paused(request_id)",
            "write_message(&mut stdout, &resp)"
        ));
    }

    /// The idle loop starts a deferred start after the adaptation's step, and only there.
    #[test]
    fn a_deferred_start_is_retried_by_the_idle_loop_only() {
        let src = include_str!("main.rs");
        let lp = body_of(src, "run_worker_loop");
        assert_eq!(lp.matches("prewarm_if_deferred(").count(), 1);
        let wait = &lp[..lp.find("let cmd: WorkerCommand = match next").unwrap()];
        assert!(before(
            wait,
            "RecvTimeoutError::Timeout",
            "adapt_between_jobs("
        ));
        assert!(before(wait, "adapt_between_jobs(", "prewarm_if_deferred("));
        let retry = body_of(src, "prewarm_if_deferred");
        assert!(before(retry, "take_deferred()", "gpu_busy()"));
        assert!(before(retry, "gpu_busy()", "start_prewarm("));
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_zs3d_tests {
    fn body_of<'a>(source: &'a str, name: &str) -> &'a str {
        let body = source
            .split_once(&format!("\nfn {name}("))
            .unwrap_or_else(|| panic!("no fn {name}"))
            .1;
        &body[..body.find("\n}\n").unwrap()]
    }

    fn arm_of<'a>(worker_loop: &'a str, arm: &str) -> &'a str {
        let body = worker_loop.split_once(arm).unwrap().1;
        &body[..body
            .find("\n            WorkerCommand::")
            .unwrap_or(body.len())]
    }

    fn before(text: &str, first: &str, second: &str) -> bool {
        match (text.find(first), text.find(second)) {
            (Some(a), Some(b)) => a < b,
            _ => false,
        }
    }

    /// The loop adapts only while no command is waiting (the receive timed out) and at the start
    /// of a Prove or Benchmark, before it takes or starts a server; never inside an arm after that.
    #[test]
    fn the_adaptation_runs_only_between_jobs() {
        let lp = body_of(include_str!("main.rs"), "run_worker_loop");
        let calls = lp.matches("adapt_between_jobs(").count();
        assert_eq!(calls, 3, "the wait, Prove, Benchmark");
        let wait = &lp[..lp.find("let cmd: WorkerCommand = match next").unwrap()];
        assert!(before(
            wait,
            "RecvTimeoutError::Timeout",
            "adapt_between_jobs("
        ));
        let idle = wait.split_once("adapt_between_jobs(").unwrap().1;
        let idle = &idle[..idle.find(')').unwrap()];
        assert!(
            idle.trim_end().trim_end_matches(',').ends_with("false"),
            "idle: every step: {idle}"
        );
        for arm in ["WorkerCommand::Prove {", "WorkerCommand::Benchmark {"] {
            let body = arm_of(lp, arm);
            assert!(
                body.contains("cuda_device_id,\n                    true,\n                );"),
                "{arm}: urgent only"
            );
            // The proof marks the samples busy, after the step, for the rest of the arm.
            assert!(before(
                body,
                "adapt_between_jobs(",
                "let _proof_running = metal_tier::proof_running();"
            ));
            assert!(before(
                body,
                "let _proof_running = metal_tier::proof_running();",
                "get_prover!("
            ));
            assert!(before(body, "adapt_between_jobs(", "get_prover!("), "{arm}");
            assert_eq!(body.matches("adapt_between_jobs(").count(), 1, "{arm}");
        }
        // The other arms do not adapt.
        for arm in [
            "WorkerCommand::Execute {",
            "WorkerCommand::ProgramId {",
            "WorkerCommand::Hello {",
        ] {
            assert!(!arm_of(lp, arm).contains("adapt_between_jobs("), "{arm}");
        }
    }

    /// A switch ends the old server (prewarm abandoned, then `retire_server`, which waits for its
    /// processes) before it starts the new one; a pause ends it; the end of a pause prewarms.
    #[test]
    fn a_switch_is_a_planned_restart() {
        let f = body_of(include_str!("main.rs"), "adapt_between_jobs");
        let restart = f
            .split_once("metal_tier::Step::Restart(why) => {")
            .unwrap()
            .1;
        let restart = &restart[..restart.find("metal_tier::Step::Retire").unwrap()];
        assert!(before(restart, "prewarm.abandon(", "retire_server(held"));
        assert!(before(restart, "retire_server(held", "start_prewarm("));
        // The memory read before the end, waited for after it, before the new start.
        assert!(before(restart, "before_restart()", "retire_server(held"));
        assert!(before(restart, "retire_server(held", "wait_for_freed("));
        assert!(before(restart, "wait_for_freed(", "start_prewarm("));
        let retire = f
            .split_once("metal_tier::Step::Retire(why) => {")
            .unwrap()
            .1;
        let retire = &retire[..retire.find("metal_tier::Step::Prewarm").unwrap()];
        assert!(retire.contains("retire_server(held") && !retire.contains("start_prewarm("));
        assert!(retire.contains("cpu_executor.take()"));
        assert!(f
            .split_once("metal_tier::Step::Prewarm(why) => {")
            .unwrap()
            .1
            .contains("start_prewarm("));
    }

    /// The adaptation starts after the handshake passed, in a proving worker only.
    #[test]
    fn the_adaptation_starts_after_the_handshake_in_a_proving_worker() {
        let lp = body_of(include_str!("main.rs"), "run_worker_loop");
        let hello = arm_of(lp, "WorkerCommand::Hello {");
        assert!(before(
            hello,
            "WorkerResponse::HelloAck",
            "metal_tier::adapt_start()"
        ));
        let guard = &hello[..hello.find("metal_tier::adapt_start()").unwrap()];
        assert!(
            guard.trim_end().ends_with("if !sp1_measure_only() {"),
            "{guard}"
        );
        // Before the prewarm, whose server start is then the adaptation's first.
        assert!(before(hello, "metal_tier::adapt_start()", "start_prewarm("));
    }

    /// The command reader reads frames as the loop did, and stops after the first error.
    #[test]
    fn the_command_reader_reads_frames_in_order_and_ends_on_an_error() {
        let f = body_of(include_str!("main.rs"), "spawn_command_reader");
        assert!(f.contains("read_message::<_, WorkerCommand>(&mut stdin)"));
        assert!(f.contains("if tx.send(next).is_err() || last {"));
    }
}

#[cfg(test)]
mod oversized_elf_tests {
    use super::{elf_loadable_bytes, refuse_oversized_elf, SP1_MAX_LOADABLE_BYTES};

    /// A little-endian ELF64 header with one program header at 0x40 of type `p_type` and `p_memsz`.
    fn elf64(p_type: u32, memsz: u64) -> Vec<u8> {
        let mut b = vec![0u8; 0x40 + 0x38];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // little-endian
        b[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
        b[0x36..0x38].copy_from_slice(&0x38u16.to_le_bytes()); // e_phentsize
        b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        b[0x40..0x44].copy_from_slice(&p_type.to_le_bytes());
        b[0x40 + 0x28..0x40 + 0x30].copy_from_slice(&memsz.to_le_bytes());
        b
    }

    #[test]
    fn the_real_guest_is_far_under_the_limit() {
        let total = elf_loadable_bytes(super::FIBONACCI_SP1_GUEST_ELF).unwrap();
        assert!(total > 0 && total < 64 << 20, "{total}");
        refuse_oversized_elf(super::FIBONACCI_SP1_GUEST_ELF).unwrap();
    }

    /// `elf` with a symbol table of `count` symbols that all name one `name_len`-byte string, and
    /// the three section headers that point at it (null, `.symtab`, `.strtab`), as a requester
    /// would pad a guest: the program headers, and so the verifying key, are untouched.
    fn with_padded_symbols(mut elf: Vec<u8>, count: usize, name_len: usize) -> Vec<u8> {
        let symoff = elf.len() as u64;
        elf.extend(std::iter::repeat_n(0u8, count * 24));
        let stroff = elf.len() as u64;
        elf.extend(std::iter::repeat_n(b'A', name_len));
        elf.push(0);
        while !elf.len().is_multiple_of(8) {
            elf.push(0);
        }
        let shoff = elf.len() as u64;
        let section = |kind: u32, offset: u64, size: u64, link: u32, entsize: u64| {
            let mut s = [0u8; 64];
            s[4..8].copy_from_slice(&kind.to_le_bytes());
            s[24..32].copy_from_slice(&offset.to_le_bytes());
            s[32..40].copy_from_slice(&size.to_le_bytes());
            s[40..44].copy_from_slice(&link.to_le_bytes());
            s[56..64].copy_from_slice(&entsize.to_le_bytes());
            s
        };
        elf.extend_from_slice(&[0u8; 64]);
        elf.extend_from_slice(&section(2, symoff, count as u64 * 24, 2, 24));
        elf.extend_from_slice(&section(3, stroff, name_len as u64 + 1, 0, 0));
        elf[0x28..0x30].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
        elf[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[0x3C..0x3E].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
        elf
    }

    /// A padded symbol table, which the decoder reads N x S bytes of looking one name up (here
    /// 300 MB, from a 7 MB file; a 17 MB one takes about 15 minutes), is refused before the SDK
    /// sees it, as the job's fault on a proof too; a modest one is not.
    #[test]
    fn a_padded_symbol_table_is_refused_before_the_sdk_sees_it() {
        let padded = with_padded_symbols(elf64(1, 16), 300_000, 999);
        let e = refuse_oversized_elf(&padded).unwrap_err().to_string();
        assert!(e.starts_with("invalid ELF: looking up its symbols"), "{e}");
        assert!(matches!(
            super::prove_error_kind(&e),
            zkminer_prover_protocol::ErrorKind::InvalidInput
        ));
        refuse_oversized_elf(&with_padded_symbols(elf64(1, 16), 1_000, 999)).unwrap();
        // The header refusals are the job's on a proof too.
        let headers = refuse_oversized_elf(b"").unwrap_err().to_string();
        assert!(matches!(
            super::prove_error_kind(&headers),
            zkminer_prover_protocol::ErrorKind::InvalidInput
        ));
    }

    /// Every guest this worker embeds passes, its symbol lookup reading under a thousandth of the
    /// bound.
    #[test]
    fn every_embedded_guest_passes_with_a_wide_margin() {
        use zkminer_prover_protocol::elf_intake::{
            sp1_symbol_lookup_bytes, SP1_MAX_SYMBOL_LOOKUP_BYTES,
        };
        for (name, elf) in [
            ("fibonacci", super::FIBONACCI_SP1_GUEST_ELF),
            ("sha256-chain", super::SHA256_CHAIN_SP1_GUEST_ELF),
            ("ecdsa-verify", super::ECDSA_VERIFY_SP1_GUEST_ELF),
            ("bigint-mul", super::BIGINT_MUL_SP1_GUEST_ELF),
            ("memory-merkle", super::MEMORY_MERKLE_SP1_GUEST_ELF),
            ("chacha-mix", super::CHACHA_MIX_SP1_GUEST_ELF),
            ("zkop-mix", super::ZKOP_MIX_SP1_GUEST_ELF),
        ] {
            if elf.is_empty() {
                eprintln!("skipping {name}: its ELF is stubbed (SP1_SKIP_PROGRAM_BUILD)");
                continue;
            }
            refuse_oversized_elf(elf).unwrap_or_else(|e| panic!("{name}: {e}"));
            let read = sp1_symbol_lookup_bytes(elf, u64::MAX).unwrap();
            assert!(read < SP1_MAX_SYMBOL_LOOKUP_BYTES / 1_000, "{name}: {read}");
        }
    }

    /// A proof checks the ELF before the SDK decodes it: before the execute of a recovered lock
    /// and before the proving key's set-up.
    #[test]
    fn a_proof_checks_the_elf_before_the_sdk_reads_it() {
        let source = include_str!("main.rs");
        let body = source.split_once("\nfn run_proof(").unwrap().1;
        let body = &body[..body.find("\n}\n").unwrap()];
        let check = body.find("refuse_oversized_elf(elf)?;").expect("checked");
        for later in ["execute_before_proof(", "bound_proving_key("] {
            assert!(check < body.find(later).expect(later), "{later}");
        }
    }

    #[test]
    fn a_tiny_elf_asking_for_a_terabyte_is_refused_before_the_sdk_sees_it() {
        let crafted = elf64(1, 1 << 40);
        assert_eq!(elf_loadable_bytes(&crafted), Some(1 << 40));
        let e = refuse_oversized_elf(&crafted).unwrap_err().to_string();
        assert!(e.contains("loadable segments"), "{e}");
        refuse_oversized_elf(&elf64(1, SP1_MAX_LOADABLE_BYTES)).unwrap();
        // Only PT_LOAD counts.
        refuse_oversized_elf(&elf64(4, 1 << 40)).unwrap();
    }

    #[test]
    fn unreadable_headers_are_refused_and_never_panic() {
        assert!(refuse_oversized_elf(b"").is_err());
        assert!(refuse_oversized_elf(b"not an elf at all").is_err());
        let mut far = elf64(1, 16);
        far[0x20..0x28].copy_from_slice(&u64::MAX.to_le_bytes()); // e_phoff past the end
        assert!(refuse_oversized_elf(&far).is_err());
        let mut short = elf64(1, 16);
        short.truncate(0x50); // the program header is cut off
        assert!(refuse_oversized_elf(&short).is_err());
        let mut big_endian = elf64(1, 16);
        big_endian[5] = 2;
        assert!(refuse_oversized_elf(&big_endian).is_err());
    }

    /// The Execute and ProgramId arms refuse a crafted ELF first: before they start the server,
    /// prewarm, confine the worker or build the CPU prover.
    #[test]
    fn the_guest_arms_refuse_a_crafted_elf_before_any_setup() {
        let source = include_str!("main.rs");
        let worker_loop = source
            .split_once(
                "
fn run_worker_loop(",
            )
            .unwrap()
            .1;
        let worker_loop = &worker_loop[..worker_loop
            .find(
                "
fn ",
            )
            .unwrap()];
        for arm in ["WorkerCommand::Execute {", "WorkerCommand::ProgramId {"] {
            let body = worker_loop.split_once(arm).unwrap().1;
            let body = &body[..body
                .find(
                    "
            WorkerCommand::",
                )
                .unwrap()];
            let refuse = body.find("refuse_oversized_elf(&elf)").expect(arm);
            for setup in [
                "get_prover!(",
                "make_room_for_cpu_prover(",
                "guest_may_run(",
                "cpu_prover(",
            ] {
                if let Some(at) = body.find(setup) {
                    assert!(refuse < at, "{arm}: {setup} before the ELF check");
                }
            }
            assert!(
                body[refuse..].contains("kind: ErrorKind::InvalidInput"),
                "{arm}"
            );
        }
    }
}

#[cfg(test)]
mod server_lost_tests {
    use super::{says_server_lost, sdk_error, ServerLost};
    use sp1_cuda::CudaClientError;
    use std::io::{Error, ErrorKind};

    /// `CudaClientError` hides its variant, so `says_server_lost` reads its text. This holds that
    /// reading to the type itself: if an SDK bump rewords a variant, this fails, rather than a dead
    /// connection going back to being an ordinary error that wedges the worker.
    #[test]
    fn the_server_lost_check_agrees_with_the_real_error_type() {
        let lost = [
            CudaClientError::Read(Error::new(ErrorKind::UnexpectedEof, "early eof")),
            CudaClientError::Read(Error::from(ErrorKind::ConnectionReset)),
            CudaClientError::Write(Error::from(ErrorKind::BrokenPipe)),
            CudaClientError::UnexpectedResponse("Ok"),
            CudaClientError::new_read(Error::from(ErrorKind::BrokenPipe), "with a context"),
        ];
        for e in lost {
            let text = e.to_string();
            assert!(says_server_lost(&text), "{text}");
            assert!(sdk_error(e).is::<ServerLost>(), "{text}");
        }

        let not_lost = [
            CudaClientError::ServerError("proving failed".to_string()),
            CudaClientError::ProverError("proving failed".to_string()),
            CudaClientError::Unexpected("something".to_string()),
            CudaClientError::Connect(Error::from(ErrorKind::NotFound)),
            CudaClientError::DownloadIO(Error::from(ErrorKind::BrokenPipe)),
            CudaClientError::Deserialize(Box::new(bincode::ErrorKind::SizeLimit)),
            CudaClientError::Serialize(Box::new(bincode::ErrorKind::SizeLimit)),
        ];
        for e in not_lost {
            let text = e.to_string();
            assert!(!says_server_lost(&text), "{text}");
            assert!(!sdk_error(e).is::<ServerLost>(), "{text}");
        }
    }

    /// A guest's text can reach the server's errors. Exiting on it would let a submitter have this
    /// worker torn down at will, and be charged to the slot, with no failed proof to show for it.
    #[test]
    fn a_guests_text_cannot_claim_the_server_is_lost() {
        let forged = "CudaClientError: Failed to read the response: Custom { kind: UnexpectedEof }";
        for text in [
            forged.to_string(),
            format!("\n{forged}"),
            format!("guest says {forged}"),
            "Failed to write the request: Broken pipe".to_string(),
            "early eof".to_string(),
            "Broken pipe".to_string(),
        ] {
            for e in [
                CudaClientError::ServerError(text.clone()),
                CudaClientError::ProverError(text.clone()),
                CudaClientError::Unexpected(text.clone()),
            ] {
                let shown = e.to_string();
                assert!(!sdk_error(e).is::<ServerLost>(), "{shown}");
            }
        }
    }

    /// The benchmark path adds context, and the worker loop asks by type.
    #[test]
    fn the_type_survives_context() {
        let e = sdk_error(CudaClientError::Write(Error::from(ErrorKind::BrokenPipe)))
            .context("prove failed");
        assert!(e.is::<ServerLost>());
        assert!(format!("{e:#}").contains("lost the connection to sp1-gpu-server"));
    }

    /// Other errors must read as they did before this: the Prove arm's classification below reads
    /// them (`is_gpu_oom`, the vkey binding), and so do people.
    #[test]
    fn other_errors_keep_their_text() {
        let e = CudaClientError::ServerError("CUDA_ERROR_OUT_OF_MEMORY".to_string());
        let text = e.to_string();
        let reported = sdk_error(e);
        assert_eq!(format!("{reported:#}"), text);
        assert!(zkminer_prover_protocol::types::is_gpu_oom(&format!(
            "{reported:#}"
        )));
    }
}

// Linux semantics throughout: shell scripts standing in for the server, sonames, /proc.
#[cfg(all(test, target_os = "linux"))]
mod usability_tests {
    use super::sp1_usability;

    /// An unset HOME must be reported, not panicked on: the SDK does
    /// `env::var("HOME").expect(...)`, and systemd units routinely have no HOME.
    /// Serialised against the other env-mutating test.
    #[test]
    fn unset_home_is_an_error_not_a_panic() {
        let _g = super::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let saved = std::env::var("HOME").ok();
        unsafe { std::env::remove_var("HOME") };
        let r = sp1_usability();
        if let Some(h) = saved {
            unsafe { std::env::set_var("HOME", h) };
        }
        let err = r.expect_err("an unset HOME must be an error");
        assert!(err.contains("HOME"), "unexpected reason: {err}");
    }

    /// A server binary that exists but cannot execute -- the real release failure, where
    /// the prebuilt server needs libcudart.so.12 and the host has only CUDA 13 -- must be
    /// reported as unusable, carrying the loader's own message so it is actionable.
    #[test]
    fn a_present_but_unrunnable_server_is_unusable() {
        let _g = super::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("sp1probe-{}", std::process::id()));
        let bin = tmp.join(".sp1/bin");
        std::fs::create_dir_all(&bin).unwrap();
        // Not a valid executable: exec fails, exactly as a missing-.so loader error does.
        std::fs::write(bin.join("sp1-gpu-server"), b"\x7fELF not really").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                bin.join("sp1-gpu-server"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        let saved = std::env::var("HOME").ok();
        unsafe { std::env::set_var("HOME", &tmp) };
        let r = sp1_usability();
        match saved {
            Some(h) => unsafe { std::env::set_var("HOME", h) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        let _ = std::fs::remove_dir_all(&tmp);

        // This MUST decline. The `|| contains("GPU")` escape covers a GPU-less machine, where the
        // earlier no-GPU arm fires first and is equally correct — but the verdict has to be `Err`
        // either way. The previous `if let Err(e)` had no `else`, so replacing the `SpawnFailed`
        // arm with `Ok(())` left this test green while SP1 stayed advertised on a host whose
        // server cannot be executed: it would then claim a job it cannot prove and pay a
        // voluntary-release penalty.
        let e = r.expect_err("a present-but-unrunnable server must be declined");
        assert!(
            e.contains("cannot run") || e.contains("cannot execute") || e.contains("GPU"),
            "unexpected reason: {e}"
        );
    }

    /// The override must come FIRST, so an operator can always win.
    #[test]
    fn the_override_has_top_priority() {
        let _g = super::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let saved = std::env::var(super::CUDA_DIR_OVERRIDE).ok();
        unsafe { std::env::set_var(super::CUDA_DIR_OVERRIDE, "/zz-override") };
        let got = super::cuda12_candidate_dirs();
        match saved {
            Some(v) => unsafe { std::env::set_var(super::CUDA_DIR_OVERRIDE, v) },
            None => unsafe { std::env::remove_var(super::CUDA_DIR_OVERRIDE) },
        }
        assert_eq!(
            got.first().map(|p| p.to_string_lossy().to_string()),
            Some("/zz-override".to_string()),
            "{} must be searched before anything else",
            super::CUDA_DIR_OVERRIDE
        );
    }

    /// The candidate list must cover the layouts a CUDA 12 runtime actually ships in.
    /// The pip/venv layout matters most: on this host that is the ONLY copy, nested ~13
    /// levels deep, where a shallow directory search misses it entirely.
    #[test]
    fn the_candidate_list_covers_the_real_layouts() {
        // Takes the env lock: this reads HOME/VIRTUAL_ENV/CONDA_PREFIX, and a sibling test
        // that removes HOME would otherwise delete the pip branch mid-read and fail this
        // intermittently. Passing in isolation and failing in a full run is the signature.
        let _g = super::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // A HOME of its own with a user site dir in it: the pip branch lists the wheel's layout
        // for each Python under `~/.local/lib`, so it is checked whatever this host has installed
        // (a CI runner, or a test HOME, has none).
        let home = std::env::temp_dir().join(format!("cudart-home-{}", std::process::id()));
        std::fs::create_dir_all(home.join(".local/lib/python3.12")).unwrap();
        let _home = super::usability_tests::SetEnv::to("HOME", &home);
        let dirs = super::cuda12_candidate_dirs();
        let _ = std::fs::remove_dir_all(&home);
        let joined: Vec<String> = dirs
            .iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect();
        let has = |frag: &str| joined.iter().any(|d| d.contains(frag));
        assert!(
            has("/usr/lib/x86_64-linux-gnu"),
            "distro package dir missing: {joined:?}"
        );
        assert!(
            has("site-packages/nvidia/cuda_runtime/lib"),
            "pip wheel layout missing -- it is the only copy on some hosts: {joined:?}"
        );
        // A bundled copy beside the binary, so a release can be made self-contained.
        assert!(
            has("cuda12"),
            "bundled-beside-binary dir missing: {joined:?}"
        );
    }

    /// An LD_LIBRARY_PATH that already provides the soname must be left ALONE. A
    /// deployment that works (the hand-written wrapper) must not be disturbed, and
    /// shadowing it with a different copy would regress a working setup.
    #[test]
    fn an_existing_working_library_path_is_not_disturbed() {
        let _g = super::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("cudart-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join(super::CUDART_SONAME), b"x").unwrap();

        let saved = std::env::var("LD_LIBRARY_PATH").ok();
        unsafe { std::env::set_var("LD_LIBRARY_PATH", &tmp) };
        assert!(
            super::existing_path_has_cudart(),
            "the planted dir should be detected"
        );
        super::ensure_cuda12_on_library_path();
        let after = std::env::var("LD_LIBRARY_PATH").unwrap();
        match saved {
            Some(v) => unsafe { std::env::set_var("LD_LIBRARY_PATH", v) },
            None => unsafe { std::env::remove_var("LD_LIBRARY_PATH") },
        }
        let _ = std::fs::remove_dir_all(&tmp);
        assert_eq!(
            after,
            tmp.to_string_lossy(),
            "an already-working LD_LIBRARY_PATH must be left exactly as it was"
        );
    }

    /// And when it is NOT already reachable, resolution APPENDS (never prepends), so an
    /// operator's own entries keep precedence.
    #[test]
    fn resolution_appends_rather_than_prepends() {
        let _g = super::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("cudart-ap-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join(super::CUDART_SONAME), b"x").unwrap();

        let saved_ld = std::env::var("LD_LIBRARY_PATH").ok();
        let saved_ov = std::env::var(super::CUDA_DIR_OVERRIDE).ok();
        unsafe {
            std::env::set_var("LD_LIBRARY_PATH", "/zz-operator-first");
            std::env::set_var(super::CUDA_DIR_OVERRIDE, &tmp);
        }
        super::ensure_cuda12_on_library_path();
        let after = std::env::var("LD_LIBRARY_PATH").unwrap();
        unsafe {
            match saved_ld {
                Some(v) => std::env::set_var("LD_LIBRARY_PATH", v),
                None => std::env::remove_var("LD_LIBRARY_PATH"),
            }
            match saved_ov {
                Some(v) => std::env::set_var(super::CUDA_DIR_OVERRIDE, v),
                None => std::env::remove_var(super::CUDA_DIR_OVERRIDE),
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            after.starts_with("/zz-operator-first:"),
            "the operator's entries must stay first; got {after}"
        );
        assert!(
            after.ends_with(&*tmp.to_string_lossy()),
            "resolved dir must be appended: {after}"
        );
    }

    /// nvidia-smi absent must NOT read as "no GPU" when the kernel driver says
    /// otherwise. A CUDA container with NVIDIA_DRIVER_CAPABILITIES=compute has libcuda
    /// and the device nodes but no nvidia-smi, and declining there would disable SP1 on a
    /// host where it proves fine. The host-side detector has the same fallback.
    #[test]
    fn the_proc_fallback_agrees_with_the_driver_on_this_host() {
        let proc_says = super::nvidia_gpu_in_proc();
        let smi_says = super::detect_gpu().0;
        // On this box both should see the GPUs; the point is that the fallback is a real,
        // independent source of truth rather than a stub that always says false.
        if smi_says {
            assert!(
                proc_says,
                "/proc/driver/nvidia/gpus must see the GPUs nvidia-smi sees, or the \
                 fallback cannot rescue a container without nvidia-smi"
            );
        }
    }

    /// The decisive case: with nvidia-smi made unreachable, the probe must NOT
    /// decide the GPU is absent, because /proc still knows better.
    #[test]
    fn an_unreachable_nvidia_smi_does_not_mean_no_gpu() {
        let _g = super::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !super::nvidia_gpu_in_proc() {
            return; // no GPU on this machine at all: nothing to assert
        }
        let saved = std::env::var("PATH").ok();
        unsafe { std::env::set_var("PATH", "/nonexistent-for-test") };
        let smi = super::detect_gpu().0;
        let r = super::sp1_usability();
        match saved {
            Some(v) => unsafe { std::env::set_var("PATH", v) },
            None => unsafe { std::env::remove_var("PATH") },
        }
        assert!(
            !smi,
            "with PATH emptied nvidia-smi must be unreachable for this test to mean anything"
        );
        if let Err(e) = r {
            assert!(
                !e.contains("no NVIDIA GPU"),
                "the /proc fallback must prevent a 'no GPU' verdict here; got: {e}"
            );
        }
    }

    /// A `--version` that does not print this worker's version is declined whatever its exit
    /// status: nothing replaces such a server (the worker starts its server only once it has no
    /// network, and refuses one of another version before every start), so every proof it was
    /// offered for would fail after its job was claimed.
    #[test]
    fn a_server_that_reports_no_version_is_declined() {
        let _g = super::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("sp1probe-nz-{}", std::process::id()));
        let bin = tmp.join(".sp1/bin");
        std::fs::create_dir_all(&bin).unwrap();
        // Executable, runs, exits non-zero, says nothing about shared libraries.
        std::fs::write(
            bin.join("sp1-gpu-server"),
            b"#!/bin/sh\necho 'bad args' >&2\nexit 2\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                bin.join("sp1-gpu-server"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        let saved = std::env::var("HOME").ok();
        unsafe { std::env::set_var("HOME", &tmp) };
        let r = super::sp1_usability();
        match saved {
            Some(h) => unsafe { std::env::set_var("HOME", h) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        let _ = std::fs::remove_dir_all(&tmp);
        let e = r.expect_err("a server that reports no version must be declined");
        assert!(
            e.contains(zkminer_prover_protocol::types::SP1_SERVER_CANNOT_RUN)
                && e.contains("prints no version")
                || e.contains("GPU"),
            "unexpected reason: {e}"
        );
    }

    /// The converse: a LOADER failure is unrepairable (the asset is version-pinned, so a
    /// re-download reproduces it) and must still be declined.
    #[test]
    fn a_loader_failure_is_still_declined() {
        let _g = super::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("sp1probe-ld-{}", std::process::id()));
        let bin = tmp.join(".sp1/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(
            bin.join("sp1-gpu-server"),
            b"#!/bin/sh\necho 'error while loading shared libraries: libcudart.so.12: cannot open shared object file' >&2\nexit 127\n",
        ).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                bin.join("sp1-gpu-server"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        let saved = std::env::var("HOME").ok();
        unsafe { std::env::set_var("HOME", &tmp) };
        let r = super::sp1_usability();
        match saved {
            Some(h) => unsafe { std::env::set_var("HOME", h) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        let _ = std::fs::remove_dir_all(&tmp);
        let e = r.expect_err("a loader failure must be declined");
        assert!(
            e.contains("cannot run") || e.contains("GPU"),
            "unexpected: {e}"
        );
    }

    /// An ABSENT server is unusable: the SDK would download one at the first proof, but the
    /// worker starts its server only once it has no network, so SP1 must not be advertised.
    #[test]
    fn an_absent_server_is_unusable() {
        let _g = super::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!("sp1probe-empty-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let saved = std::env::var("HOME").ok();
        unsafe { std::env::set_var("HOME", &tmp) };
        let r = sp1_usability();
        match saved {
            Some(h) => unsafe { std::env::set_var("HOME", h) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        let _ = std::fs::remove_dir_all(&tmp);
        // Declined (or the no-GPU arm on a GPU-less machine): the SDK cannot download a server
        // for a worker that has no network.
        let e = r.expect_err("an absent server must be declined");
        assert!(
            e.contains("no sp1-gpu-server") || e.contains("GPU"),
            "unexpected reason: {e}"
        );
    }

    /// These tests mutate the process environment, so they must not interleave.
    pub(super) fn env_lock() -> &'static std::sync::Mutex<()> {
        static L: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        L.get_or_init(|| std::sync::Mutex::new(()))
    }

    /// An environment variable set for one test, and put back as it was when dropped, so an
    /// assertion that fails in between does not leave it changed for the tests after it. Hold
    /// [`env_lock`] while it lives.
    pub(super) struct SetEnv {
        key: &'static str,
        was: Option<std::ffi::OsString>,
    }

    impl SetEnv {
        pub(super) fn to(key: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let was = std::env::var_os(key);
            unsafe { std::env::set_var(key, value) };
            Self { key, was }
        }
    }

    impl Drop for SetEnv {
        fn drop(&mut self) {
            match &self.was {
                Some(v) => unsafe { std::env::set_var(self.key, v) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }
}

/// What the worker asks of its server and of its own executor before it offers SP1.
/// The macOS device and server checks (SP1 Metal port ZS1, Z2).
#[cfg(all(test, target_os = "macos"))]
mod metal_capability_tests {
    use super::{metal_capability_of, server_capability, Capability, Outcome};
    use std::path::Path;
    use std::time::Duration;

    fn ran(success: bool, stderr: &str) -> Outcome {
        Outcome::Ran {
            success,
            code: Some(if success { 0 } else { 1 }),
            stderr: stderr.to_string(),
        }
    }

    /// What the Z0 server prints for `--capabilities` (V0's list plus the tier-settings line).
    const METAL_LISTING: &str = "backend=metal\nexecutor=portable\ntier-settings=2^27,2^28,auto\n\
                                 commit=bf7fa259aa640de78304e8f20a3c6802571ea4b9\n";

    #[test]
    fn only_the_metal_build_passes() {
        let server = Path::new("/x/sp1-gpu-server-metal");
        assert_eq!(
            metal_capability_of(server, ran(true, ""), METAL_LISTING),
            Capability::Present
        );
        // A CUDA build (its own list), a half list, nothing, a version, and the V0 server's list
        // (before Z0: no tier-settings line, so it would ignore the worker's choice, ZS3).
        for stdout in [
            "fd-shared-memory\ncommit=abc\n",
            "backend=metal\n",
            "executor=portable\n",
            "",
            "6.8.1\n",
            "backend=metal\nexecutor=portable\ncommit=c268e0b452b59ed6e457fddfdde995e15ef35fc6\n",
        ] {
            match metal_capability_of(server, ran(true, ""), stdout) {
                Capability::Absent(why) => {
                    assert!(why.contains("not the Metal build"), "{why}")
                }
                other => panic!("{stdout:?} is not refused: {other:?}"),
            }
        }
        let old = "error: unexpected argument '--capabilities' found";
        match metal_capability_of(server, ran(false, old), "") {
            Capability::Absent(why) => assert!(why.contains("older"), "{why}"),
            other => panic!("an old server is not refused: {other:?}"),
        }
        // A server that prints the list but fails is not trusted with it either.
        assert!(matches!(
            metal_capability_of(server, ran(false, ""), METAL_LISTING),
            Capability::Absent(_)
        ));
        let not_exec = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            metal_capability_of(
                server,
                Outcome::SpawnFailed {
                    err: not_exec,
                    transient: false
                },
                ""
            ),
            Capability::Absent(_)
        ));
        let busy = std::io::Error::from(std::io::ErrorKind::WouldBlock);
        assert!(matches!(
            metal_capability_of(
                server,
                Outcome::SpawnFailed {
                    err: busy,
                    transient: true
                },
                ""
            ),
            Capability::Unknown(_)
        ));
        assert!(matches!(
            metal_capability_of(
                server,
                Outcome::TimedOut {
                    stderr: String::new()
                },
                ""
            ),
            Capability::Unknown(_)
        ));
    }

    /// The probe runs the binary: a stand-in server that prints V0's list passes, one that prints a
    /// CUDA build's list does not.
    #[test]
    fn the_probe_runs_the_server() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::warmup::TestDir::new();
        let stand_in = |name: &str, listing: &str| {
            let path = dir.path().join(name);
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\n[ \"$1\" = --capabilities ] && printf '{}' && exit 0\nexit 2\n",
                    listing.replace('\n', "\\n")
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        let metal = stand_in("sp1-gpu-server-metal", METAL_LISTING);
        assert_eq!(
            server_capability(&metal, Duration::from_secs(5)),
            Capability::Present
        );
        let cuda = stand_in("sp1-gpu-server", "fd-shared-memory\ncommit=abc\n");
        assert!(matches!(
            server_capability(&cuda, Duration::from_secs(5)),
            Capability::Absent(_)
        ));
    }

    /// The kill switch in the handshake check (SP1 Metal port KS1): off (`0`, a typo, or unset on a
    /// Mac under 36 GiB, item KS1A), the worker declines with the switch's reason before anything
    /// else; on, the switch is not the reason for whatever the rest of the check says. The only test in this binary that touches
    /// `ZKMINER_SP1_METAL`.
    #[test]
    fn the_handshake_declines_while_the_kill_switch_is_off() {
        let key = zkminer_prover_protocol::SP1_METAL_ENV;
        let saved = std::env::var_os(key);
        let mut seen = Vec::new();
        for value in [None, Some("0"), Some("maybe"), Some("1")] {
            match value {
                Some(v) => unsafe { std::env::set_var(key, v) },
                None => unsafe { std::env::remove_var(key) },
            }
            seen.push((value, super::sp1_usability()));
        }
        match saved {
            Some(v) => unsafe { std::env::set_var(key, v) },
            None => unsafe { std::env::remove_var(key) },
        }
        // Unset, the default for this Mac's chip and RAM decides (items KS1A and KS1B: on for an
        // M5 Max from 36 GiB).
        let default_on = zkminer_prover_protocol::sp1_metal_default_enabled(
            crate::metal_tier::host_ram(),
            crate::metal_device::host_chip().as_deref(),
        );
        for (value, r) in seen {
            let off = match value {
                None => !default_on,
                Some(v) => v != "1",
            };
            match r {
                Err(why) if off => {
                    assert!(why.starts_with("SP1 on Metal is off"), "{value:?}: {why}")
                }
                Ok(()) if off => panic!("{value:?}: offered while the switch is off"),
                Err(why) => assert!(!why.contains("SP1 on Metal is"), "{value:?}: {why}"),
                Ok(()) => {}
            }
        }
    }

    /// The real Metal server (SP1 Metal port V0), named by `ZKMINER_SP1_METAL_SERVER`. `--capabilities`
    /// touches no GPU. Run by hand:
    /// `ZKMINER_SP1_METAL_SERVER=<path> cargo test -p zkminer-prove-sp1 real_metal_server -- --ignored`.
    #[test]
    #[ignore]
    fn the_real_metal_server_passes() {
        let server = std::env::var("ZKMINER_SP1_METAL_SERVER")
            .expect("ZKMINER_SP1_METAL_SERVER names the built sp1-gpu-server-metal");
        assert_eq!(
            server_capability(Path::new(&server), Duration::from_secs(10)),
            Capability::Present
        );
        // And it is the version this worker's SDK wants, so nothing would download another.
        let out = std::process::Command::new(&server)
            .arg("--version")
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            sp1_primitives::SP1_CRATE_VERSION
        );
    }
}

#[cfg(all(test, any(target_os = "linux", windows)))]
mod server_need_tests {
    use super::{
        capability_of, Capability, Outcome, ServerNeed, FD_SHARED_MEMORY, SOCKET_FROM_ENV,
    };
    use std::path::Path;

    fn ran(success: bool, stderr: &str) -> Outcome {
        Outcome::Ran {
            success,
            code: Some(if success { 0 } else { 1 }),
            stderr: stderr.to_string(),
        }
    }

    /// What a Linux worker needs of its server, and a Windows one.
    const LINUX: &[ServerNeed] = &[FD_SHARED_MEMORY, SOCKET_FROM_ENV];
    const WINDOWS: &[ServerNeed] = &[SOCKET_FROM_ENV];

    fn absent(outcome: Outcome, stdout: &str, needs: &[ServerNeed]) -> String {
        match capability_of(Path::new("/x/sp1-gpu-server"), outcome, stdout, needs) {
            Capability::Absent(why) => why,
            other => panic!("{stdout:?} is not refused: {other:?}"),
        }
    }

    /// The lines are the ones the pinned server prints.
    #[test]
    fn the_capabilities_are_named_as_the_server_names_them() {
        assert_eq!(FD_SHARED_MEMORY.capability, "fd-shared-memory");
        assert_eq!(
            SOCKET_FROM_ENV.capability,
            sp1_cuda::client::SOCKET_FROM_ENV_CAPABILITY
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            super::SERVER_NEEDS
                .iter()
                .map(|need| need.capability)
                .collect::<Vec<_>>(),
            ["fd-shared-memory", "socket-from-env"]
        );
        #[cfg(windows)]
        assert_eq!(
            super::SERVER_NEEDS
                .iter()
                .map(|need| need.capability)
                .collect::<Vec<_>>(),
            ["socket-from-env"]
        );
    }

    /// Only a server that lists everything its worker needs has it; one older than
    /// `--capabilities` refuses the flag (clap's exit 2), which is a no, as is one that cannot run
    /// at all. A probe that did not settle it is neither.
    #[test]
    fn only_a_server_listing_every_need_has_them() {
        let server = Path::new("/x/sp1-gpu-server");
        let listed = "fd-shared-memory\nsocket-from-env\n\
                      commit=fd8ecf573474c6fc49ccb8e249f14410a163bd33\n";
        for needs in [LINUX, WINDOWS] {
            assert_eq!(
                capability_of(server, ran(true, ""), listed, needs),
                Capability::Present
            );
            assert_eq!(
                capability_of(
                    server,
                    ran(true, ""),
                    "  socket-from-env  \n  fd-shared-memory \n",
                    needs
                ),
                Capability::Present
            );
            for stdout in [
                "",
                "fd-shared-memory-v2\nsocket-from-env-v2\n",
                "6.8.1\n",
                "commit=abc\n",
                "fd-shared-memory socket-from-env\n",
            ] {
                absent(ran(true, ""), stdout, needs);
            }
            // A server that prints the names but fails is not trusted with them either.
            absent(ran(false, ""), listed, needs);
            let not_exec = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
            absent(
                Outcome::SpawnFailed {
                    err: not_exec,
                    transient: false,
                },
                "",
                needs,
            );
            let busy = std::io::Error::from(std::io::ErrorKind::WouldBlock);
            assert!(matches!(
                capability_of(
                    server,
                    Outcome::SpawnFailed {
                        err: busy,
                        transient: true
                    },
                    "",
                    needs
                ),
                Capability::Unknown(_)
            ));
            assert!(matches!(
                capability_of(
                    server,
                    Outcome::TimedOut {
                        stderr: String::new()
                    },
                    "",
                    needs
                ),
                Capability::Unknown(_)
            ));
            // Output that did not all arrive is no verdict: a cut-short listing read as a whole
            // one declined SP1 for good on a server that lists everything.
            for stdout in ["", "socket-from-env\n", listed] {
                for success in [true, false] {
                    assert!(matches!(
                        capability_of(
                            server,
                            Outcome::Incomplete {
                                success,
                                stderr: String::new()
                            },
                            stdout,
                            needs
                        ),
                        Capability::Unknown(_)
                    ));
                }
            }
        }
        // The Windows worker asks for nothing of the executor's.
        assert_eq!(
            capability_of(server, ran(true, ""), "socket-from-env\n", WINDOWS),
            Capability::Present
        );
        let why = absent(ran(true, ""), "socket-from-env\n", LINUX);
        assert!(
            why.contains("/dev/shm") && why.contains("fd-shared-memory"),
            "{why}"
        );
    }

    /// A server built before the socket's place came from its worker, which reports the same
    /// `--version` (one kept by hand with `ZKMINER_SP1_SERVER_INSTALL=0`), lists only what it had:
    /// it is declined, on Linux and on Windows, and the reason says what to install.
    #[test]
    fn a_server_that_listens_at_the_old_place_is_declined() {
        let before = "fd-shared-memory\ncommit=9b25a02fd0\n";
        for needs in [LINUX, WINDOWS] {
            let why = absent(ran(true, ""), before, needs);
            assert!(
                why.starts_with("/x/sp1-gpu-server does not listen where"),
                "{why}"
            );
            assert!(why.contains("do not include socket-from-env"), "{why}");
            assert!(
                why.contains("Install the sp1-gpu-server this release ships")
                    && why.contains("ZKMINER_SP1_SERVER_INSTALL=0"),
                "{why}"
            );
            assert!(!why.contains("/dev/shm"), "{why}");
        }
        // The Metal build's own list is no Linux or Windows server's either.
        let metal = "backend=metal\nexecutor=portable\nsocket-from-env\n";
        assert!(absent(ran(true, ""), metal, LINUX).contains("/dev/shm"));
    }

    /// A server older than `--capabilities` itself has nothing a worker needs: declined for the
    /// first of them, with the server's own word that it does not know the flag.
    #[test]
    fn a_server_older_than_the_flag_is_declined() {
        let old = "error: unexpected argument '--capabilities' found\n\nUsage: sp1-gpu-server";
        let why = absent(ran(false, old), "", LINUX);
        assert!(why.contains("/dev/shm") && why.contains("older"), "{why}");
        assert!(why.contains("unexpected argument"), "{why}");
        let why = absent(ran(false, old), "", WINDOWS);
        assert!(
            why.contains("does not listen where") && why.contains("older"),
            "{why}"
        );
        assert!(why.contains("ZKMINER_SP1_SERVER_INSTALL=0"), "{why}");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod capability_tests {
    /// A server built before `--capabilities`, which answers `--version` as the right one does,
    /// is declined at the handshake (or on the no-GPU arm, on a host without one); one that lists
    /// the capability is not declined for it.
    #[test]
    fn the_handshake_declines_a_server_without_the_capability() {
        use std::os::unix::fs::PermissionsExt;
        let _g = super::usability_tests::env_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let version = sp1_primitives::SP1_CRATE_VERSION;
        let old = format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo {version}; exit 0; fi\n\
             echo \"error: unexpected argument '$1' found\" >&2\nexit 2\n"
        );
        // One built before the socket's place came from its worker: it lists what it had.
        let stale = format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo {version}; exit 0; fi\n\
             if [ \"$1\" = --capabilities ]; then echo fd-shared-memory; exit 0; fi\nexit 2\n"
        );
        let new = format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo {version}; exit 0; fi\n\
             if [ \"$1\" = --capabilities ]; then echo fd-shared-memory; echo socket-from-env; \
             exit 0; fi\nexit 2\n"
        );
        for (name, script, declined) in [
            ("old", old, Some("/dev/shm")),
            ("stale", stale, Some("does not listen where")),
            ("new", new, None),
        ] {
            let tmp = std::env::temp_dir().join(format!("sp1caps-{name}-{}", std::process::id()));
            let bin = tmp.join(".sp1/bin");
            std::fs::create_dir_all(&bin).unwrap();
            let server = bin.join("sp1-gpu-server");
            std::fs::write(&server, script).unwrap();
            std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o755)).unwrap();
            let saved = std::env::var("HOME").ok();
            unsafe { std::env::set_var("HOME", &tmp) };
            let r = super::sp1_usability();
            match saved {
                Some(h) => unsafe { std::env::set_var("HOME", h) },
                None => unsafe { std::env::remove_var("HOME") },
            }
            let _ = std::fs::remove_dir_all(&tmp);
            match r {
                Err(e) if e.contains("GPU") => {}
                Err(e) => assert!(declined.is_some_and(|why| e.contains(why)), "{name}: {e}"),
                Ok(()) => assert!(declined.is_none(), "{name}: an old server is offered"),
            }
        }
    }

    /// The canary's expected output is what the guest commits: fibonacci, wrapping, eight bytes
    /// little-endian.
    #[test]
    fn the_canary_expects_fibonacci() {
        assert_eq!(super::canary_public_values(0), 0u64.to_le_bytes());
        assert_eq!(super::canary_public_values(10), 55u64.to_le_bytes());
        assert_eq!(
            super::canary_public_values(93),
            12200160415121876738u64.to_le_bytes()
        );
        // Past u64, as the guest's `wrapping_add` does.
        let (mut a, mut b) = (0u64, 1u64);
        for _ in 0..super::CANARY_FIB_N {
            (a, b) = (b, a.wrapping_add(b));
        }
        assert_eq!(
            super::canary_public_values(super::CANARY_FIB_N),
            a.to_le_bytes()
        );
    }

    /// The canary runs the embedded guest through SP1's real executor (its runner process, and
    /// the memory it shares with it) and accepts what it commits. CPU only, no server.
    #[test]
    fn the_canary_runs_on_the_real_executor() {
        if super::FIBONACCI_SP1_GUEST_ELF.is_empty() {
            eprintln!("skipping: fibonacci guest ELF is stubbed (SP1_SKIP_PROGRAM_BUILD)");
            return;
        }
        let cpu = sp1_sdk::blocking::ProverClient::builder().cpu().build();
        super::run_executor_canary(&cpu).expect("the canary runs");
    }

    /// The executor's own setup failures, in the fork's words, are the worker's; a guest's
    /// failures are not.
    #[test]
    fn setup_failures_are_told_from_the_guests() {
        for text in [
            "task 7 panicked with message \"create shm file for memory: Os { code: 13, kind: \
             PermissionDenied, message: \\\"Permission denied\\\" }\"",
            "create shm file for traces: Os { code: 24 }",
            "failed to create the child's stdin: Too many open files",
            "failed to spawn child process: Resource temporarily unavailable",
            "the executor runner exited before reading its input (Broken pipe)",
        ] {
            assert!(super::is_executor_environment_fault(text), "{text}");
        }
        for text in [
            "exceeded cycle limit (SP1 executor: cycle limit reached)",
            "Invalid memory access: LD 0x0",
            "Child native executor terminated abnormally, code: Some(1), signal: None",
            "the executor runner broke the trace ring's protocol: the trace ring's write index",
            "",
        ] {
            assert!(!super::is_executor_environment_fault(text), "{text}");
        }
    }
}

/// The IPC descriptor must not survive an exec into a child.
#[cfg(all(test, unix))]
mod ipc_fd_tests {
    /// A descriptor the host's protocol depends on must be close-on-exec, or a forked
    /// grandchild holds the pipe open and the host hangs forever on a dead worker.
    #[test]
    fn the_ipc_descriptor_is_close_on_exec() {
        use std::os::unix::io::AsRawFd;
        // Any fd will do; a pipe is what this really guards.
        let (r, w) = {
            let mut fds = [0i32; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            (fds[0], fds[1])
        };
        let duped = super::dup_cloexec(w).expect("dup_cloexec");
        let flags = unsafe { libc::fcntl(duped, libc::F_GETFD) };
        assert!(flags >= 0, "F_GETFD failed");
        assert_eq!(
            flags & libc::FD_CLOEXEC,
            libc::FD_CLOEXEC,
            "the duplicated IPC descriptor must be close-on-exec; without it every child \
             inherits the host's pipe and a surviving grandchild wedges the dispatcher"
        );

        // And the plain `dup` it replaced must NOT be — i.e. this is a real difference, not a
        // property the OS was giving us anyway.
        let plain = unsafe { libc::dup(w) };
        assert!(plain >= 0);
        let plain_flags = unsafe { libc::fcntl(plain, libc::F_GETFD) };
        assert_eq!(
            plain_flags & libc::FD_CLOEXEC,
            0,
            "dup() is specified to clear FD_CLOEXEC; if that changed, this guard is moot"
        );

        // The duplicate must still be the same pipe.
        let msg = b"x";
        assert_eq!(
            unsafe { libc::write(duped, msg.as_ptr() as *const libc::c_void, 1) },
            1
        );
        let mut got = [0u8; 1];
        assert_eq!(
            unsafe { libc::read(r, got.as_mut_ptr() as *mut libc::c_void, 1) },
            1
        );
        assert_eq!(&got, msg);

        for fd in [r, w, duped, plain] {
            unsafe { libc::close(fd) };
        }
        let _ = std::io::stdout().as_raw_fd();
    }
}

/// What the SP1 worker must guarantee about the handshake. The bounded-runner
/// behaviour itself (timeout, kill, capture, cap, spawn-retry classification) is tested in
/// `zkminer_prover_protocol::proc`, which owns it; these are the SP1-specific obligations.
#[cfg(test)]
mod threshold_tests {
    use zkminer_prover_protocol::types::{sp1_worker_sizing as sizing, Sp1Gpu};

    const GIB: u64 = 1024 * 1024 * 1024;
    /// The cards these were written against: `memory.total` (or amdgpu's, or xe's) for each.
    const RTX4090: Option<u64> = Some(24_564 * 1024 * 1024);
    const RX7900XTX: Option<u64> = Some(24_560 * 1024 * 1024);
    const ARC_B70: Option<u64> = Some(32_620 * 1024 * 1024);
    const SMALL: u64 = 134_217_728;
    /// The largest MEASURED configuration on a CUDA card. The fork's own defaults (285,212,672 on a
    /// 24 GB card, 402,653,184 above) are in no table but the XTX's 285M and the B70's 402M, each
    /// measured on that card.
    const LARGEST_MEASURED: u64 = 268_435_456;
    /// What the fork would choose for itself, and the ceiling we may only cap.
    const FORK_DEFAULT: u64 = 402_653_184;
    const CARDS: [(Sp1Gpu, Option<u64>); 4] = [
        (Sp1Gpu::Cuda, RTX4090),
        (Sp1Gpu::Rocm, RX7900XTX),
        (Sp1Gpu::Intel, ARC_B70),
        (Sp1Gpu::Cuda, None),
    ];

    fn threshold(
        gpu: Sp1Gpu,
        total: Option<u64>,
        scale: f64,
        available: Option<u64>,
    ) -> Option<u64> {
        sizing(
            gpu,
            total,
            super::sp1_element_threshold_for(scale),
            available,
            None,
        )
        .map(|(t, _)| t)
    }

    /// The bounds are independent and the SMALLER must win.
    ///
    /// `apply_sp1_element_threshold` writes to the process environment, so the arithmetic is asserted
    /// here rather than the side effect. The combination is the easy case to get wrong: returning
    /// early on `scale >= 1.0` skips the VRAM cap in exactly the case it exists
    /// for — a roomy host attached to an occupied card.
    #[test]
    fn the_smaller_of_the_host_and_vram_bounds_wins() {
        // A roomy HOST gives no host-derived limit, so a constrained CARD must still bind: with just
        // what each measured configuration needs free, that configuration's threshold, not a larger.
        assert_eq!(super::sp1_element_threshold_for(1.0), None);
        for (gpu, total) in CARDS {
            let table = zkminer_prover_protocol::types::sp1_measured_configs(gpu, total, None);
            for (config, _) in table.configs {
                let need =
                    zkminer_prover_protocol::types::sp1_vram_required(gpu, total, *config, None);
                assert_eq!(
                    threshold(gpu, total, 1.0, need),
                    Some(config.threshold),
                    "{gpu:?}: a host with plenty of RAM must not let an occupied card size itself \
                     for more than {config}, which is what fits"
                );
            }
        }

        // And the converse: a roomy CARD must not let a constrained host off.
        let host_bound = super::sp1_element_threshold_for(0.3);
        assert!(
            host_bound.is_some_and(|t| t < LARGEST_MEASURED),
            "a tight host budget must still produce a limit: {host_bound:?}"
        );
        for (gpu, total) in CARDS {
            assert_eq!(threshold(gpu, total, 0.3, Some(24 * GIB)), host_bound);
        }
        assert_eq!(
            threshold(Sp1Gpu::Cuda, RTX4090, 1.0, Some(24 * GIB)),
            Some(LARGEST_MEASURED)
        );
    }

    /// The savers follow the room: off where the card has room for the full configuration, on where
    /// only the lean one fits, and left alone where the operator set them or the card's figures are
    /// not this vendor's own.
    #[test]
    fn the_savers_follow_the_room() {
        let cuda = |available, lean| sizing(Sp1Gpu::Cuda, RTX4090, None, Some(available), lean);
        assert_eq!(cuda(24 * GIB, None), Some((LARGEST_MEASURED, Some(false))));
        // An RTX 4090 with an idle risc0 worker's 7.4 GiB beside it.
        assert_eq!(cuda(17 * GIB, None), Some((LARGEST_MEASURED, Some(true))));
        // The operator's savers: the configuration is of their kind, and they are not touched.
        assert_eq!(cuda(24 * GIB, Some(true)), Some((LARGEST_MEASURED, None)));
        // A card nothing has measured (no total): the threshold only.
        assert_eq!(
            sizing(Sp1Gpu::Rocm, None, None, Some(24 * GIB), None),
            Some((LARGEST_MEASURED, None))
        );
    }

    /// Only ever a CAP. The fork treats `SP1_GPU_ELEMENT_THRESHOLD` as a bound on its own tier, and the
    /// shape allow-list is enumerated against the compile-time `PADDED_ELEMENT_THRESHOLD` — so a value
    /// above the default would produce shapes the stock verifier rejects.
    #[test]
    fn no_computed_threshold_ever_exceeds_what_is_allowed() {
        // The VRAM path may only ever select a MEASURED configuration, which is stricter than the
        // fork's default: an unmeasured one is one whose VRAM we cannot vouch for.
        for (gpu, total) in CARDS.into_iter().chain([
            (Sp1Gpu::Cuda, Some(12_282 * 1024 * 1024)),
            (Sp1Gpu::Cuda, Some(16_303 * 1024 * 1024)),
        ]) {
            let largest = zkminer_prover_protocol::types::sp1_measured_configs(gpu, total, None)
                .configs
                .iter()
                .map(|(c, _)| c.threshold)
                .max()
                .unwrap_or(SMALL);
            assert!(largest <= FORK_DEFAULT);
            for gib in 0..=64u64 {
                if let Some(t) = threshold(gpu, total, 1.0, Some(gib * GIB)) {
                    assert!(
                        t <= largest,
                        "{gpu:?}: {gib} GiB free produced {t}, above the largest measured \
                         configuration {largest}"
                    );
                }
            }
        }
        // The host path snaps to its own measured steps, bounded by what the fork would do anyway.
        for scale in [0.0, 0.1, 0.25, 0.5, 0.75, 0.99, 1.0, 2.0] {
            if let Some(t) = super::sp1_element_threshold_for(scale) {
                assert!(
                    t <= FORK_DEFAULT,
                    "scale {scale} produced {t}, above the fork default {FORK_DEFAULT}"
                );
            }
        }
    }

    /// The threshold must be settled BEFORE the `scale >= 1.0` early return.
    ///
    /// The two bounds are independent, so a host roomy enough to produce no host-derived limit must
    /// still let an occupied CARD bind. Returning on `scale` first would skip
    /// the VRAM cap in precisely the configuration it exists for. The arithmetic tests above cannot see
    /// this, because the ordering is control flow and not a value.
    #[test]
    fn the_vram_cap_is_not_skipped_by_a_roomy_host() {
        let src = include_str!("main.rs");
        let body = src
            .split_once("fn apply_sp1_worker_tuning(")
            .expect("apply_sp1_worker_tuning no longer exists; move this assertion with it")
            .1;
        let body = match body.find("\nfn ") {
            Some(end) => &body[..end],
            None => body,
        };
        // The CALL, not the name: the doc comment above mentions the function.
        let threshold = body.find("apply_sp1_element_threshold(").expect(
            "apply_sp1_worker_tuning no longer settles the element threshold, so nothing applies the \
             free-VRAM cap",
        );
        let early_return = body
            .find("if scale >= 1.0 {")
            .expect("the scale early-return is gone; re-check that the VRAM cap still runs");
        assert!(
            threshold < early_return,
            "the element threshold is settled AFTER the `scale >= 1.0` early return, so a host with \
             plenty of RAM skips the free-VRAM cap entirely and an occupied card sizes itself for a \
             tier that does not fit"
        );
    }

    /// The card's recorded cap (`ZKMINER_SP1_ELEMENT_THRESHOLD_CAP`, from the dispatcher's
    /// `sp1_shard_caps`) bounds the worker as the host's and the free VRAM's tiers do: the smallest
    /// wins; one below every measured tier is held at the smallest, and one that does not parse is
    /// ignored.
    #[test]
    fn the_cards_recorded_cap_bounds_the_worker_with_the_others() {
        const RTX4070: Option<u64> = Some(12_282 * 1024 * 1024);
        let apply = |available, total, cap| {
            super::element_threshold_to_apply(1.0, available, total, cap, Sp1Gpu::Cuda, None)
                .map(|(t, _)| t)
        };
        let idle_4070 = Some(12_010 * 1024 * 1024);
        assert_eq!(apply(idle_4070, RTX4070, None), Some(LARGEST_MEASURED));
        assert_eq!(apply(idle_4070, RTX4070, Some("134217728")), Some(SMALL));
        // The cap only lowers.
        assert_eq!(
            apply(Some(9 * GIB), RTX4070, Some("268435456")),
            threshold(Sp1Gpu::Cuda, RTX4070, 1.0, Some(9 * GIB))
        );
        // Below every measured size: held at the smallest, never a size nothing measured.
        assert_eq!(apply(idle_4070, RTX4070, Some("1000")), Some(SMALL));
        // Not a number: no cap.
        assert_eq!(
            apply(idle_4070, RTX4070, Some("lots")),
            Some(LARGEST_MEASURED)
        );
        // Nothing else bounds it: the cap alone does.
        assert_eq!(apply(None, None, Some("134217728")), Some(SMALL));
        assert_eq!(apply(None, None, None), None);
        // The worker applies it as computed here, after the operator's own value.
        let src = include_str!("main.rs");
        let body = src
            .split_once("\nfn apply_sp1_element_threshold(")
            .expect("apply_sp1_element_threshold moved")
            .1;
        let body = &body[..body.find("\nfn ").unwrap_or(body.len())];
        let operator = body
            .find("if std::env::var(zkminer_prover_protocol::types::SP1_ELEMENT_THRESHOLD_ENV).is_ok()")
            .expect("the operator's threshold is no longer left alone");
        let cap_env = body
            .find("std::env::var(zkminer_prover_protocol::types::SP1_ELEMENT_THRESHOLD_CAP_ENV)")
            .expect("the card's cap is no longer read");
        let applied = body
            .find("element_threshold_to_apply(\n        scale,\n        available_vram,\n        total_vram,\n        card_cap_raw.as_deref(),")
            .expect("the threshold is no longer computed with the card's cap");
        assert!(operator < cap_env && cap_env < applied);
    }

    /// A failed prove's kind, which decides what the dispatcher does: sp1-gpu's own out-of-memory
    /// wordings (slop's "allocation failed", the server's "out of GPU memory") are an out-of-memory,
    /// which lowers the card one shard size; a vkey mismatch is permanent for the program, even when
    /// its text also says "out of memory".
    #[test]
    fn a_prove_error_is_classified_by_this_binarys_and_the_provers_wordings() {
        use super::prove_error_kind as kind;
        use zkminer_prover_protocol::ErrorKind;
        for oom in [
            "allocation failed on evaluated: 1728053248 bytes",
            "Proving failed: out of GPU memory",
            "cudaMallocAsync failed: out of memory",
            // The server's own report of a proof whose device allocation failed (hemilabs/sp1
            // zkminer/sp1-oom-cause), as the SDK hands it on.
            "CudaClientError: The server returned an internal error \n controller task failed: \
             out of GPU memory (a device allocation failed)",
        ] {
            assert!(matches!(kind(oom), ErrorKind::ResourceExhausted), "{oom}");
        }
        // Without it, a failed proof says nothing of why: not an out-of-memory.
        assert!(matches!(
            kind(
                "CudaClientError: The server returned an internal error \n controller task failed"
            ),
            ErrorKind::ProofFailed
        ));
        assert!(matches!(
            kind("vkey hash does not match job programId (out of memory)"),
            ErrorKind::ProgramMismatch
        ));
        assert!(matches!(
            kind("could not parse SP1 vkey hash"),
            ErrorKind::ProgramMismatch
        ));
        assert!(matches!(
            kind("bincode: unexpected end"),
            ErrorKind::Internal
        ));
        assert!(matches!(kind("guest panicked"), ErrorKind::ProofFailed));
        // The prove arm reports it as classified here. Up to this module: test modules of the SP1
        // Metal port (`zs10_build_failure_tests`, ...) come before the prove arm.
        let production = include_str!("main.rs")
            .split_once("\n#[cfg(test)]\nmod threshold_tests {")
            .unwrap()
            .0;
        assert_eq!(
            production
                .matches("let kind = prove_error_kind(&msg);")
                .count(),
            1
        );
    }
}

#[cfg(test)]
mod pin_tests {
    /// The SP1 sizing mirror in `zkminer_prover_protocol::types` (the server's shard tiers, the
    /// cards it refuses, where it runs its memory savers, and the measured VRAM tables) was checked
    /// against the pinned hemilabs `sp1` 6.8.1, whose circuit is v6.1.0, and both tables measured
    /// under its server (2026-11-16 on an RTX 4070, 2026-11-17 on an RTX 5090). Moving the pin must
    /// revisit them: the v6.0.0 server ran its savers on 24 GB cards too, and the larger card's
    /// table it left was ~5 GiB short at 268M under this one.
    #[test]
    fn the_sizing_mirror_was_measured_for_the_pinned_sp1() {
        assert_eq!(
            sp1_sdk::SP1_CIRCUIT_VERSION,
            "v6.1.0",
            "the SP1 pin moved: re-measure and update the sizing mirror in \
             zkminer_prover_protocol::types, then update this test"
        );
    }
}

#[cfg(test)]
mod pk_cache_tests {
    use super::*;

    fn k(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn decode_hex32_parses_sp1_bytes32_form() {
        // The on-chain-form vkey string: 0x + 64 hex, zero-padded.
        let s = "0x00000000000000000000000000000000000000000000000000000000000000ff";
        let got = super::decode_hex32(s).expect("parse");
        assert_eq!(got[31], 0xff);
        assert!(got[..31].iter().all(|&b| b == 0));
        // Full-width value with a non-zero top byte (the case bytes32_raw would PANIC on) parses fine.
        let full = format!("0x{}", "ab".repeat(32));
        assert_eq!(super::decode_hex32(&full).unwrap(), [0xabu8; 32]);
        // Malformed inputs → None (never panic).
        assert!(super::decode_hex32("0x1234").is_none()); // too short
        assert!(super::decode_hex32(&("0x".to_owned() + &"zz".repeat(32))).is_none());
        // non-hex
    }

    /// The programId bind takes the order the chain verifies in, and only that one: a reversed id
    /// is a decoy whose proof the on-chain verifier rejects, so it must be refused before the proof.
    #[test]
    fn the_program_id_binds_in_the_canonical_order_only() {
        let vk = super::decode_hex32(&format!("0x{}", "0123456789abcdef".repeat(4))).unwrap();
        let mut reversed = vk;
        reversed.reverse();
        assert!(super::vkey_matches_program_id(&vk, &vk));
        assert!(!super::vkey_matches_program_id(&vk, &reversed));
        assert!(!super::vkey_matches_program_id(&reversed, &vk));
        assert!(!super::vkey_matches_program_id(&vk, &[0u8; 32]));
    }

    #[test]
    fn elf_hash_is_deterministic_and_collision_resistant() {
        // Deterministic.
        assert_eq!(elf_hash(b"program-a"), elf_hash(b"program-a"));
        // Distinct programs -> distinct 256-bit keys (no 64-bit truncation).
        assert_ne!(elf_hash(b"program-a"), elf_hash(b"program-b"));
        // A one-byte change changes the key.
        assert_ne!(elf_hash(b"program-a"), elf_hash(b"program-A"));
        assert_eq!(elf_hash(b"").len(), 32);
    }

    #[test]
    fn lru_evicts_least_recently_used() {
        let mut c: LruCache<u32> = LruCache::new(2);
        assert!(c.insert(k(1), 1).is_empty());
        assert!(c.insert(k(2), 2).is_empty());
        // Touch key 1 so key 2 becomes least-recently-used.
        assert!(c.contains(&k(1)));
        c.touch(&k(1));
        // Inserting a third evicts key 2 (the LRU), not key 1.
        let evicted = c.insert(k(3), 3);
        assert_eq!(evicted, vec![2]);
        assert!(c.contains(&k(1)));
        assert!(!c.contains(&k(2)));
        assert!(c.contains(&k(3)));
    }

    #[test]
    fn lru_capacity_one_holds_a_single_entry() {
        let mut c: LruCache<u32> = LruCache::new(1);
        assert!(c.insert(k(1), 10).is_empty());
        let evicted = c.insert(k(2), 20);
        assert_eq!(evicted, vec![10]);
        assert_eq!(c.get(&k(2)), Some(&20));
        assert!(!c.contains(&k(1)));
    }

    #[test]
    fn lru_cap_floored_at_one() {
        // A zero capacity must not mean "evict forever / never hold"; it is floored to 1.
        let mut c: LruCache<u32> = LruCache::new(0);
        let evicted = c.insert(k(1), 1);
        assert!(evicted.is_empty());
        assert!(c.contains(&k(1)));
    }

    #[test]
    fn sp1_execute_cap_parses_env_forms() {
        // Default when unset or garbage (fail safe: keep the cap).
        assert_eq!(
            super::parse_sp1_execute_cycle_limit(None),
            Some(2_000_000_000)
        );
        assert_eq!(
            super::parse_sp1_execute_cycle_limit(Some("not-a-number")),
            Some(2_000_000_000)
        );
        // Explicit 0 disables the cap.
        assert_eq!(super::parse_sp1_execute_cycle_limit(Some("0")), None);
        // A concrete override wins, whitespace tolerated.
        assert_eq!(
            super::parse_sp1_execute_cycle_limit(Some(" 5000000 ")),
            Some(5_000_000)
        );
    }

    #[test]
    fn sp1_cycle_cap_trip_recognized_across_wordings() {
        // The pinned build emits this bare string from the gas accumulator.
        assert!(super::is_sp1_cycle_cap_trip("cycle limit reached"));
        assert!(super::is_sp1_cycle_cap_trip(
            "Error: cycle limit reached, stopping execution"
        ));
        // The SDK variant wording and the type name, for robustness across builds/paths.
        assert!(super::is_sp1_cycle_cap_trip(
            "exceeded cycle limit of 2000000000"
        ));
        assert!(super::is_sp1_cycle_cap_trip(
            "ExceededCycleLimit(2000000000)"
        ));
        // A genuinely transient error must NOT be mistaken for a cap trip (else a legit program
        // would be permanently negative-cached).
        assert!(!super::is_sp1_cycle_cap_trip("no idle worker available"));
        assert!(!super::is_sp1_cycle_cap_trip(
            "Failed to extract public value digest"
        ));
        assert!(!super::is_sp1_cycle_cap_trip("broken pipe"));
    }

    #[test]
    fn sp1_execute_error_canonicalized_only_for_cap_trip() {
        // A cap trip is rewritten to the canonical phrase the HOST matches as too-heavy...
        let cap = super::canonicalize_sp1_execute_error("cycle limit reached").to_string();
        assert!(cap.to_lowercase().contains("exceeded cycle limit"));
        // ...while a transient error passes through verbatim (stays transient host-side).
        let transient = super::canonicalize_sp1_execute_error("broken pipe").to_string();
        assert_eq!(transient, "broken pipe");
        assert!(!transient.to_lowercase().contains("exceeded cycle limit"));
    }

    /// One CPU prover for the tests that execute guests: a debug build takes minutes to make one.
    fn test_cpu_prover() -> &'static sp1_sdk::blocking::CpuProver {
        static CPU: std::sync::OnceLock<sp1_sdk::blocking::CpuProver> = std::sync::OnceLock::new();
        CPU.get_or_init(|| sp1_sdk::blocking::ProverClient::builder().cpu().build())
    }

    // End-to-end guard against a critical failure mode: with
    // `.calculate_gas(false)` the pinned SP1 build returns Err("Failed to extract public value
    // digest") for EVERY guest, so NO SP1 job was ever claimable. Runs a REAL CPU execution of the
    // embedded fibonacci guest (CPU-only, no sp1-gpu-server, no GPU, no network — and NO `setup`, so
    // it stays fast, a few seconds). Skips cleanly when guests are stubbed (SP1_SKIP_PROGRAM_BUILD).
    #[test]
    fn sp1_execute_measures_real_cycles() {
        if super::FIBONACCI_SP1_GUEST_ELF.is_empty() {
            eprintln!("skipping: fibonacci guest ELF is stubbed (SP1_SKIP_PROGRAM_BUILD)");
            return;
        }
        let elf = super::FIBONACCI_SP1_GUEST_ELF;
        let input = 1000u32.to_le_bytes(); // the known-good benchmark input
        let cpu = test_cpu_prover();

        // Gas calculation left at its default (enabled) → a real guest returns a POSITIVE instruction
        // count. `.calculate_gas(false)` would make this return Err for every guest.
        let (cycles, _journal, _dur, _peak, _check) = super::run_execute_sp1(
            cpu,
            elf,
            &input,
            &super::provability::CheckOpts::measurement(None),
        )
        .expect("executing a valid guest must succeed and yield a cycle count");
        assert!(
            cycles > 0,
            "measured cycle count must be positive, got {cycles}"
        );
    }

    /// The measurement keeps the digest the guest committed, and a guest that commits its public
    /// values under SHA-256 (as every guest built with the default `sp1-zkvm` does) passes.
    #[test]
    fn a_sha256_committing_guest_is_measured() {
        if super::FIBONACCI_SP1_GUEST_ELF.is_empty() {
            eprintln!("skipping: fibonacci guest ELF is stubbed (SP1_SKIP_PROGRAM_BUILD)");
            return;
        }
        use sp1_sdk::blocking::{Prover, SP1Stdin};
        let cpu = test_cpu_prover();
        let mut stdin = SP1Stdin::new();
        stdin.write_slice(&1000u32.to_le_bytes());
        let context = sp1_sdk::SP1ContextBuilder::new().build();
        let (public_values, digest, _) = super::sizing_runtime()
            .unwrap()
            .block_on(
                cpu.inner()
                    .execute(super::FIBONACCI_SP1_GUEST_ELF, stdin, context),
            )
            .unwrap();
        assert!(super::refuse_non_sha256_commitment(&public_values, &digest).is_ok());
        // And the measurement itself takes it.
        super::run_execute_sp1(
            cpu,
            super::FIBONACCI_SP1_GUEST_ELF,
            &1000u32.to_le_bytes(),
            &super::provability::CheckOpts::measurement(None),
        )
        .unwrap();
    }

    /// Every embedded guest, with the inputs the benchmarks and integration tests give it, is
    /// measured as provable: the executor's notes of what no proof can carry (an address below
    /// 2^16, a precompile input out of its field, a hint over memory in use, ...) never refuse an
    /// ordinary guest, precompile-heavy ones (sha256, secp256k1, bigint, keccak) included.
    #[test]
    fn the_embedded_guests_are_measured_as_provable() {
        if super::FIBONACCI_SP1_GUEST_ELF.is_empty() {
            eprintln!("skipping: the guest ELFs are stubbed (SP1_SKIP_PROGRAM_BUILD)");
            return;
        }
        let cpu = test_cpu_prover();
        for (name, elf, input) in [
            ("fibonacci", super::FIBONACCI_SP1_GUEST_ELF, 1000u32),
            ("sha256-chain", super::SHA256_CHAIN_SP1_GUEST_ELF, 1000),
            ("chacha-mix", super::CHACHA_MIX_SP1_GUEST_ELF, 1000),
            ("bigint-mul", super::BIGINT_MUL_SP1_GUEST_ELF, 64),
            ("ecdsa-verify", super::ECDSA_VERIFY_SP1_GUEST_ELF, 8),
            ("memory-merkle", super::MEMORY_MERKLE_SP1_GUEST_ELF, 64),
            ("zkop-mix", super::ZKOP_MIX_SP1_GUEST_ELF, 20),
        ] {
            if let Err(e) = super::run_execute_sp1(
                cpu,
                elf,
                &input.to_le_bytes(),
                &super::provability::CheckOpts::measurement(None),
            ) {
                panic!("{name}({input}) was refused: {e:#}");
            }
        }
    }

    /// The deep check (protocol 26) passes the embedded guests too: the precompile layer on every
    /// one, and the full check on the guests whose precompile calls the prover cuts into shards of
    /// their own (sha256, keccak, bigint), whose records the fork builds in the async runtime: given
    /// a thread count it built them on a pool of its own, where they panicked, and every such job
    /// that reached the full check was refused as unprovable (`CheckOpts::provability_opts`).
    #[test]
    fn the_deep_check_passes_the_embedded_guests() {
        if super::FIBONACCI_SP1_GUEST_ELF.is_empty() {
            eprintln!("skipping: the guest ELFs are stubbed (SP1_SKIP_PROGRAM_BUILD)");
            return;
        }
        use zkminer_prover_protocol::sp1_check::Sp1DeepCheckRequest;
        let cpu = test_cpu_prover();
        let deep = |full: bool| {
            super::provability::CheckOpts::with_layers(Sp1DeepCheckRequest {
                precompile_check: !full,
                full_check_cpu_secs: if full { 100_000 } else { 0 },
                full_check_records: 2,
                threads: 4,
                ..Default::default()
            })
        };
        for (name, elf, input, full) in [
            (
                "sha256-chain",
                super::SHA256_CHAIN_SP1_GUEST_ELF,
                10u32,
                true,
            ),
            ("zkop-mix", super::ZKOP_MIX_SP1_GUEST_ELF, 2, true),
            ("bigint-mul", super::BIGINT_MUL_SP1_GUEST_ELF, 64, false),
            ("ecdsa-verify", super::ECDSA_VERIFY_SP1_GUEST_ELF, 8, false),
            ("zkop-mix", super::ZKOP_MIX_SP1_GUEST_ELF, 20, false),
        ] {
            match super::run_execute_sp1(cpu, elf, &input.to_le_bytes(), &deep(full)) {
                Ok((_, _, _, _, s)) => {
                    assert!(s.deep.is_none(), "{name}: a deep check prices nothing");
                    if full {
                        assert!(s.fully_checked(), "{name}({input}): {s:?}");
                    } else {
                        assert!(s.precompile_checked, "{name}({input}): {s:?}");
                    }
                }
                Err(e) => panic!("{name}({input}) was refused by the deep check: {e:#}"),
            }
        }
    }

    /// A job is sized by what it costs to prove: a guest that loops precompiles (a sha256, a keccak
    /// and a bigint call per round) measures well above its instruction count (1.94 times, measured),
    /// where the instruction count made it look as cheap as plain code, which measures about its
    /// instruction count (fibonacci 1.04 times). The `zkop-mix` scoring row keeps the instruction
    /// count its score is defined in.
    #[test]
    fn jobs_are_sized_by_proving_cost() {
        // Built beside the embedded guests, but not embedded (and not on every platform).
        let Some(interleave) = option_env!("SP1_ELF_precompile-interleave-sp1-guest")
            .and_then(|p| std::fs::read(p).ok())
            .filter(|elf| !elf.is_empty())
        else {
            eprintln!("skipping: no precompile-interleave guest in this build");
            return;
        };
        use sp1_sdk::blocking::{Elf, Prover, SP1Stdin};
        let cpu = test_cpu_prover();
        let execute = |elf: &[u8], input: u32| {
            let mut stdin = SP1Stdin::new();
            stdin.write_slice(&input.to_le_bytes());
            cpu.execute(Elf::from(elf.to_vec()), stdin).run().unwrap().1
        };
        let precompiles = execute(&interleave, 300);
        let plain = execute(super::FIBONACCI_SP1_GUEST_ELF, 1000);
        let ratio = |r: &sp1_sdk::ExecutionReport| {
            super::sp1_proving_cost(r) as f64 / r.total_instruction_count() as f64
        };
        assert!(
            ratio(&precompiles) > 1.5 * ratio(&plain),
            "precompiles cost {:.2}x their instructions, plain code {:.2}x",
            ratio(&precompiles),
            ratio(&plain)
        );
        // What the measurement reports, for the host to size the job by.
        let (measured, ..) = super::run_execute_sp1(
            cpu,
            &interleave,
            &300u32.to_le_bytes(),
            &super::provability::CheckOpts::measurement(None),
        )
        .unwrap();
        assert_eq!(measured, super::sp1_proving_cost(&precompiles));
        assert!(measured > precompiles.total_instruction_count());
        assert_eq!(
            super::benchmark_cycles(super::BENCH_ZKOP_MIX, &plain),
            plain.total_instruction_count()
        );
        assert_eq!(
            super::benchmark_cycles(super::BENCH_SHA256_CHAIN, &precompiles),
            super::sp1_proving_cost(&precompiles)
        );
    }

    /// A Blake3 commitment (what a guest built with `sp1-zkvm`'s `blake3` feature commits) is
    /// refused at measurement, and a proof carrying one is refused before its fulfil.
    #[test]
    fn a_blake3_commitment_is_refused() {
        let public_values = sp1_sdk::SP1PublicValues::from(b"some journal");
        let blake3: [u8; 32] = public_values.blake3_hash().try_into().unwrap();
        let sha256: [u8; 32] = public_values.hash().try_into().unwrap();
        assert!(super::refuse_non_sha256_commitment(&public_values, &blake3).is_err());
        assert!(super::refuse_non_sha256_commitment(&public_values, &sha256).is_ok());

        let groth16 = |committed: String| sp1_sdk::SP1ProofWithPublicValues {
            proof: sp1_sdk::SP1Proof::Groth16(groth16_with_digest(committed)),
            public_values: public_values.clone(),
            sp1_version: String::new(),
            tee_proof: None,
        };
        let sha = public_values.hash_bn254().to_string();
        let blake = public_values
            .hash_bn254_with_fn(sp1_primitives::io::blake3_hash)
            .to_string();
        assert!(super::proof_commits_sha256(&groth16(sha.clone())));
        // The same number, written another way, is the same digest.
        assert!(super::proof_commits_sha256(&groth16(format!("00{sha}"))));
        assert!(!super::proof_commits_sha256(&groth16(blake)));
        assert!(!super::proof_commits_sha256(&groth16(
            "not a number".into()
        )));
    }

    /// A run the executor found no proof can carry is refused as the job's input, naming why; an
    /// executor that does not check, or a provable run, passes.
    #[test]
    fn a_guest_no_proof_can_carry_is_refused() {
        let mut report = sp1_sdk::ExecutionReport::default();
        assert!(super::refuse_unprovable(&report).is_ok());
        report.provability = sp1_sdk::Provability::Provable;
        assert!(super::refuse_unprovable(&report).is_ok());
        report.provability = sp1_sdk::Provability::Unprovable("a reason".into());
        let e = super::refuse_unprovable(&report).unwrap_err().to_string();
        assert!(
            e.starts_with(super::UNPROVABLE) && e.ends_with("a reason"),
            "{e}"
        );
        assert!(matches!(
            super::prove_error_kind(&e),
            zkminer_prover_protocol::ErrorKind::InvalidInput
        ));
    }

    /// A guest that verified another SP1 proof commits a non-zero deferred-proofs digest: refused
    /// (as the job's input, `InvalidInput`), since no job's input carries the proofs it needs. A
    /// zero digest, or an executor that does not report one, passes.
    #[test]
    fn a_guest_that_verifies_another_proof_is_refused() {
        let mut report = sp1_sdk::ExecutionReport::default();
        assert!(super::refuse_deferred_proofs(&report).is_ok());
        report.deferred_proofs_digest = Some([0; 8]);
        assert!(super::refuse_deferred_proofs(&report).is_ok());
        report.deferred_proofs_digest = Some([0, 0, 0, 7, 0, 0, 0, 0]);
        let e = super::refuse_deferred_proofs(&report)
            .unwrap_err()
            .to_string();
        assert!(e.starts_with(super::DEFERRED_PROOFS));
        assert!(matches!(
            super::prove_error_kind(&e),
            zkminer_prover_protocol::ErrorKind::InvalidInput
        ));
    }

    /// A Groth16 proof whose public inputs commit `digest` as their second element.
    fn groth16_with_digest(digest: String) -> sp1_prover::Groth16Bn254Proof {
        sp1_prover::Groth16Bn254Proof {
            public_inputs: [
                String::new(),
                digest,
                String::new(),
                String::new(),
                String::new(),
            ],
            encoded_proof: String::new(),
            raw_proof: String::new(),
            groth16_vkey_hash: [0; 32],
        }
    }

    /// A guest that halts with a non-zero exit code is refused at measurement, before any claim: no
    /// proof of it verifies. Fibonacci given no `u32` to read panics in its first `io::read`.
    #[test]
    fn a_guest_that_exits_non_zero_is_refused_at_measurement() {
        if super::FIBONACCI_SP1_GUEST_ELF.is_empty() {
            eprintln!("skipping: fibonacci guest ELF is stubbed (SP1_SKIP_PROGRAM_BUILD)");
            return;
        }
        let err = super::run_execute_sp1(
            test_cpu_prover(),
            super::FIBONACCI_SP1_GUEST_ELF,
            &[],
            &super::provability::CheckOpts::measurement(None),
        )
        .expect_err("a guest that panicked was measured clean");
        assert!(
            err.to_string().contains("exit code"),
            "refused for another reason: {err:#}"
        );
        assert!(super::refuse_unprovable_exit(0).is_ok());
    }

    /// The execute before a proof refuses what the measurement refuses, so a lock measured without
    /// those checks (by an older worker, recovered across an upgrade) fails in an execute's time,
    /// before a Groth16 proof, and as the job's input, not as a mismatch of its program.
    #[test]
    fn the_execute_before_a_proof_refuses_a_non_zero_exit() {
        if super::FIBONACCI_SP1_GUEST_ELF.is_empty() {
            eprintln!("skipping: fibonacci guest ELF is stubbed (SP1_SKIP_PROGRAM_BUILD)");
            return;
        }
        let stdin = |input: &[u8]| {
            let mut s = sp1_sdk::SP1Stdin::new();
            s.write_slice(input);
            s
        };
        let err = super::execute_before_proof(
            test_cpu_prover(),
            super::FIBONACCI_SP1_GUEST_ELF,
            &stdin(&[]),
        )
        .expect_err("a guest that panicked passed the execute before its proof");
        let msg = format!("{err:#}");
        assert!(msg.starts_with(super::UNPROVABLE_EXIT), "{msg}");
        assert!(matches!(
            super::prove_error_kind(&msg),
            zkminer_prover_protocol::ErrorKind::InvalidInput
        ));
        // A guest that halts with 0 passes, with the public values its proof will carry.
        let (pv, report) = super::execute_before_proof(
            test_cpu_prover(),
            super::FIBONACCI_SP1_GUEST_ELF,
            &stdin(&10u32.to_le_bytes()),
        )
        .unwrap();
        assert_eq!(report.exit_code, 0);
        assert!(!pv.to_vec().is_empty());
    }

    /// A proof found committing its public values under Blake3 is reported as the job's (its input
    /// commits so), never as a mismatch of its program's verifying key, which the host would hold
    /// against every job of the program.
    #[test]
    fn a_proof_failure_is_reported_as_what_it_is() {
        use zkminer_prover_protocol::ErrorKind;
        let kind = super::prove_error_kind;
        let blake3 = format!(
            "{}: the on-chain verifier would reject it",
            super::NOT_SHA256_COMMITTED
        );
        assert!(
            matches!(kind(&blake3), ErrorKind::InvalidInput),
            "{:?}",
            kind(&blake3)
        );
        let refused =
            super::refuse_non_sha256_commitment(&sp1_sdk::SP1PublicValues::from(b"x"), &[0; 32])
                .unwrap_err()
                .to_string();
        assert!(
            matches!(kind(&refused), ErrorKind::InvalidInput),
            "{refused}"
        );
        let exit = super::refuse_unprovable_exit(1).unwrap_err().to_string();
        assert!(matches!(kind(&exit), ErrorKind::InvalidInput), "{exit}");
        assert!(matches!(
            kind("ELF vkey hash does not match job programId (served ELF is not the registered program) — refusing to prove"),
            ErrorKind::ProgramMismatch
        ));
        assert!(matches!(
            kind("could not parse SP1 vkey hash for programId binding — refusing to prove"),
            ErrorKind::ProgramMismatch
        ));
        assert!(matches!(
            kind("cudaErrorMemoryAllocation: out of memory"),
            ErrorKind::ResourceExhausted
        ));
        assert!(matches!(kind("something else"), ErrorKind::ProofFailed));
    }
}

#[cfg(test)]
mod shm_reaper_tests {
    use super::{is_sp1_shm_basename, sp1_shm_mapped_in};
    use std::collections::HashSet;

    #[test]
    fn basename_matches_every_sp1_segment_and_semaphore() {
        // The four shapes sp1-jit creates (native.rs id = "sp1_" + base64url(uuid)):
        assert!(is_sp1_shm_basename("sp1_AAAABBBBCCCCDDDD_m")); // memory image
        assert!(is_sp1_shm_basename("sp1_AAAABBBBCCCCDDDD_t")); // trace ring
        assert!(is_sp1_shm_basename("sem.sp1_AAAABBBBCCCCDDDD_t_filled")); // ring sem
        assert!(is_sp1_shm_basename("sem.sp1_AAAABBBBCCCCDDDD_t_empty")); // ring sem
    }

    #[test]
    fn basename_rejects_unrelated_names() {
        // Never touch another program's tmpfs: the prefix must be anchored at the start.
        assert!(!is_sp1_shm_basename("foo"));
        assert!(!is_sp1_shm_basename(""));
        assert!(!is_sp1_shm_basename("notsp1_x")); // does not START with sp1_
        assert!(!is_sp1_shm_basename("my.sp1_x")); // nor sem.sp1_
        assert!(!is_sp1_shm_basename("sem.other")); // a foreign semaphore
        assert!(!is_sp1_shm_basename("sem.sp1")); // close, but not the sp1_ segment prefix
    }

    #[test]
    fn maps_scan_finds_live_sp1_segments_and_nothing_else() {
        // A realistic /proc/<pid>/maps excerpt: a heap line, a live SP1 image, ring and ring
        // semaphore, a foreign /dev/shm mapping, and an SP1 image whose fd was unlinked while mapped.
        let maps = "\
55a0-55b0 rw-p 00000000 00:00 0                                  [heap]\n\
7f00-7f10 rw-s 00000000 00:1f 123   /dev/shm/sp1_LIVEuuid_m\n\
7f20-7f30 rw-s 00000000 00:1f 124   /dev/shm/sp1_LIVEuuid_t\n\
7f40-7f50 rw-s 00000000 00:1f 125   /dev/shm/sem.sp1_LIVEuuid_t_filled\n\
7f60-7f70 rw-s 00000000 00:1f 126   /dev/shm/some_other_app_buf\n\
7f80-7f90 rw-s 00000000 00:1f 127   /dev/shm/sp1_DELETEDuuid_m (deleted)\n";
        let mut live: HashSet<String> = HashSet::new();
        sp1_shm_mapped_in(maps, &mut live);

        assert!(live.contains("sp1_LIVEuuid_m"));
        assert!(live.contains("sp1_LIVEuuid_t"));
        assert!(live.contains("sem.sp1_LIVEuuid_t_filled"));
        // The " (deleted)" annotation is dropped, leaving the bare basename.
        assert!(live.contains("sp1_DELETEDuuid_m"));
        // A foreign /dev/shm mapping is never recorded.
        assert!(!live.contains("some_other_app_buf"));
        assert_eq!(live.len(), 4);
    }

    #[test]
    fn maps_scan_tolerates_empty_and_shmless_input() {
        let mut live: HashSet<String> = HashSet::new();
        sp1_shm_mapped_in("", &mut live);
        sp1_shm_mapped_in("55a0-55b0 rw-p 0 00:00 0 [stack]\n", &mut live);
        assert!(live.is_empty());
    }

    #[test]
    fn executor_runner_comm_matches_both_runner_shapes() {
        use super::is_sp1_executor_runner_comm;
        // `/proc/<pid>/comm` is 15-char truncated. The SHIPPED embedded runner (the default) and the
        // override-binary runner must BOTH match, or the H1 peak sampler never finds the child and the
        // claim gate silently no-ops (the bug this test guards against).
        assert!(is_sp1_executor_runner_comm("sp1-native-runn")); // embedded, truncated
        assert!(is_sp1_executor_runner_comm("sp1-native-runner-bin-abc123")); // untruncated form
        assert!(is_sp1_executor_runner_comm("sp1-core-execut")); // override binary, truncated
        assert!(is_sp1_executor_runner_comm("sp1-native-runn\n")); // trailing newline from /proc
                                                                   // Not the runner:
        assert!(!is_sp1_executor_runner_comm("sp1-gpu-server"));
        assert!(!is_sp1_executor_runner_comm("zkminer-prove-s"));
        assert!(!is_sp1_executor_runner_comm(""));
    }

    /// SP1's portable executor runs the guest in the worker: the peak counts what the worker's own
    /// resident set grows by, also when an earlier guest's memory was freed (and kept by the heap)
    /// just before.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_peak_counts_memory_the_worker_itself_takes() {
        // In a process of its own: the resident set is the whole process's, and the tests running
        // beside this one take and free memory too.
        const CHILD: &str = "ZKMINER_TEST_PEAK_RSS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let name = "shm_reaper_tests::the_peak_counts_memory_the_worker_itself_takes";
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--test-threads=1", "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success() && text.contains("1 passed"), "{text}");
            return;
        }
        const MIB: u64 = 1 << 20;
        let guest = || {
            // Touched in 1 MiB pieces, as a guest's pages are, and held for a few samples.
            let pieces: Vec<Vec<u8>> = (0..256).map(|i| vec![i as u8 | 1; 1 << 20]).collect();
            std::thread::sleep(std::time::Duration::from_millis(300));
            pieces.iter().map(|p| p[0] as u64).sum::<u64>()
        };
        // Three times: from the second on, the heap holds what the run before freed.
        for run in 0..3 {
            let (_, peak) = super::with_peak_rss_sampling(guest);
            assert!(peak >= 200 * MIB, "run {run}: peak {} MiB", peak / MIB);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_vmrss_from_a_status_file() {
        let status = "Name:\tzkminer\nVmPeak:\t  999 kB\nVmRSS:\t   12345 kB\nRssAnon:\t 1 kB\n";
        assert_eq!(super::vmrss_kb(status), Some(12345));
        assert_eq!(super::vmrss_kb("Name:\tx\n"), None);
    }
}

#[cfg(test)]
mod progress_tests {
    use super::*;

    #[test]
    fn reads_the_servers_progress_line() {
        let counts = parse_progress_line(
            "proof=abc CORE_EXECUTE=1/1 PROVE_SHARD=12/40 RECURSION_REDUCE=3/9",
        )
        .unwrap();
        assert_eq!(counts["PROVE_SHARD"], (12, 40));
        assert_eq!(counts["CORE_EXECUTE"], (1, 1));
        assert!(
            parse_progress_line("proof=abc PROVE_SHARD=12/").is_none(),
            "half written"
        );
        assert!(parse_progress_line("").is_none());
    }

    /// The progress file is this worker's own name in the directory it is given (on Linux the
    /// private temporary directory, which the confined worker and its server both reach and no
    /// other user does), and one longer than the server ever writes is skipped, not read whole.
    #[test]
    fn the_progress_file_is_named_for_the_worker_and_read_within_a_bound() {
        let dir = tempfile::tempdir().unwrap();
        let path = progress_file_in(dir.path());
        assert_eq!(path.parent(), Some(dir.path()));
        assert_eq!(
            path.file_name().and_then(|n| n.to_str()),
            Some(format!("zkminer-sp1-progress-{}.txt", std::process::id()).as_str())
        );
        assert!(read_progress_file(&path).is_none(), "not written yet");
        std::fs::write(&path, "proof=a CORE_EXECUTE=1/1 PROVE_SHARD=3/9").unwrap();
        assert_eq!(read_progress_file(&path).unwrap()["PROVE_SHARD"], (3, 9));
        // A line as long as one may be (a long proof id), then one byte longer.
        let line = |len: usize| {
            let tail = " PROVE_SHARD=3/9";
            format!(
                "proof={}{tail}",
                "a".repeat(len - "proof=".len() - tail.len())
            )
        };
        let longest = line(MAX_PROGRESS_FILE as usize);
        assert_eq!(longest.len() as u64, MAX_PROGRESS_FILE);
        std::fs::write(&path, &longest).unwrap();
        assert!(read_progress_file(&path).is_some());
        std::fs::write(&path, line(MAX_PROGRESS_FILE as usize + 1)).unwrap();
        assert!(read_progress_file(&path).is_none());
    }

    /// Shards while the STARK runs (the total final once execution is done), then the wrap from
    /// the shrink's submission.
    #[test]
    fn stage_reports_follow_the_servers_counts() {
        use zkminer_prover_protocol::ProveStage;
        let at = |line: &str| stage_report(&parse_progress_line(line).unwrap());
        let executing = at("proof=a CORE_EXECUTE=0/1 PROVE_SHARD=5/10");
        assert_eq!(executing.stage, ProveStage::Prove);
        assert_eq!((executing.done, executing.total), (5, 10));
        assert!(!executing.total_final);
        let executed = at("proof=a CORE_EXECUTE=1/1 PROVE_SHARD=10/40 RECURSION_REDUCE=3/9");
        assert_eq!((executed.done, executed.total), (10, 40));
        assert!(executed.total_final);
        assert_eq!(
            at("proof=a CORE_EXECUTE=1/1 PROVE_SHARD=40/40 SHRINK_WRAP=0/1").stage,
            ProveStage::Finish
        );
        assert_eq!(
            at("proof=a CORE_EXECUTE=1/1 PROVE_SHARD=40/40 SHRINK_WRAP=1/1 GROTH16_WRAP=0/1").stage,
            ProveStage::Finish
        );
    }
}

/// ZS2 on macOS: a sticky Metal device failure ends the worker (SEC1 S6), confirmed by a request no
/// guest had a part in; and the macOS reaper, guard and footprint sampling are where the Linux ones
/// are.
#[cfg(all(test, target_os = "macos"))]
mod macos_zs2_tests {
    use super::{classify_probe_error, device_failure_confirmed, ServerProbe};

    const STICKY: &str = "CudaClientError: Prover error: sp1-gpu (Metal): stream 3 command buffer \
                          41 failed: Caused GPU Timeout Error";

    #[test]
    fn a_metal_error_is_a_device_failure_only_when_the_probe_agrees() {
        let failed = || ServerProbe::DeviceFailed("sp1-gpu (Metal): kernel x raised".into());
        assert_eq!(
            device_failure_confirmed(STICKY, failed).as_deref(),
            Some("sp1-gpu (Metal): kernel x raised")
        );
        // A guest that writes the words, on a healthy server: one probe, no restart.
        assert_eq!(
            device_failure_confirmed(STICKY, || ServerProbe::Healthy),
            None
        );
        assert_eq!(
            device_failure_confirmed(STICKY, || ServerProbe::Other("budget".into())),
            None
        );
    }

    #[test]
    fn errors_that_do_not_name_the_metal_runtime_never_probe() {
        for text in [
            "CudaClientError: Prover error: proving failed",
            "CudaClientError: Server error: CUDA_ERROR_OUT_OF_MEMORY",
            "sp1-gpu (CUDA): stream 3 failed",
        ] {
            assert_eq!(
                device_failure_confirmed(text, || panic!("probed for {text:?}")),
                None
            );
        }
    }

    #[test]
    fn the_probe_reads_a_metal_error_or_a_lost_connection_as_failed() {
        assert!(matches!(
            classify_probe_error(STICKY),
            ServerProbe::DeviceFailed(_)
        ));
        assert!(matches!(
            classify_probe_error("CudaClientError: Failed to read the response: early eof"),
            ServerProbe::DeviceFailed(_)
        ));
        assert!(matches!(
            classify_probe_error("CudaClientError: Prover error: something else"),
            ServerProbe::Other(_)
        ));
    }

    /// Every request that reaches the server on a proving path goes through `server_error`, so
    /// none can leave the worker holding a server with a failed device.
    #[test]
    fn every_server_request_on_the_proving_paths_is_checked_for_a_device_failure() {
        let source = include_str!("main.rs");
        for f in ["\nfn run_proof(", "\nfn benchmark_program("] {
            let body = source.split_once(f).unwrap().1;
            let body = &body[..body.find("\n}\n").unwrap()];
            assert!(!body.contains("map_err(sdk_error)"), "{f}");
            assert!(!body.contains("sdk_error(e)"), "{f}");
            assert!(body.contains("server_error(prover, e)"), "{f}");
        }
    }

    /// The macOS arms exist where the Linux ones run: the guard starts in `main` before anything
    /// can start a server, the reaper has a macOS arm, and the execute is sampled.
    #[test]
    fn the_macos_arms_are_wired_in() {
        let source = include_str!("main.rs");
        let main_fn = source.split_once("\nfn main() {").unwrap().1;
        let main_fn = &main_fn[..main_fn.find("\nfn ").unwrap()];
        let guard = main_fn
            .find("macos_procs::start_guard(")
            .expect("main starts the guard");
        let reap = main_fn
            .find("reap_orphaned_gpu_servers(our_cuda_device, Duration::ZERO)")
            .expect("main reaps");
        assert!(guard < reap);
        let reaper = source
            .split_once("\nfn reap_orphaned_gpu_servers(")
            .unwrap()
            .1;
        let reaper = &reaper[..reaper.find("\nfn ").unwrap()];
        assert!(reaper.contains("macos_procs::reap_orphaned_servers("));
        assert!(source.contains("macos_procs::with_peak_footprint_sampling(f)"));
    }

    /// The socket the macOS reaper removes is named as the SDK names it, for the Metal build's
    /// name and the default one.
    #[test]
    fn the_metal_servers_socket_is_named_as_the_sdk_names_it() {
        assert_eq!(
            super::server_socket_path("sp1-gpu-server-metal", 0)
                .unwrap()
                .display()
                .to_string(),
            "/tmp/sp1-gpu-server-metal-0.sock"
        );
        assert_eq!(
            super::server_socket_path("", 0)
                .unwrap()
                .display()
                .to_string(),
            "/tmp/sp1-cuda-0.sock"
        );
        assert_eq!(super::server_socket_path("../x", 0), None);
        // The SDK's own rule, for the same names (its `socket_path` reads the variable).
        let _env = crate::macos_zs2_tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let saved = std::env::var("SP1_GPU_SERVER_NAME").ok();
        for name in ["sp1-gpu-server-metal", "", "sp1-gpu-server"] {
            std::env::set_var("SP1_GPU_SERVER_NAME", name);
            assert_eq!(
                super::server_socket_path(name, 0).unwrap(),
                sp1_cuda::client::socket_path(0),
                "{name:?}"
            );
        }
        match saved {
            Some(v) => std::env::set_var("SP1_GPU_SERVER_NAME", v),
            None => std::env::remove_var("SP1_GPU_SERVER_NAME"),
        }
    }

    /// Serialises the tests here that set process environment variables.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
}

/// SP1 Metal port ZS4: the benchmark's own rules (no score from the hybrid, a failed step is a
/// failure, the test aid, `BENCH_ONLY`), and where they sit in the worker loop.
#[cfg(test)]
mod zs4_bench_tests {
    use super::*;

    #[test]
    fn the_hybrid_is_never_benchmarked_on_a_mac() {
        for v in ["1", "true", " 1 "] {
            let why = hybrid_refusal_for(true, Some(v)).expect(v);
            assert!(why.contains("SP1_METAL_HYBRID"), "{why}");
            assert!(why.contains("CPU"), "{why}");
            // Off a Mac no server reads the variable.
            assert_eq!(hybrid_refusal_for(false, Some(v)), None);
        }
        // The fork's rule: anything else is not the hybrid.
        for v in [None, Some("0"), Some(""), Some("yes"), Some("TRUE")] {
            assert_eq!(hybrid_refusal_for(true, v), None, "{v:?}");
        }
    }

    #[test]
    fn the_force_fail_knob_names_steps() {
        let k = Some("memory-merkle, ZKOP-MIX");
        assert!(forced_failure_in(k, "memory-merkle").is_some());
        assert!(forced_failure_in(k, "zkop-mix").is_some());
        assert_eq!(forced_failure_in(k, "chacha-mix"), None);
        assert_eq!(forced_failure_in(None, "zkop-mix"), None);
        // `warmup` fails the warm-up proof too, by its program's name, and nothing else.
        let w = Some("warmup");
        assert!(forced_benchmark_failure(w, zkminer_prover_protocol::BENCH_WARMUP).is_some());
        assert_eq!(forced_benchmark_failure(w, BENCH_ZKOP_MIX), None);
        assert!(forced_failure_in(w, "warmup")
            .unwrap()
            .contains("ZKMINER_TEST_FORCE_FAIL=warmup"));
    }

    #[test]
    fn bench_only_names_are_checked() {
        for n in [
            "fibonacci",
            "sha256-chain",
            "Memory-Merkle",
            "zkop-mix",
            "chacha-mix",
        ] {
            assert!(bench_only_is_known(n), "{n}");
        }
        for n in ["memroy-merkle", "fib", "all"] {
            assert!(!bench_only_is_known(n), "{n}");
        }
    }

    /// ZS4's benchmark rules are a Mac's only: off a Mac `BENCH_ONLY` and the test aid are not read,
    /// and the warm-up's result stays discarded, so the Linux, Windows and CUDA worker is unchanged.
    #[test]
    fn the_zs4_rules_are_a_macs_only() {
        assert_eq!(ZS4_BENCH_RULES, cfg!(target_os = "macos"));
        let src = include_str!("main.rs");
        for f in ["fn bench_only() ", "fn force_fail_knob() "] {
            let body = &src[src.find(f).unwrap()..];
            let body = &body[..body.find("\n}\n").unwrap()];
            assert!(body.contains("if !ZS4_BENCH_RULES {"), "{f}");
        }
        let by_hand = &src[src.find("fn run_benchmarks_by_hand(").unwrap()..];
        let by_hand = &by_hand[..by_hand.find("\n}\n").unwrap()];
        assert!(by_hand.contains("ZS4_BENCH_RULES && warmed.server_lost.is_some()"));
        assert!(by_hand.contains("ZS4_BENCH_RULES && !warmed.failed.is_empty()"));
        assert!(by_hand.contains(
            "if ZS4_BENCH_RULES {\n            eprintln!(\n                \"BENCHMARK FAILED"
        ));
    }

    /// The knob is read on the benchmark paths only: never in the Prove or Execute arms of the
    /// worker loop (a test aid must not reach a job).
    #[test]
    fn the_test_aid_never_reaches_the_job_path() {
        let src = include_str!("main.rs");
        let lp = &src[src.find("fn run_worker_loop(").unwrap()..];
        let lp = &lp[..lp.find("\nfn detect_gpu()").unwrap()];
        let arm = |start: &str| {
            let a = &lp[lp.find(start).unwrap()..];
            let end = a[start.len()..]
                .find("\n            WorkerCommand::")
                .map_or(a.len(), |e| e + start.len());
            &a[..end]
        };
        for name in ["WorkerCommand::Prove {", "WorkerCommand::Execute {"] {
            let a = arm(name);
            assert!(!a.contains("force_fail_knob"), "{name}");
            assert!(!a.contains("hybrid_benchmark_refusal"), "{name}");
        }
        // The Benchmark arm refuses the hybrid before it builds a prover.
        let bench = arm("WorkerCommand::Benchmark {");
        let refuse = bench.find("hybrid_benchmark_refusal()").expect("refusal");
        let build = bench.find("get_prover!").expect("prover");
        assert!(refuse < build);
        assert!(arm("WorkerCommand::Warmup { request_id } => {").contains("\"warmup\""));
    }
}

#[cfg(test)]
mod server_refusal_tests {
    use super::{loader_status, version_refusal};
    use std::path::Path;
    use zkminer_prover_protocol::types::SP1_SERVER_CANNOT_RUN;

    /// A `--version` run is taken only when it printed this worker's version; otherwise the reason
    /// names what was seen: a Windows loader status, the Linux loader's words, no version at all, or
    /// another version.
    #[test]
    fn a_server_that_is_not_this_workers_build_is_named() {
        let server = Path::new("/home/miner/.sp1/bin/sp1-gpu-server");
        let want = sp1_primitives::SP1_CRATE_VERSION;
        assert_eq!(
            version_refusal(server, Some(0), &format!("{want}\n"), ""),
            None
        );
        let dll = version_refusal(server, Some(0xC000_0135_u32 as i32), "", "").unwrap();
        assert!(
            dll.contains(SP1_SERVER_CANNOT_RUN) && dll.contains("STATUS_DLL_NOT_FOUND"),
            "{dll}"
        );
        // Refused by application control: named, with its remedy, not a reinstall.
        let refused = version_refusal(server, Some(0xC0E9_0002_u32 as i32), "", "").unwrap();
        assert!(
            refused.contains(SP1_SERVER_CANNOT_RUN)
                && refused.contains("App Control")
                && refused.contains("Smart App Control off")
                && !refused.contains("Install the"),
            "{refused}"
        );
        let applocker = version_refusal(server, Some(0xC000_0363_u32 as i32), "", "").unwrap();
        assert!(applocker.contains("AppLocker"), "{applocker}");
        let blocked = super::spawn_refusal(server, &std::io::Error::from_raw_os_error(4551));
        assert_eq!(
            blocked.contains("App Control") && blocked.contains(SP1_SERVER_CANNOT_RUN),
            cfg!(windows),
            "{blocked}"
        );
        let glibc = version_refusal(
            server,
            Some(127),
            "",
            "error while loading shared libraries: libcudart.so.12: cannot open shared object file",
        )
        .unwrap();
        assert!(glibc.contains("libcudart.so.12"), "{glibc}");
        let none = version_refusal(server, Some(2), "", "bad args").unwrap();
        assert!(
            none.contains("exits with 2") && none.contains("prints no version"),
            "{none}"
        );
        let other = version_refusal(server, Some(0), "0.0.0", "").unwrap();
        assert!(other.contains("reports version \"0.0.0\""), "{other}");
        assert!(loader_status(0xC000_007B_u32 as i32)
            .unwrap()
            .contains("STATUS_INVALID_IMAGE_FORMAT"));
        assert_eq!(loader_status(1), None);
    }

    /// Windows: a server that dies in the loader (a DLL it imports is missing: it exits
    /// STATUS_DLL_NOT_FOUND and prints nothing) and one that reports another version are declined
    /// at the handshake's probe. Both were advertised before, and failed every claimed job.
    #[cfg(windows)]
    #[test]
    fn a_server_that_cannot_start_is_declined_at_the_handshake() {
        let root = crate::warmup::TestDir::new();
        let stand_in = |name: &str, body: &str| {
            let path = root.path().join(name);
            std::fs::write(&path, body).unwrap();
            path
        };
        let missing_dll = stand_in("missing-dll.cmd", "@exit /b -1073741515\r\n");
        let err = super::server_runs_here(&missing_dll).unwrap_err();
        assert!(
            err.contains(SP1_SERVER_CANNOT_RUN) && err.contains("STATUS_DLL_NOT_FOUND"),
            "{err}"
        );
        let older = stand_in("older.cmd", "@echo 0.0.0\r\n");
        let err = super::server_runs_here(&older).unwrap_err();
        assert!(err.contains("reports version \"0.0.0\""), "{err}");
    }
}
