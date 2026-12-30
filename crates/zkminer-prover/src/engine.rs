//! Proving engine trait and CPU prover dispatch.
//!
//! Provides a trait-based interface for ZK proving that dispatches to
//! whichever backend is compiled in (risc0 or sp1), or to
//! subprocess workers discovered at runtime.

use anyhow::Result;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use crate::dispatcher::WorkerPool;

/// Global worker pool. Initialized explicitly via `init_worker_pool()`.
static WORKER_POOL: OnceLock<WorkerPool> = OnceLock::new();

/// Whether this process runs a simulated market: see [`set_simulated_market`].
static SIMULATED_MARKET: AtomicBool = AtomicBool::new(false);

/// Marks this process as one that runs a simulated market (`zkminer run --mock`: its jobs are made
/// up, and nothing is signed or sent), where a backend with no worker here is shown as
/// [`BackendSource::Simulated`]. That mode calls it, before its worker pool, and nothing else may:
/// in every other run a backend that no healthy worker serves is unavailable.
pub fn set_simulated_market() {
    SIMULATED_MARKET.store(true, Ordering::SeqCst);
}

/// Whether this process runs a simulated market ([`set_simulated_market`]).
pub fn simulated_market() -> bool {
    SIMULATED_MARKET.load(Ordering::SeqCst)
}

/// Initialize the global worker pool. Must be called after config is loaded,
/// before TUI starts rendering. Subsequent calls are ignored. Starts the thread that tries a
/// declined worker slot again after its backoff (`WorkerPool::start_decline_retries`).
pub fn init_worker_pool(pool: WorkerPool) {
    if WORKER_POOL.set(pool).is_ok() {
        if let Some(pool) = WORKER_POOL.get() {
            pool.start_decline_retries();
        }
    }
}

/// Returns the global worker pool, or None if not yet initialized.
pub fn worker_pool() -> Option<&'static WorkerPool> {
    WORKER_POOL.get()
}

/// Result of a proving operation.
#[derive(Debug, Clone)]
pub struct ProofOutput {
    /// The journal (public values / output committed by the guest).
    pub journal: Vec<u8>,
    /// The seal (cryptographic proof).
    pub seal: Vec<u8>,
    /// Total proving duration.
    pub duration: Duration,
    /// Estimated cycle count.
    pub cycles: u64,
    /// A risc0 proof whose output wants it (protocol 20, `OutputKind`): the bincode Poseidon2
    /// succinct receipt the Keccak STARK stage re-proves. `seal` is then empty for a Keccak-only
    /// output. `None` for every other proof.
    pub succinct: Option<Vec<u8>>,
    /// Windows: what the proof's worker held at most while it ran, for its card's figures once the
    /// proof has settled on chain (`WorkerPool::learn_from_settled_proof`). `None` elsewhere, and
    /// when the worker could not be read whole.
    pub host_peaks: Option<crate::dispatcher::ProofHostPeaks>,
}

/// Trait for the proving engine, allowing mock implementations for testing.
pub trait ProvingEngine: Send + Sync {
    /// Prove execution of the given ELF with the provided input data.
    /// `po2` sets the risc0 segment_limit_po2; None = the worker's default, po2 20.
    fn prove(&self, elf: &[u8], input_data: &[u8], po2: Option<u8>) -> Result<ProofOutput>;

    /// Prove with a specific backend. Default impl delegates to prove().
    fn prove_with_backend(
        &self,
        _backend: &str,
        elf: &[u8],
        input_data: &[u8],
        po2: Option<u8>,
    ) -> Result<ProofOutput> {
        self.prove(elf, input_data, po2)
    }
}

/// How a backend is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendSource {
    /// Compiled into the binary via feature flag.
    InProcess,
    /// Available via subprocess worker.
    Subprocess,
    /// No real backend; simulated benchmarks only.
    Simulated,
}

/// Returns the list of prover backends enabled at compile time.
/// When no backend feature is compiled (mock/simulated mode), returns all three.
pub fn enabled_backends() -> Vec<&'static str> {
    let mut backends = Vec::new();
    if cfg!(feature = "risc0") {
        backends.push("risc0");
    }
    if cfg!(feature = "sp1") {
        backends.push("sp1");
    }
    if backends.is_empty() {
        // Check subprocess workers
        if let Some(pool) = worker_pool() {
            let connected = pool.connected_backends();
            if !connected.is_empty() {
                return connected
                    .iter()
                    .map(|s| {
                        // Leak strings so we can return &'static str
                        // This is fine since backends are a fixed small set
                        match s.as_str() {
                            "risc0" => "risc0",
                            "sp1" => "sp1",
                            "openvm" => "openvm",
                            _ => {
                                tracing::warn!("Unknown backend from worker: {s}");
                                "unknown"
                            }
                        }
                    })
                    .collect();
            }
        }
        // Mock / simulated mode — show all engines as available
        backends.extend_from_slice(&["risc0", "sp1", "openvm"]);
    }
    backends
}

/// Returns all available backends with their source (in-process, subprocess, or simulated).
///
/// A backend that no healthy worker serves (every card refused at spawn, every prove slot retired
/// for the moment, or its worker declined) is left out: it is unavailable here, and the pre-claim
/// gate declines its jobs. It is [`BackendSource::Simulated`] only in a simulated market
/// ([`simulated_market`]), never by inference from the pool: read that way, a miner whose cards
/// were all refused took itself for a demo and claimed the SP1 jobs its CPU measure workers had
/// sized, with no worker to prove them.
pub fn backend_sources() -> Vec<(&'static str, BackendSource)> {
    backend_sources_for(worker_pool(), simulated_market())
}

/// [`backend_sources`] for `pool`, in a simulated market or not.
pub fn backend_sources_for(
    pool: Option<&WorkerPool>,
    simulated_market: bool,
) -> Vec<(&'static str, BackendSource)> {
    let mut sources = Vec::new();

    // Check compile-time features first
    // OpenVM proves only through its worker (`zkminer-prove-openvm`, a workspace of its own).
    let all_backends = &["risc0", "sp1", "openvm"];
    let features = [cfg!(feature = "risc0"), cfg!(feature = "sp1"), false];

    let any_feature = features.iter().any(|&f| f);

    for (i, &backend) in all_backends.iter().enumerate() {
        if features[i] {
            sources.push((backend, BackendSource::InProcess));
        } else if let Some(pool) = pool {
            if pool.is_backend_healthy(backend) {
                sources.push((backend, BackendSource::Subprocess));
            } else if let Some(reason) = pool.backend_declined(backend) {
                // Report NOTHING for a backend whose worker spoke the protocol and said
                // it cannot prove here, in a simulated market too.
                tracing::debug!("backend {backend} declined, not advertising it: {reason}");
            } else if !any_feature && simulated_market {
                sources.push((backend, BackendSource::Simulated));
            }
        } else if !any_feature && simulated_market {
            sources.push((backend, BackendSource::Simulated));
        }
    }

    sources
}

/// CPU-based prover that dispatches to the enabled backend.
///
/// When built with `--features risc0`, delegates to RISC Zero.
/// When built with `--features sp1`, delegates to SP1.
/// When a subprocess worker is available, delegates to it.
/// With no features and no workers, returns an error.
pub struct CpuProver {
    /// Number of threads to use (0 = auto-detect).
    pub threads: usize,
    /// Specific backend to use. None = auto-select.
    pub backend: Option<String>,
}

impl CpuProver {
    pub fn new() -> Self {
        Self {
            threads: 0,
            backend: None,
        }
    }

    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads;
        self
    }

    pub fn with_backend(mut self, backend: String) -> Self {
        self.backend = Some(backend);
        self
    }
}

impl Default for CpuProver {
    fn default() -> Self {
        Self::new()
    }
}

impl ProvingEngine for CpuProver {
    #[allow(unreachable_code, unused_variables)]
    fn prove(&self, elf: &[u8], input_data: &[u8], po2: Option<u8>) -> Result<ProofOutput> {
        // If a specific backend is requested, use prove_with_backend
        if let Some(ref backend) = self.backend {
            return self.prove_with_backend(backend, elf, input_data, po2);
        }

        // Dispatch to the first enabled prover backend (priority: risc0 > sp1).
        #[cfg(feature = "risc0")]
        {
            return crate::risc0::Risc0Prover.prove(elf, input_data, po2);
        }

        #[cfg(feature = "sp1")]
        {
            return crate::sp1::Sp1Prover::new().prove(elf, input_data, po2);
        }

        // Try subprocess workers
        if let Some(pool) = worker_pool() {
            let connected = pool.connected_backends();
            if let Some(backend) = connected.first() {
                return pool.prove(backend, elf, input_data, po2, None, None);
            }
        }

        // Fall-through when no in-process backend was compiled in and no
        // subprocess worker is connected. With the risc0 or sp1
        // feature enabled, the early returns above fire and this is dead —
        // the `#[allow(unreachable_code)]` on the fn permits it.
        anyhow::bail!(
            "No prover backend available. Build with --features risc0/sp1, \
             or install a worker binary (zkminer-prove-risc0, etc.)"
        )
    }

    fn prove_with_backend(
        &self,
        backend: &str,
        elf: &[u8],
        input_data: &[u8],
        po2: Option<u8>,
    ) -> Result<ProofOutput> {
        // 1. Check compile-time backends
        match backend {
            #[cfg(feature = "risc0")]
            "risc0" => return crate::risc0::Risc0Prover.prove(elf, input_data, po2),
            #[cfg(feature = "sp1")]
            "sp1" => return crate::sp1::Sp1Prover::new().prove(elf, input_data, po2),
            _ => {}
        }

        // 2. Try subprocess worker
        if let Some(pool) = worker_pool() {
            if pool.is_backend_healthy(backend) {
                return pool.prove(backend, elf, input_data, po2, None, None);
            }
        }

        anyhow::bail!(
            "Backend '{}' not available. Install zkminer-prove-{} or build with --features {}",
            backend,
            backend,
            backend
        )
    }
}

/// Async wrapper for CPU proving (runs in blocking thread pool).
pub async fn prove_async(
    backend: &str,
    elf: Vec<u8>,
    input_data: Vec<u8>,
    po2: Option<u8>,
    timeout: Option<Duration>,
    on_progress: Option<Box<dyn Fn(zkminer_prover_protocol::ProveEvent) + Send>>,
) -> Result<ProofOutput> {
    let backend = backend.to_string();
    tokio::task::spawn_blocking(move || {
        // If a specific backend is requested, use it
        let prover = CpuProver {
            threads: 0,
            backend: if backend.is_empty() {
                None
            } else {
                Some(backend)
            },
        };

        // For subprocess backends with progress, use the pool directly
        if let Some(ref backend_name) = prover.backend {
            if let Some(pool) = worker_pool() {
                if pool.is_backend_healthy(backend_name) {
                    // The pool also reports the slot key; this API drops it.
                    let cb: Option<crate::dispatcher::SlotProgress> = on_progress.map(|f| {
                        Box::new(move |e: zkminer_prover_protocol::ProveEvent, _slot: &str| f(e))
                            as crate::dispatcher::SlotProgress
                    });
                    return pool.prove(backend_name, &elf, &input_data, po2, timeout, cb);
                }
            }
        }

        prover.prove(&elf, &input_data, po2)
    })
    .await?
}
