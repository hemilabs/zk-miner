//! The Keccak STARK stage's CPU unit (plan risc0-full §3.3, App. B.4; protocol 20), simplified.
//!
//! One long-lived `zkminer-prove-risc0-cpu` worker (a risc0 worker built without a GPU feature: the
//! fork's GPU builds refuse the `"keccak-256"` suite) that re-proves a GPU proof's Poseidon2
//! succinct receipt with the Keccak identity stage (`Rewrap`), one at a time, in arrival order.
//!
//! - It is started on first use, then kept, so its recursion programs stay cached. Every start is
//!   followed by `PqParams`: a unit whose parameters differ from the host's own is refused and no
//!   Keccak STARK job is claimed (a stale unit in `~/.zkminer/provers` is found before the one
//!   beside the CLI).
//! - It confines itself at its first `Rewrap` (as a worker does at its first guest command) and
//!   runs each one under its resident-set self-guard, set to [`UNIT_RSS_BYTES`].
//! - A `Rewrap` past its watchdog kills the unit; any death mid-`Rewrap` drops it, and the next
//!   `Rewrap` starts a fresh one. The caller decides whether to re-run.
//!
//! What the plan has that this does not (yet): the per-host memory charge held from start to stop
//! (a charge is taken per `Rewrap` instead, by the caller), the GPU grind relay (the unit grinds on
//! its own CPU), an affinity mask for its pool, and death accounting across jobs.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use zkminer_prover_protocol::{ErrorKind, WorkerCommand, WorkerResponse, BACKEND_RISC0};

use crate::worker::WorkerHandle;

/// The unit's resident-set ceiling (`ZKMINER_RISC0_EXECUTE_MAX_RSS_BYTES`), and the host charge a
/// `Rewrap` holds: the stage peaks at 2.22 GiB on a k1 seal (V1, V5).
pub const UNIT_RSS_BYTES: u64 = 4 << 30;

/// How long a `PqParams` answer may take (no proving: a few hashes).
const PARAMS_TIMEOUT: Duration = Duration::from_secs(60);

/// Request ids of the unit's commands, disjoint from proofs (low ids) and measurements (top bit).
static NEXT_ID: AtomicU64 = AtomicU64::new(0x4000_0000_0000_0001);

fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// A finished `Rewrap`.
#[derive(Debug, Clone)]
pub struct Rewrapped {
    /// The bincode Keccak identity stage receipt (`SuccinctReceipt<ReceiptClaim>`), as the unit
    /// sent it: the caller verifies it.
    pub stark_receipt: Vec<u8>,
    /// The unit's own figures: the stage's seconds, the grind's share of them.
    pub stage_secs: f64,
    pub grind_secs: f64,
    /// The host's wall-clock seconds for the `Rewrap`, a unit start included.
    pub wall_secs: f64,
}

/// The unit refused the receipt it was sent (`ErrorKind::InvalidInput`): the receipt's fault,
/// not the unit's.
#[derive(Debug)]
pub struct RewrapRefused(pub String);

impl std::fmt::Display for RewrapRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the CPU unit refused the receipt: {}", self.0)
    }
}

impl std::error::Error for RewrapRefused {}

#[derive(Default)]
struct UnitState {
    handle: Option<WorkerHandle>,
    /// Starts since the miner began, for the log.
    starts: u32,
}

/// The CPU unit: its binary and its one live worker.
pub struct PqUnit {
    path: Mutex<Option<PathBuf>>,
    state: Mutex<UnitState>,
}

impl Default for PqUnit {
    fn default() -> Self {
        Self::new(None)
    }
}

impl PqUnit {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path: Mutex::new(path),
            state: Mutex::new(UnitState::default()),
        }
    }

    /// Set (or clear) the unit's binary. A live unit of another binary is stopped.
    pub fn set_path(&self, path: Option<PathBuf>) {
        let mut p = self.path.lock().unwrap_or_else(|e| e.into_inner());
        if *p != path {
            *p = path;
            self.stop();
        }
    }

    /// The unit's binary, if one was found.
    pub fn path(&self) -> Option<PathBuf> {
        self.path.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Stop the live unit, if any.
    pub fn stop(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut h) = st.handle.take() {
            h.shutdown();
        }
    }

    /// Start the unit if none is live and check its parameters against `expected` (the host's own
    /// `pq_params_digest`). An error says why no Keccak STARK job can be served.
    pub fn ensure_ready(&self, expected: [u8; 32]) -> Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.live(&mut st, expected).map(|_| ())
    }

    /// The live unit, started (and its parameters checked) if needed.
    fn live<'a>(&self, st: &'a mut UnitState, expected: [u8; 32]) -> Result<&'a mut WorkerHandle> {
        if st.handle.is_none() {
            let path = self.path().with_context(|| {
                format!(
                    "no {} binary was found (set {} or install it beside zkminer): the Keccak \
                     STARK stage has no CPU unit",
                    crate::discovery::PQ_UNIT_BINARY,
                    crate::discovery::PQ_UNIT_ENV
                )
            })?;
            let mut env = HashMap::new();
            env.insert(
                "ZKMINER_RISC0_EXECUTE_MAX_RSS_BYTES".to_string(),
                UNIT_RSS_BYTES.to_string(),
            );
            let mut handle = WorkerHandle::spawn(BACKEND_RISC0, &path, &env)
                .with_context(|| format!("starting the CPU unit {}", path.display()))?;
            st.starts += 1;
            let got = ask_params(&mut handle)?;
            if got != expected {
                handle.shutdown();
                bail!(
                    "the CPU unit {} reports Keccak stage parameters {} but this zkminer's are {}: \
                     install the zkminer-prove-risc0-cpu built with this zkminer",
                    path.display(),
                    alloy_hex(&got),
                    alloy_hex(&expected)
                );
            }
            tracing::info!(
                "Keccak STARK CPU unit ready (pid {}, start {}, {})",
                handle.pid(),
                st.starts,
                path.display()
            );
            st.handle = Some(handle);
        }
        Ok(st.handle.as_mut().expect("just set"))
    }

    /// Re-prove `succinct` with the Keccak identity stage on the unit, its query proof of work
    /// searched from `pow_start`, within `timeout` (a watchdog kills the unit past it). One at a
    /// time: a second caller waits for the first. The answer is unverified: the caller checks it.
    pub fn rewrap(
        &self,
        expected: [u8; 32],
        succinct: &[u8],
        pow_start: u64,
        timeout: Duration,
    ) -> Result<Rewrapped> {
        let started = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let handle = self.live(&mut st, expected)?;
        let request_id = next_id();
        let sent = handle.send(&WorkerCommand::Rewrap {
            request_id,
            succinct: succinct.to_vec(),
            pow_start,
        });
        if let Err(e) = sent {
            st.handle = None;
            return Err(e.context("sending the Rewrap to the CPU unit"));
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        let watchdog = Watchdog::arm(handle.pid(), remaining);
        let answer = recv_for(handle, request_id);
        let fired = watchdog.disarm();
        match answer {
            Ok(WorkerResponse::RewrapResult {
                stark_receipt,
                stage_secs,
                grind_secs,
                ..
            }) => Ok(Rewrapped {
                stark_receipt,
                stage_secs,
                grind_secs,
                wall_secs: started.elapsed().as_secs_f64(),
            }),
            Ok(WorkerResponse::Error { kind, message, .. }) => {
                if matches!(kind, ErrorKind::InvalidInput) {
                    Err(RewrapRefused(message).into())
                } else {
                    // Its own failure: start a fresh unit next time.
                    if let Some(mut h) = st.handle.take() {
                        h.kill();
                    }
                    bail!("the CPU unit's Keccak stage failed ({kind:?}): {message}")
                }
            }
            Ok(other) => {
                if let Some(mut h) = st.handle.take() {
                    h.kill();
                }
                bail!("the CPU unit answered a Rewrap with {other:?}")
            }
            Err(e) => {
                st.handle = None;
                if fired {
                    bail!(
                        "the CPU unit's Keccak stage passed its {:.0}s watchdog and was killed",
                        remaining.as_secs_f64()
                    )
                }
                Err(e.context("the CPU unit died during a Rewrap"))
            }
        }
    }
}

impl Drop for PqUnit {
    fn drop(&mut self) {
        self.stop();
    }
}

fn alloy_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `PqParams` on a fresh unit, bounded by [`PARAMS_TIMEOUT`].
fn ask_params(handle: &mut WorkerHandle) -> Result<[u8; 32]> {
    let request_id = next_id();
    handle
        .send(&WorkerCommand::PqParams { request_id })
        .context("sending PqParams to the CPU unit")?;
    let watchdog = Watchdog::arm(handle.pid(), PARAMS_TIMEOUT);
    let answer = recv_for(handle, request_id);
    watchdog.disarm();
    match answer.context("the CPU unit's PqParams answer")? {
        WorkerResponse::PqParamsResult { pq_params, .. } => Ok(pq_params),
        WorkerResponse::Error { message, .. } => {
            bail!("the CPU unit refused PqParams (not a CPU-only build?): {message}")
        }
        other => bail!("the CPU unit answered PqParams with {other:?}"),
    }
}

/// The unit's answer to `request_id`: its result or error, skipping progress and stale answers.
fn recv_for(handle: &mut WorkerHandle, request_id: u64) -> Result<WorkerResponse> {
    let mut stale = 0u32;
    loop {
        let resp = handle.recv()?;
        let id = match &resp {
            WorkerResponse::RewrapResult { request_id, .. }
            | WorkerResponse::PqParamsResult { request_id, .. }
            | WorkerResponse::Error { request_id, .. } => Some(*request_id),
            WorkerResponse::Progress { .. } | WorkerResponse::ProveStage { .. } => None,
            _ => Some(u64::MAX),
        };
        match id {
            Some(id) if id == request_id => return Ok(resp),
            None => continue,
            Some(_) => {
                stale += 1;
                tracing::warn!("CPU unit: dropping an answer to another request: {resp:?}");
                if stale > 16 {
                    bail!("the CPU unit keeps answering other requests");
                }
            }
        }
    }
}

/// Kills a worker (its process group) unless disarmed within its timeout.
struct Watchdog {
    done: Arc<(Mutex<bool>, Condvar)>,
    fired: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    fn arm(pid: u32, timeout: Duration) -> Self {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let fired = Arc::new(AtomicBool::new(false));
        let starttime = crate::memory::pid_starttime(pid);
        let thread = {
            let done = done.clone();
            let fired = fired.clone();
            std::thread::Builder::new()
                .name("pq-unit-watchdog".into())
                .spawn(move || {
                    let (lock, cv) = &*done;
                    let deadline = Instant::now() + timeout;
                    let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
                    while !*finished {
                        let now = Instant::now();
                        if now >= deadline {
                            fired.store(true, Ordering::SeqCst);
                            kill_unit(pid, starttime);
                            return;
                        }
                        finished = cv
                            .wait_timeout(finished, deadline - now)
                            .unwrap_or_else(|e| e.into_inner())
                            .0;
                    }
                })
                .ok()
        };
        Self {
            done,
            fired,
            thread,
        }
    }

    /// Stop the watchdog; whether it had fired.
    fn disarm(mut self) -> bool {
        {
            let (lock, cv) = &*self.done;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            cv.notify_all();
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.fired.load(Ordering::SeqCst)
    }
}

#[cfg(unix)]
fn kill_unit(pid: u32, starttime: Option<u64>) {
    if !crate::memory::pid_is_our_worker(pid, starttime) {
        return;
    }
    tracing::warn!("CPU unit pid {pid} passed its watchdog: killing it");
    // Workers lead their own process group.
    unsafe {
        libc::kill(-(pid as i32), libc::SIGKILL);
        libc::kill(pid as i32, libc::SIGKILL);
    }
}

#[cfg(not(unix))]
fn kill_unit(_pid: u32, _starttime: Option<u64>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unit_without_a_binary_says_what_to_install() {
        let unit = PqUnit::new(None);
        let e = unit.ensure_ready([0; 32]).unwrap_err();
        let text = format!("{e:#}");
        assert!(text.contains("zkminer-prove-risc0-cpu"), "{text}");
        assert!(text.contains("ZKMINER_RISC0_PQ_UNIT"), "{text}");
    }

    #[test]
    fn request_ids_are_disjoint_from_proofs_and_measurements() {
        let a = next_id();
        let b = next_id();
        assert!(b > a);
        assert_eq!(a >> 62, 1, "bit 62 set, bit 63 (measurements) clear");
    }
}
