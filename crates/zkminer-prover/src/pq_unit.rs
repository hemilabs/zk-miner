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
//! - Its query proof of work (`GrindNeeded`) is handed to the caller's relay, which may have an idle
//!   CUDA card search it (`Grind`); a nonce is checked here before it goes back (`GrindNonce`), and
//!   the unit checks it again, grinding on its own CPU when none comes.
//!
//! What the plan has that this does not (yet): the per-host memory charge held from start to stop
//! (a charge is taken per `Rewrap` instead, by the caller), a grind beside a running proof on a pipe
//! of its own (a card grinds only while idle), an affinity mask for its pool, and death accounting
//! across jobs.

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
    /// The card whose nonce the unit used, if one did.
    pub grind_card: Option<String>,
}

/// Searches a `GrindNeeded`'s proof of work on a card: `(state, bits, start)` to the nonce and the
/// card's slot key, or `None` when no card is free or none found one.
pub type GrindRelay<'a> = &'a (dyn Fn([u8; 32], u32, u64) -> Option<(u64, String)> + Sync);

/// The query proof-of-work check (risc0-full R1.1): both nonce words below P and
/// `keccak256(0x04 ‖ state ‖ BE64(nonce))` beginning with `bits` zero bits.
pub fn pow_valid(state: &[u8; 32], bits: u32, nonce: u64) -> bool {
    const P: u64 = 2_013_265_921;
    if (nonce >> 32) >= P || (nonce & 0xffff_ffff) >= P || bits > 64 {
        return false;
    }
    let mut msg = [0u8; 41];
    msg[0] = 0x04;
    msg[1..33].copy_from_slice(state);
    msg[33..].copy_from_slice(&nonce.to_be_bytes());
    let h = alloy_primitives::keccak256(msg);
    let lead = u64::from_be_bytes(h.0[..8].try_into().unwrap());
    bits == 0 || lead >> (64 - bits) == 0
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
            // It re-proves receipts and runs no job's witness proof: no directory of theirs.
            env.insert(crate::worker::NO_WITNESS_DIRS.to_string(), "1".to_string());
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
        relay: GrindRelay<'_>,
    ) -> Result<Rewrapped> {
        let started = Instant::now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let handle = self.live(&mut st, expected)?;
        let request_id = next_id();
        // Armed before the command is written: a unit that does not read its pipe (the receipt is
        // more than a pipe holds) would otherwise hold that write, and every Rewrap queued behind
        // it, for good.
        let remaining = timeout.saturating_sub(started.elapsed());
        let watchdog = Watchdog::arm(handle.pid(), handle.start_time(), remaining);
        let sent = handle.send(&WorkerCommand::Rewrap {
            request_id,
            succinct: succinct.to_vec(),
            pow_start,
        });
        if let Err(e) = sent {
            let fired = watchdog.disarm();
            st.handle = None;
            if fired {
                bail!(
                    "the CPU unit did not take the Rewrap within its {:.0}s watchdog and was killed",
                    remaining.as_secs_f64()
                )
            }
            return Err(e.context("sending the Rewrap to the CPU unit"));
        }
        let mut grind_card = None;
        let answer = recv_rewrap(handle, request_id, relay, &mut grind_card);
        let fired = watchdog.disarm();
        match answer {
            Ok(WorkerResponse::RewrapResult {
                stark_receipt,
                stage_secs,
                grind_secs,
                grind_on_gpu,
                ..
            }) => Ok(Rewrapped {
                stark_receipt,
                stage_secs,
                grind_secs,
                wall_secs: started.elapsed().as_secs_f64(),
                grind_card: grind_card.filter(|_| grind_on_gpu),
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
                bail!("the CPU unit answered a Rewrap with {}", other.describe())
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
    // Armed before the command is written, as a Rewrap's is.
    let watchdog = Watchdog::arm(handle.pid(), handle.start_time(), PARAMS_TIMEOUT);
    let answer = match handle.send(&WorkerCommand::PqParams { request_id }) {
        Ok(()) => recv_for(handle, request_id),
        Err(e) => Err(e.context("sending PqParams to the CPU unit")),
    };
    watchdog.disarm();
    match answer.context("the CPU unit's PqParams answer")? {
        WorkerResponse::PqParamsResult { pq_params, .. } => Ok(pq_params),
        WorkerResponse::Error { message, .. } => {
            bail!("the CPU unit refused PqParams (not a CPU-only build?): {message}")
        }
        other => bail!("the CPU unit answered PqParams with {}", other.describe()),
    }
}

/// The unit's answer to the `Rewrap` `request_id`, relaying its `GrindNeeded` meanwhile: the card's
/// nonce, checked here, goes back as `GrindNonce` (`None` when there is none or it fails).
fn recv_rewrap(
    handle: &mut WorkerHandle,
    request_id: u64,
    relay: GrindRelay<'_>,
    grind_card: &mut Option<String>,
) -> Result<WorkerResponse> {
    let mut stale = 0u32;
    loop {
        let resp = handle.recv()?;
        match resp {
            WorkerResponse::GrindNeeded {
                request_id: id,
                state,
                bits,
                start,
            } if id == request_id => {
                let nonce = relay(state, bits, start).and_then(|(n, card)| {
                    if pow_valid(&state, bits, n) {
                        *grind_card = Some(card);
                        Some(n)
                    } else {
                        tracing::warn!(
                            "Keccak STARK: {card}'s nonce {n:#x} fails the proof-of-work check: the \
                             unit grinds on its CPU"
                        );
                        None
                    }
                });
                handle
                    .send(&WorkerCommand::GrindNonce { request_id, nonce })
                    .context("sending GrindNonce to the CPU unit")?;
            }
            WorkerResponse::RewrapResult { request_id: id, .. }
            | WorkerResponse::Error { request_id: id, .. }
                if id == request_id =>
            {
                return Ok(resp)
            }
            WorkerResponse::Progress { .. } | WorkerResponse::ProveStage { .. } => {}
            other => {
                stale += 1;
                tracing::warn!(
                    "CPU unit: dropping an answer to another request: {}",
                    other.describe()
                );
                if stale > 16 {
                    bail!("the CPU unit keeps answering other requests");
                }
            }
        }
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
                tracing::warn!(
                    "CPU unit: dropping an answer to another request: {}",
                    resp.describe()
                );
                if stale > 16 {
                    bail!("the CPU unit keeps answering other requests");
                }
            }
        }
    }
}

/// Ends a worker (`crate::stop::end`: its pipes, and it and what it started) unless disarmed within
/// its timeout.
struct Watchdog {
    done: Arc<(Mutex<bool>, Condvar)>,
    fired: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    /// `started`: the worker's start time as its handle recorded it (`WorkerHandle::start_time`).
    fn arm(pid: u32, started: Option<u64>, timeout: Duration) -> Self {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let fired = Arc::new(AtomicBool::new(false));
        let starttime = started;
        let thread = {
            let done = done.clone();
            let fired = fired.clone();
            std::thread::Builder::new()
                .name("pq-unit-watchdog".into())
                .spawn(move || {
                    let (lock, cv) = &*done;
                    // A sleep of the machine counts against it (`crate::slept`): the Rewrap's timeout
                    // is the Keccak stage's time left, which a closed lid spends too. Woken at least
                    // every second, so the wake is noticed.
                    let deadline = crate::slept::Deadline::after(timeout);
                    let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
                    while !*finished {
                        let left = deadline.remaining();
                        if left.is_zero() {
                            fired.store(true, Ordering::SeqCst);
                            kill_unit(pid, starttime);
                            return;
                        }
                        finished = cv
                            .wait_timeout(finished, left.min(Duration::from_secs(1)))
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

/// Ends the unit by what the miner holds of it (`crate::stop::end`), as the proving watchdog ends a
/// worker: its pipes first, so the blocked `recv` returns whatever becomes of its processes.
fn kill_unit(pid: u32, starttime: Option<u64>) {
    if crate::stop::end("risc0:pq-unit", pid, starttime) {
        tracing::warn!("CPU unit pid {pid} passed its watchdog: killed it");
    } else {
        tracing::warn!(
            "CPU unit pid {pid} passed its watchdog, but it is no longer our worker (exited, and \
             the number may have been reused): not killed"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The watchdog kills what it guards on every platform it builds for: on Windows it once did
    /// nothing, so a stuck unit held its Rewrap, and every one queued behind it, past their deadlines.
    #[cfg(any(unix, windows))]
    #[test]
    fn the_watchdog_kills_a_stuck_unit() {
        // A worker leads its own process group (the watchdog's guard requires it on Unix), and so
        // does this stand-in.
        #[cfg(unix)]
        let mut stuck = {
            use std::os::unix::process::CommandExt;
            std::process::Command::new("sleep")
                .arg("60")
                .process_group(0)
                .spawn()
                .unwrap()
        };
        #[cfg(windows)]
        let mut stuck = std::process::Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // Held as a worker is from its spawn: what the watchdog ends it by.
        let held = crate::stop::StandIn::of(&stuck);
        let watchdog = Watchdog::arm(stuck.id(), held.start, Duration::from_millis(200));
        let started = Instant::now();
        let status = loop {
            if let Some(status) = stuck.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > Duration::from_secs(20) {
                let _ = stuck.kill();
                panic!("the watchdog did not kill the stuck process");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert!(!status.success(), "{status:?}");
        assert!(
            watchdog.disarm(),
            "the watchdog should report that it fired"
        );
    }

    #[test]
    fn a_unit_without_a_binary_says_what_to_install() {
        let unit = PqUnit::new(None);
        let e = unit.ensure_ready([0; 32]).unwrap_err();
        let text = format!("{e:#}");
        assert!(text.contains("zkminer-prove-risc0-cpu"), "{text}");
        assert!(text.contains("ZKMINER_RISC0_PQ_UNIT"), "{text}");
    }

    #[test]
    fn the_host_proof_of_work_check_matches_the_rule() {
        // A nonce word at or above P is never valid; 0 bits accepts any canonical nonce.
        const P: u64 = 2_013_265_921;
        assert!(!pow_valid(&[0; 32], 0, P << 32));
        assert!(!pow_valid(&[0; 32], 0, P));
        assert!(pow_valid(&[0; 32], 0, 5));
        // The smallest 8-bit nonce of a state, found by brute force, passes; its predecessors fail.
        let s = [9u8; 32];
        let n = (0..u64::MAX).find(|n| pow_valid(&s, 8, *n)).unwrap();
        assert!((0..n).all(|m| !pow_valid(&s, 8, m)));
        assert!(!pow_valid(&s, 64, n));
    }

    #[test]
    fn request_ids_are_disjoint_from_proofs_and_measurements() {
        let a = next_id();
        let b = next_id();
        assert!(b > a);
        assert_eq!(a >> 62, 1, "bit 62 set, bit 63 (measurements) clear");
    }
}
