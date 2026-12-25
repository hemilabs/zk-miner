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
//! - A `Rewrap` waits for its turn (behind other jobs' `Rewrap`s) and for its host-memory charge
//!   without spending its own time: its watchdog counts from when the unit works on it. Waits end
//!   at the Keccak stage's deadline ([`UnitBusy`], or the caller's memory shortage): nothing ran.
//! - A `Rewrap` past its watchdog kills the unit; any death mid-`Rewrap` drops it, and so does any
//!   answer but a receipt (a refusal of the receipt included), or a receipt the caller's check
//!   fails ([`PqUnit::retire`]); the next `Rewrap` starts a fresh one. The caller decides whether
//!   to re-run.
//!
//! - Its query proof of work (`GrindNeeded`) is handed to the caller's relay, which may have an idle
//!   CUDA card search it (`Grind`); a nonce is checked here before it goes back (`GrindNonce`), and
//!   the unit checks it again, grinding on its own CPU when none comes.
//!
//! What the plan has that this does not (yet): the per-host memory charge held from start to stop
//! (a charge is taken per `Rewrap` instead, by the caller), a grind beside a running proof on a pipe
//! of its own (a card grinds only while idle), an affinity mask for its pool, and death accounting
//! across jobs.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use zkminer_prover_protocol::{ErrorKind, WorkerCommand, WorkerResponse, BACKEND_RISC0};

use crate::slept::Deadline;
use crate::worker::WorkerHandle;

/// The unit's resident-set ceiling (`ZKMINER_RISC0_EXECUTE_MAX_RSS_BYTES`), and the host charge a
/// `Rewrap` holds: the stage peaks at 2.22 GiB on a k1 seal (V1, V5).
pub const UNIT_RSS_BYTES: u64 = 4 << 30;

/// How long a `PqParams` answer may take (no proving: a few hashes).
const PARAMS_TIMEOUT: Duration = Duration::from_secs(60);

/// The least time a `Rewrap` is started with: with less left before the Keccak stage's deadline
/// its waits end and it is not started (nothing could come of it in time).
pub const MIN_REWRAP_RUN: Duration = Duration::from_secs(60);

/// A `Rewrap` that never ran: the unit was busy with other jobs' `Rewrap`s (or a unit start took
/// the time) until less than [`MIN_REWRAP_RUN`] was left before the Keccak stage's deadline. Not
/// the unit's failure, nor the receipt's: the caller does not count it as a try.
#[derive(Debug)]
pub struct UnitBusy {
    /// How long it waited.
    pub waited: Duration,
}

impl std::fmt::Display for UnitBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the CPU unit was busy with other jobs' Keccak stages for {:.0}s, until less than {}s \
             was left before this job's stage deadline",
            self.waited.as_secs_f64(),
            MIN_REWRAP_RUN.as_secs()
        )
    }
}

impl std::error::Error for UnitBusy {}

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
    /// The host's seconds awake for the `Rewrap`, a unit start included (its wait for the unit and
    /// for its host charge not): a sleep of the machine is left out ([`crate::slept::AwakeMark`]).
    pub wall_secs: f64,
    /// Seconds the machine slept while it ran (Windows; zero elsewhere, where `Instant` and the
    /// unit's own clock stop during a sleep). The unit's `stage_secs` and `grind_secs` hold them.
    pub slept_secs: f64,
    /// The card whose nonce the unit used, if one did.
    pub grind_card: Option<String>,
}

/// Searches a `GrindNeeded`'s proof of work on a card: `(state, bits, start)` to the nonce and the
/// card's slot key, or `None` when no card is free or none found one. The last argument is the
/// deadline of the `Rewrap` it serves (the unit's watchdog's): the whole search, over every card it
/// tries, ends by it, since the unit is killed then and the job's release must not wait for a card.
pub type GrindRelay<'a> =
    &'a (dyn Fn([u8; 32], u32, u64, &Deadline) -> Option<(u64, String)> + Sync);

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

/// The `Rewrap`s waiting for the unit, in arrival order (a ticket each), and whether one holds it.
#[derive(Default)]
struct Turns {
    waiting: VecDeque<u64>,
    next: u64,
    taken: bool,
}

/// One `Rewrap`'s hold on the unit; dropped, the next in line goes.
struct Turn<'a> {
    unit: &'a PqUnit,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut t = self.unit.turns.lock().unwrap_or_else(|e| e.into_inner());
        t.taken = false;
        self.unit.turn_freed.notify_all();
    }
}

/// The CPU unit: its binary and its one live worker.
pub struct PqUnit {
    path: Mutex<Option<PathBuf>>,
    state: Mutex<UnitState>,
    turns: Mutex<Turns>,
    turn_freed: Condvar,
    /// Variables the unit is started with besides its own (tests: the mock unit's settings).
    extra_env: Mutex<HashMap<String, String>>,
    /// Set by [`PqUnit::retire`]: the next use ends the live unit and starts another.
    retire: AtomicBool,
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
            turns: Mutex::new(Turns::default()),
            turn_freed: Condvar::new(),
            extra_env: Mutex::new(HashMap::new()),
            retire: AtomicBool::new(false),
        }
    }

    /// Start the unit with these variables besides its own (a test's mock unit reads its settings
    /// from them). Only in a build for the tests.
    #[cfg(any(test, feature = "testing"))]
    pub fn set_test_env(&self, env: HashMap<String, String>) {
        *self.extra_env.lock().unwrap_or_else(|e| e.into_inner()) = env;
    }

    /// Wait for this `Rewrap`'s turn on the unit, in arrival order, until less than
    /// [`MIN_REWRAP_RUN`] is left before `stage`: then [`UnitBusy`]. The wait is none of this
    /// `Rewrap`'s own time.
    fn take_turn(&self, stage: &Deadline, need: Duration) -> Result<Turn<'_>> {
        let asked = Instant::now();
        let mut t = self.turns.lock().unwrap_or_else(|e| e.into_inner());
        let me = t.next;
        t.next += 1;
        t.waiting.push_back(me);
        loop {
            // Too little left for this Rewrap and its session: out of the line, whether or not the
            // unit is free, so it goes to one that has the time.
            let left = stage.remaining().saturating_sub(need);
            if left.is_zero() {
                t.waiting.retain(|w| *w != me);
                // The one behind it may be first in line now.
                self.turn_freed.notify_all();
                return Err(UnitBusy {
                    waited: asked.elapsed(),
                }
                .into());
            }
            if !t.taken && t.waiting.front() == Some(&me) {
                t.waiting.pop_front();
                t.taken = true;
                return Ok(Turn { unit: self });
            }
            // Woken at least every second, so a sleep of the machine (which the deadline counts)
            // is noticed.
            t = self
                .turn_freed
                .wait_timeout(t, left.min(Duration::from_secs(1)))
                .unwrap_or_else(|e| e.into_inner())
                .0;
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

    /// Have the next use start a fresh unit (the live one's answer failed the caller's check). Not
    /// at once: another job's `Rewrap` may be running on it.
    pub fn retire(&self) {
        self.retire.store(true, Ordering::SeqCst);
    }

    /// Start the unit if none is live and check its parameters against `expected` (the host's own
    /// `pq_params_digest`). An error says why no Keccak STARK job can be served.
    pub fn ensure_ready(&self, expected: [u8; 32]) -> Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.live(&mut st, expected).map(|_| ())
    }

    /// The live unit, started (and its parameters checked) if needed.
    fn live<'a>(&self, st: &'a mut UnitState, expected: [u8; 32]) -> Result<&'a mut WorkerHandle> {
        if self.retire.swap(false, Ordering::SeqCst) {
            if let Some(mut h) = st.handle.take() {
                tracing::warn!(
                    "Keccak STARK CPU unit pid {}: its last answer failed the host's check; \
                     starting a fresh unit",
                    h.pid()
                );
                h.kill();
            }
        }
        if st.handle.is_none() {
            let path = self.path().with_context(|| {
                format!(
                    "no {} binary was found (set {} or install it beside zkminer): the Keccak \
                     STARK stage has no CPU unit",
                    crate::discovery::PQ_UNIT_BINARY,
                    crate::discovery::PQ_UNIT_ENV
                )
            })?;
            let mut env = self
                .extra_env
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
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
    /// searched from `pow_start`. One at a time, in arrival order: a caller waits for those before
    /// it, then takes its host charge (`charge`, which may wait for it too), and only then does its
    /// own time start: the unit gets `limit`, never past `stage` (a watchdog kills it past that).
    /// It is started only with `need` (at least [`MIN_REWRAP_RUN`]) of `stage` left: what the
    /// Rewrap and the session after it need. A wait that leaves less is [`UnitBusy`] (or
    /// `charge`'s error): nothing ran, and the unit goes to the next in line, which may have more
    /// time. The answer is unverified: the caller checks it.
    #[allow(clippy::too_many_arguments)]
    pub fn rewrap<C>(
        &self,
        expected: [u8; 32],
        succinct: &[u8],
        pow_start: u64,
        stage: Deadline,
        need: Duration,
        limit: Duration,
        charge: impl FnOnce(&Deadline, Duration) -> Result<C>,
        relay: GrindRelay<'_>,
    ) -> Result<Rewrapped> {
        let asked = Instant::now();
        let need = need.max(MIN_REWRAP_RUN);
        let _turn = self.take_turn(&stage, need)?;
        // Taken once the unit is this job's: a Rewrap waiting in line holds no host memory.
        let _charge = charge(&stage, need)?;
        // Awake time: what the claim gate learns of this machine's Rewrap must not hold a sleep.
        let started = crate::slept::AwakeMark::now();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let handle = self.live(&mut st, expected)?;
        // A unit start may have taken what was left.
        if stage.remaining() < need {
            return Err(UnitBusy {
                waited: asked.elapsed(),
            }
            .into());
        }
        // From here the unit works on this job, and only this counts against it.
        let remaining = limit.min(stage.remaining());
        // What the card search for its proof of work is bounded by too.
        let run = Deadline::after(remaining);
        let request_id = next_id();
        // Armed before the command is written: a unit that does not read its pipe (the receipt is
        // more than a pipe holds) would otherwise hold that write, and every Rewrap queued behind
        // it, for good.
        let watchdog = Watchdog::arm(handle.pid(), handle.start_time(), remaining)?;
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
        let answer = recv_rewrap(handle, request_id, relay, &run, &mut grind_card);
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
                slept_secs: started.slept().as_secs_f64(),
                grind_card: grind_card.filter(|_| grind_on_gpu),
            }),
            Ok(WorkerResponse::Error { kind, message, .. }) => {
                // Any answer but a receipt ends the unit, a refusal of the receipt included: it is
                // the one worker kept across every requester's job, and one that refuses every
                // receipt (a unit that is no longer this miner's code) must not stay until a
                // restart. The next Rewrap starts a fresh one; whose failure a refusal was is the
                // caller's to judge, with its own check of the receipt.
                if let Some(mut h) = st.handle.take() {
                    h.kill();
                }
                if matches!(kind, ErrorKind::InvalidInput) {
                    Err(RewrapRefused(message).into())
                } else {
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
    let watchdog = Watchdog::arm(handle.pid(), handle.start_time(), PARAMS_TIMEOUT)?;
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

/// The unit's answer to the `Rewrap` `request_id`, relaying its `GrindNeeded` meanwhile (a card
/// search bounded by the `Rewrap`'s deadline `run`): the card's nonce, checked here, goes back as
/// `GrindNonce` (`None` when there is none or it fails).
fn recv_rewrap(
    handle: &mut WorkerHandle,
    request_id: u64,
    relay: GrindRelay<'_>,
    run: &Deadline,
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
                let nonce = relay(state, bits, start, run).and_then(|(n, card)| {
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
    /// A watchdog whose thread cannot be started is an error: what it would guard is not sent, as
    /// a unit that never answered would hold the unit, and every Rewrap queued behind it, for good.
    fn arm(pid: u32, started: Option<u64>, timeout: Duration) -> Result<Self> {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let fired = Arc::new(AtomicBool::new(false));
        let starttime = started;
        let thread = {
            let done = done.clone();
            let fired = fired.clone();
            crate::worker::guard_thread("pq-unit-watchdog".into(), move || {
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
            .map_err(|e| {
                crate::worker::guard_thread_refused(
                    "the CPU unit's watchdog, so its Keccak stage was not asked for",
                    &e,
                );
                anyhow::anyhow!("no thread to watch the CPU unit ({e})")
            })?
        };
        Ok(Self {
            done,
            fired,
            thread: Some(thread),
        })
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
        let watchdog = Watchdog::arm(stuck.id(), held.start, Duration::from_millis(200)).unwrap();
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

    /// Rewraps have the unit in the order they asked for it; one whose wait reaches its stage's
    /// deadline leaves the line (`UnitBusy`) without holding up those behind it.
    #[test]
    fn turns_go_in_arrival_order_and_one_that_gives_up_leaves_the_line() {
        let unit = Arc::new(PqUnit::new(None));
        let order = Arc::new(Mutex::new(Vec::new()));
        let first = unit
            .take_turn(&Deadline::after(Duration::from_secs(120)), MIN_REWRAP_RUN)
            .unwrap();
        let ask = |name: &'static str, stage: u64, hold: Duration| {
            let (unit, order) = (unit.clone(), order.clone());
            let t = std::thread::spawn(move || {
                match unit.take_turn(&Deadline::after(Duration::from_secs(stage)), MIN_REWRAP_RUN) {
                    Ok(_turn) => {
                        order.lock().unwrap().push(name);
                        std::thread::sleep(hold);
                    }
                    Err(e) => {
                        assert!(e.downcast_ref::<UnitBusy>().is_some(), "{e:#}");
                        order.lock().unwrap().push("gave up");
                    }
                }
            });
            // In line before the next one asks.
            std::thread::sleep(Duration::from_millis(200));
            t
        };
        // 61 s of stage left: it may wait one second.
        let quitter = ask("quitter", 61, Duration::ZERO);
        let second = ask("second", 120, Duration::from_millis(300));
        let third = ask("third", 120, Duration::ZERO);
        quitter.join().unwrap();
        assert_eq!(*order.lock().unwrap(), ["gave up"]);
        drop(first);
        second.join().unwrap();
        third.join().unwrap();
        assert_eq!(*order.lock().unwrap(), ["gave up", "second", "third"]);
    }

    /// Without a binary the unit cannot start, and a Rewrap says so after its turn and its charge;
    /// a refused charge ends it first, the unit never asked.
    /// A Rewrap with too little of its stage left for itself and the session after it does not
    /// take the unit, free or not: it leaves the line, and the next one, with more time, runs.
    #[test]
    fn a_rewrap_without_time_for_its_session_leaves_the_line() {
        let unit = PqUnit::new(None);
        let short = Deadline::after(Duration::from_secs(70));
        let need = Duration::from_secs(90);
        let e = unit.take_turn(&short, need).err().expect("not started");
        assert!(e.downcast_ref::<UnitBusy>().is_some(), "{e:#}");
        // The unit stays free for the next.
        assert!(unit.take_turn(&short, MIN_REWRAP_RUN).is_ok());
    }

    #[test]
    fn a_rewrap_takes_its_turn_then_its_charge_then_the_unit() {
        let unit = PqUnit::new(None);
        let stage = Deadline::after(Duration::from_secs(120));
        let relay = |_: [u8; 32], _: u32, _: u64, _: &Deadline| -> Option<(u64, String)> { None };
        let e = unit
            .rewrap(
                [0; 32],
                b"x",
                0,
                stage,
                Duration::ZERO,
                Duration::from_secs(600),
                |_, _| -> Result<()> { bail!("short of host memory") },
                &relay,
            )
            .unwrap_err();
        assert!(format!("{e:#}").contains("short of host memory"), "{e:#}");
        let e = unit
            .rewrap(
                [0; 32],
                b"x",
                0,
                stage,
                Duration::ZERO,
                Duration::from_secs(600),
                |_, _| Ok(()),
                &relay,
            )
            .unwrap_err();
        assert!(
            format!("{e:#}").contains("zkminer-prove-risc0-cpu"),
            "{e:#}"
        );
        // Neither kept the turn.
        assert!(unit.take_turn(&stage, MIN_REWRAP_RUN).is_ok());
    }

    /// A watchdog whose thread cannot be started (as at the commit limit) is an error, so the
    /// Rewrap it would guard is not sent: it is never armed silently without one.
    #[test]
    fn a_watchdog_without_its_thread_is_refused() {
        crate::worker::REFUSE_GUARD_THREADS.with(|refuse| refuse.set(Some("pq-unit-watchdog")));
        let armed = Watchdog::arm(std::process::id(), None, Duration::from_secs(60));
        crate::worker::REFUSE_GUARD_THREADS.with(|refuse| refuse.set(None));
        let e = armed.err().expect("armed without its thread");
        assert!(format!("{e:#}").contains("no thread to watch"), "{e:#}");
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
