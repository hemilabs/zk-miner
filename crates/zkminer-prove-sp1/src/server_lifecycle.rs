//! The lifecycle of `sp1-gpu-server-metal` under the SP1 worker on macOS (SP1 Metal port, ZS9).
//!
//! On a Mac the server shares one unified-memory pool with everything else, so when it runs, and
//! for how long, is a memory decision as much as a speed one (owner decision D12, still open):
//!
//! - **[`Lifecycle::Persistent`] (the default).** One server for the worker's life, as on Linux:
//!   Metal pipeline states, the server's built prover and the proving keys stay warm between jobs.
//!   Between proofs it holds what the server keeps (W3b gate / Z0: 4.1 GiB GPU-resident and
//!   5.1-5.7 GiB `phys_footprint` after a Groth16 proof; 12.8-13.0 GiB after a compressed one at
//!   2^28). The dispatcher's idle reclaim (ZS11) is what returns that memory when another backend
//!   needs it.
//! - **[`Lifecycle::PerJob`]** (`ZKMINER_SP1_SERVER_LIFECYCLE=per-job`). The server is started for
//!   each `Prove` or `Benchmark` and ended right after it, so an idle SP1 worker holds no server
//!   memory at all, at the cost of a server start, its prover build and a key setup per job.
//!
//! In neither lifecycle do `Execute` and `ProgramId` start the server or wait for one: they run on
//! the CPU prover, and on macOS the worker is not confined, so it needs no server first (on Linux it
//! starts one before its confinement). A persistent worker with no server starts the background
//! prewarm there instead, if it fits.
//!
//! The same retirement ([`server_processes`], [`end_processes`], `retire_server` in `main.rs`),
//! followed by a new prewarm (`start_prewarm` in `main.rs`), is the planned server restart between proofs that a change of the server's start-time settings
//! needs (the 2^27 / 2^28 tier settings are read once, at the server's first `Setup`: ZS3/ZS3d).
//! It never runs while a proof is in flight; the only thing that ever ends a proof for memory is
//! the footprint guard (`macos_procs::start_guard`, ZS2).
//!
//! **Prewarm.** With [`PREWARM_ENV`] not off (the default), the worker
//! - exports `SP1_METAL_PREWARM=1` to the server it starts (unless the operator set that variable),
//!   so the server creates every Metal pipeline state on background threads from its first device
//!   use (sp1-gpu H1d), and
//! - in the persistent lifecycle, starts the server in the background right after a successful
//!   handshake (so the kill switch and the Mac checks of `sp1_usability` have passed) and has it
//!   build its prover with a guest-free key setup, the embedded Fibonacci guest's (`probe_server`),
//!   so the first job does not pay the server start, the prover build or cold pipeline states
//!   (28.5-31.5 s first setup with a cold shader cache, V8). The prewarmed server holds about
//!   8.1-8.3 GiB, so it is started only when the host has that much available beyond a reserve
//!   ([`prewarm_fits`], read just before the start); otherwise the server starts lazily, as before.
//!   The first `Prove` or `Benchmark` waits for it ([`Prewarm::take`], at most
//!   [`PREWARM_TAKE_WAIT`]); `Execute` and `ProgramId` never wait for it (they run on the CPU). A
//!   `Warmup`, the worker's exit, and a dropped [`Prewarm`] (an early error return) end it
//!   ([`Prewarm::abandon`]) instead of waiting for its setup: a `Warmup`'s circuit preparation
//!   (12-14 GiB) must not run beside a server's 8 GiB, so the server is ended first and prewarmed
//!   again after it.
//!
//! Sticky device errors (SEC1 S6). A server whose Metal device failed keeps every block it frees
//! and answers every request with an error. The worker never keeps one: a confirmed failure during
//! a job ends the worker (`server_error`, exit `WORKER_EXIT_SERVER_LOST`, ZS2), which ends the
//! server; one found by the prewarm's setup ends that server at once, and the next command starts a
//! new one. Every retirement waits until the old server has finished exiting before the next starts,
//! so two servers never hold memory at once and no client reaches a dying one.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::macos_procs::{self, Proc};

/// `persistent` (default) or `per-job`: see [`Lifecycle`].
pub(crate) const LIFECYCLE_ENV: &str = "ZKMINER_SP1_SERVER_LIFECYCLE";

/// `0`, `off`, `false` or `no` turns the worker's prewarm off: no background server start at the
/// handshake and no `SP1_METAL_PREWARM` for the server. Unset, empty, `1`, `on`, `true` or `yes`:
/// on. Anything else is on, with a warning.
pub(crate) const PREWARM_ENV: &str = "ZKMINER_SP1_PREWARM";

/// What the host has available, in bytes, in place of the reading (as ZS3: to try the decision on
/// one Mac).
pub(crate) const AVAILABLE_ENV: &str = "ZKMINER_SP1_METAL_AVAILABLE_BYTES";

const GIB: u64 = 1 << 30;

/// What a prewarmed, idle server holds: 8.14-8.26 GiB `phys_footprint` measured (ZS9, 24 GB tier),
/// rounded up.
pub(crate) const PREWARM_IDLE_BYTES: u64 = 8 * GIB + GIB / 2;

/// What must stay available beside the prewarmed server (ZS3's reserve for the OS and the rest).
pub(crate) const PREWARM_RESERVE_BYTES: u64 = 3 * GIB;

/// How long the first command that needs the server waits for the prewarm before it ends it and
/// starts a server itself: well past the 20.1 s measured with a cold shader cache (and V8's
/// 28.5-31.5 s first setup), so it only runs out on a server that hangs in its setup.
pub(crate) const PREWARM_TAKE_WAIT: Duration = Duration::from_secs(120);

/// How long [`Prewarm::abandon`] waits for the prewarm thread to return once its server is ended.
pub(crate) const PREWARM_ABANDON_WAIT: Duration = Duration::from_secs(10);

/// The server's own pipeline-state prewarm switch (sp1-gpu `sys/src/metal/pso.rs`).
pub(crate) const SERVER_PREWARM_ENV: &str = "SP1_METAL_PREWARM";

/// How long a retirement waits for the old server (and its Groth16 helper) to finish exiting. As
/// `ORPHAN_EXIT_WAIT`: well past the 1.35 s measured for a 29 GB process, so it only runs out on a
/// process stuck in the kernel.
pub(crate) const RETIRE_WAIT: Duration = Duration::from_secs(10);

/// When the worker runs its server ([`LIFECYCLE_ENV`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lifecycle {
    /// One server for the worker's life (the default, and the only lifecycle off macOS).
    Persistent,
    /// A server per `Prove` / `Benchmark`, ended after it.
    PerJob,
}

/// [`Lifecycle`] from the variable's value, and a warning for a value that is not one of them
/// (which is then the default, said so in the log rather than taken silently).
pub(crate) fn lifecycle_of(value: Option<&str>) -> (Lifecycle, Option<String>) {
    let Some(raw) = value else {
        return (Lifecycle::Persistent, None);
    };
    match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "" | "persistent" => (Lifecycle::Persistent, None),
        "per-job" | "job" => (Lifecycle::PerJob, None),
        _ => (
            Lifecycle::Persistent,
            Some(format!(
                "{LIFECYCLE_ENV}={raw:?} is not persistent or per-job: using persistent"
            )),
        ),
    }
}

/// This process's [`Lifecycle`], read once (and its warning logged once).
pub(crate) fn lifecycle() -> Lifecycle {
    static MODE: OnceLock<Lifecycle> = OnceLock::new();
    *MODE.get_or_init(|| {
        let (mode, warning) = lifecycle_of(std::env::var(LIFECYCLE_ENV).ok().as_deref());
        if let Some(warning) = warning {
            tracing::warn!("{warning}");
        }
        mode
    })
}

/// Whether the worker prewarms, from [`PREWARM_ENV`]'s value, and a warning for a value that is
/// neither on nor off (which is then on, said so rather than taken silently).
pub(crate) fn prewarm_of(value: Option<&str>) -> (bool, Option<String>) {
    let Some(raw) = value else {
        return (true, None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "off" | "false" | "no" => (false, None),
        "" | "1" | "on" | "true" | "yes" => (true, None),
        _ => (
            true,
            Some(format!(
                "{PREWARM_ENV}={raw:?} is not on (1, on, true, yes) or off (0, off, false, no): \
                 prewarming"
            )),
        ),
    }
}

/// Whether the worker prewarms, from [`PREWARM_ENV`]'s value.
pub(crate) fn prewarm_enabled_of(value: Option<&str>) -> bool {
    prewarm_of(value).0
}

/// This process's [`prewarm_of`], read once (and its warning logged once). Not called before the
/// log is set up.
pub(crate) fn prewarm_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        let (on, warning) = prewarm_of(std::env::var(PREWARM_ENV).ok().as_deref());
        if let Some(warning) = warning {
            tracing::warn!("{warning}");
        }
        on
    })
}

/// The value to give [`SERVER_PREWARM_ENV`], if any: `1` when the worker prewarms and the operator
/// has not set the server's variable (any value they set is theirs, `0` included).
pub(crate) fn server_prewarm_value(
    worker: Option<&str>,
    server: Option<&str>,
) -> Option<&'static str> {
    (prewarm_enabled_of(worker) && server.is_none()).then_some("1")
}

/// Export [`SERVER_PREWARM_ENV`] for the server this worker starts ([`server_prewarm_value`]).
///
/// Called from `main` before the guard thread or anything else starts a thread, so `set_var` is
/// sound.
pub(crate) fn apply_server_prewarm_env() {
    let worker = std::env::var(PREWARM_ENV).ok();
    let server = std::env::var(SERVER_PREWARM_ENV).ok();
    if let Some(value) = server_prewarm_value(worker.as_deref(), server.as_deref()) {
        // SAFETY: single-threaded process start (see above).
        unsafe { std::env::set_var(SERVER_PREWARM_ENV, value) };
    }
}

/// Whether the handshake starts the server in the background: in the persistent lifecycle with
/// the prewarm on, in a worker that proves. A per-job worker holds no server between jobs, so it
/// starts none before its first one either.
pub(crate) fn prewarm_at_handshake(
    lifecycle: Lifecycle,
    prewarm: bool,
    measure_only: bool,
) -> bool {
    lifecycle == Lifecycle::Persistent && prewarm && !measure_only
}

/// Whether the prewarm fits in what the host has `available` now: the prewarmed server's idle
/// footprint ([`PREWARM_IDLE_BYTES`]) plus [`PREWARM_RESERVE_BYTES`]. `Err` says why not (an
/// unreadable figure is a no: the prewarm is only a speed-up, the server then starts lazily).
pub(crate) fn prewarm_fits(available: Option<u64>) -> Result<u64, String> {
    let need = PREWARM_IDLE_BYTES + PREWARM_RESERVE_BYTES;
    match available {
        None => Err("the host's available memory cannot be read".to_string()),
        Some(a) if a < need => Err(format!(
            "{:.1} GiB available, {:.1} GiB needed (the prewarmed server's {:.1} GiB + {:.1} GiB \
             reserve)",
            a as f64 / GIB as f64,
            need as f64 / GIB as f64,
            PREWARM_IDLE_BYTES as f64 / GIB as f64,
            PREWARM_RESERVE_BYTES as f64 / GIB as f64
        )),
        Some(a) => Ok(a),
    }
}

/// What the host has available now, in bytes: [`AVAILABLE_ENV`] if set, else free + file-backed
/// (page cache) + purgeable pages, the dispatcher's figure on macOS (`memory::mem_available_bytes`:
/// what can be handed out without compressing or swapping anyone's anonymous memory). `None`
/// when it cannot be read.
pub(crate) fn available_bytes() -> Option<u64> {
    if let Ok(v) = std::env::var(AVAILABLE_ENV) {
        return v.trim().parse().ok();
    }
    let page = sysctl_u64("vm.pagesize").filter(|&p| p > 0)?;
    let pages = sysctl_u64("vm.page_free_count")?
        .saturating_add(sysctl_u64("vm.page_pageable_external_count")?)
        .saturating_add(sysctl_u64("vm.page_purgeable_count").unwrap_or(0));
    let bytes = pages.saturating_mul(page);
    Some(match sysctl_u64("hw.memsize").filter(|&m| m > 0) {
        Some(total) => bytes.min(total),
        None => bytes,
    })
}

/// An integer `sysctl` by name, 32 or 64 bits.
fn sysctl_u64(name: &str) -> Option<u64> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut buf = [0u8; 8];
    let mut len: libc::size_t = buf.len();
    // SAFETY: a NUL-terminated name and an 8-byte out buffer with its length; nothing is set.
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    match (rc, len) {
        (0, 4) => Some(u32::from_ne_bytes(buf[..4].try_into().ok()?) as u64),
        (0, 8) => Some(u64::from_ne_bytes(buf)),
        _ => None,
    }
}

/// Whether the server is ended after a `Prove` or `Benchmark`.
pub(crate) fn retire_after_job(lifecycle: Lifecycle) -> bool {
    lifecycle == Lifecycle::PerJob
}

/// What the prewarm thread and the worker loop share.
struct Slot<P> {
    /// What the start built, once it returned (and was not abandoned).
    built: Option<P>,
    /// The start returned.
    done: bool,
    /// The worker gave up on it: the thread discards what it builds.
    abandoned: bool,
}

struct Running<P> {
    handle: JoinHandle<()>,
    shared: Arc<(Mutex<Slot<P>>, Condvar)>,
    /// Set first when it is abandoned, for the start to read (so it does not report the server it
    /// sees ended as a failure).
    given_up: Arc<AtomicBool>,
    started: Instant,
    discard: fn(P),
    end: fn(),
}

/// A server being started in the background, and what it gave.
///
/// Generic over what the start returns, so it is tested without a real server. `discard` releases
/// a built value nobody will use (for the SDK's client: on a tokio runtime, which its drop needs),
/// on whichever thread ends up holding it; `end` ends every server the start may have started, so
/// a start that is given up on returns at once (its setup fails on a closed connection).
///
/// Dropping a pending one abandons it ([`Prewarm::abandon`]), so no exit path, an error return
/// included, leaves its server running or drops its client outside a runtime.
pub(crate) struct Prewarm<P: Send + 'static> {
    running: Option<Running<P>>,
}

impl<P: Send + 'static> Prewarm<P> {
    /// Nothing started.
    pub(crate) fn idle() -> Self {
        Self { running: None }
    }

    /// Whether a start is pending (not yet taken or abandoned).
    pub(crate) fn is_pending(&self) -> bool {
        self.running.is_some()
    }

    /// Run `start` on a thread of its own, unless one is already pending. `start` returns what it
    /// built, or `None` when it built nothing (it logs why); the flag it is given is set once the
    /// worker has given up on it.
    pub(crate) fn start(
        &mut self,
        start: impl FnOnce(&AtomicBool) -> Option<P> + Send + 'static,
        discard: fn(P),
        end: fn(),
    ) {
        if self.running.is_some() {
            return;
        }
        let shared = Arc::new((
            Mutex::new(Slot {
                built: None,
                done: false,
                abandoned: false,
            }),
            Condvar::new(),
        ));
        let theirs = Arc::clone(&shared);
        let given_up = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&given_up);
        let spawned = std::thread::Builder::new()
            .name("sp1-server-prewarm".to_string())
            .spawn(move || {
                let built =
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| start(&flag))) {
                        Ok(built) => built,
                        Err(_) => {
                            tracing::warn!(
                            "the SP1 server prewarm panicked; the server starts when needed instead"
                        );
                            None
                        }
                    };
                let (lock, ready) = &*theirs;
                let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
                if slot.abandoned {
                    drop(slot);
                    if let Some(built) = built {
                        discard(built);
                    }
                    return;
                }
                slot.built = built;
                slot.done = true;
                ready.notify_all();
            });
        match spawned {
            Ok(handle) => {
                self.running = Some(Running {
                    handle,
                    shared,
                    given_up,
                    started: Instant::now(),
                    discard,
                    end,
                })
            }
            // The first command then starts the server, as without the prewarm.
            Err(e) => tracing::warn!("cannot start the SP1 server prewarm thread: {e}"),
        }
    }

    /// Wait for a pending start, at most [`PREWARM_TAKE_WAIT`], and return what it built.
    pub(crate) fn take(&mut self) -> Option<P> {
        self.take_within(PREWARM_TAKE_WAIT)
    }

    /// Wait for a pending start, at most `wait`, and return what it built: `None` when none was
    /// started, it built nothing, it panicked, or it was not done in time (then it is abandoned).
    /// Each start is taken once.
    pub(crate) fn take_within(&mut self, wait: Duration) -> Option<P> {
        let running = self.running.take()?;
        let waited = Instant::now();
        let slot = {
            let (lock, ready) = &*running.shared;
            let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
            let (mut slot, _) = ready
                .wait_timeout_while(guard, wait, |s| !s.done)
                .unwrap_or_else(PoisonError::into_inner);
            slot.done.then(|| slot.built.take())
        };
        let Some(built) = slot else {
            tracing::warn!(
                "SP1 server prewarm not ready after {:.0}s: ending it, the server starts now \
                 instead",
                wait.as_secs_f64()
            );
            Self::abandon_running(running, "not ready in time");
            return None;
        };
        // Returned already (it set `done` last).
        let _ = running.handle.join();
        tracing::info!(
            "SP1 server prewarm {} ({:.1}s after it started, {:.1}s waited)",
            if built.is_some() {
                "ready"
            } else {
                "gave nothing"
            },
            running.started.elapsed().as_secs_f64(),
            waited.elapsed().as_secs_f64(),
        );
        built
    }

    /// Give up on a pending start without waiting for its setup: what it built is discarded and
    /// every server it started is ended (repeatedly while it runs, so one it starts after the first
    /// end is ended too), then the thread is waited for, at most [`PREWARM_ABANDON_WAIT`]. A thread
    /// still running after that discards what it builds itself. `why` is logged.
    pub(crate) fn abandon(&mut self, why: &str) {
        if let Some(running) = self.running.take() {
            Self::abandon_running(running, why);
        }
    }

    fn abandon_running(running: Running<P>, why: &str) {
        let started = Instant::now();
        running.given_up.store(true, Ordering::SeqCst);
        let built = {
            let (lock, _) = &*running.shared;
            let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
            slot.abandoned = true;
            slot.built.take()
        };
        if let Some(built) = built {
            (running.discard)(built);
        }
        let deadline = started + PREWARM_ABANDON_WAIT;
        while !running.handle.is_finished() && Instant::now() < deadline {
            (running.end)();
            std::thread::sleep(Duration::from_millis(20));
        }
        if running.handle.is_finished() {
            let _ = running.handle.join();
            // What its discarded client left (the SDK SIGKILLs its server on drop), waited for.
            (running.end)();
            tracing::info!(
                "SP1 server prewarm ended ({why}) in {:.2}s",
                started.elapsed().as_secs_f64()
            );
        } else {
            tracing::warn!(
                "SP1 server prewarm ({why}) still running after {:.0}s; it discards its server \
                 when it returns",
                PREWARM_ABANDON_WAIT.as_secs_f64()
            );
        }
    }
}

impl<P: Send + 'static> Drop for Prewarm<P> {
    fn drop(&mut self) {
        self.abandon("the worker loop ended");
    }
}

/// The server processes of this worker: every descendant of this process whose executable name
/// starts with `name_prefix`, and everything each of them started (the Groth16 CPU helper), as they
/// are now. Read before the server is ended, so [`end_processes`] can tell when they are gone.
pub(crate) fn server_processes(name_prefix: &str) -> Vec<Proc> {
    // SAFETY: no preconditions.
    let me = unsafe { libc::getpid() };
    let mut pids: Vec<i32> = Vec::new();
    for pid in macos_procs::descendants(me) {
        if pids.contains(&pid) {
            continue;
        }
        if macos_procs::exe_name(pid).is_some_and(|n| n.starts_with(name_prefix)) {
            pids.push(pid);
            for helper in macos_procs::descendants(pid) {
                if !pids.contains(&helper) {
                    pids.push(helper);
                }
            }
        }
    }
    pids.into_iter()
        .filter_map(macos_procs::proc_info)
        .filter(|p| !p.zombie)
        .collect()
}

/// SIGKILL each of `procs` that is still the process it was (not gone, not a zombie, its pid not
/// reused), then wait up to `wait` for all of them to finish exiting. Returns those still exiting
/// when the wait ran out (empty: all gone).
///
/// The SDK already SIGKILLs the server when its last client handle is dropped (`kill_on_drop`);
/// this also ends a helper the server left and makes the wait the same for both.
pub(crate) fn end_processes(procs: &[Proc], wait: Duration) -> Vec<Proc> {
    for p in procs {
        if !macos_procs::has_finished_exiting(p, macos_procs::proc_info(p.pid)) && p.pid > 1 {
            // SAFETY: a plain signal to a pid just checked to be the same process.
            unsafe { libc::kill(p.pid, libc::SIGKILL) };
        }
    }
    let deadline = Instant::now() + wait;
    loop {
        let left: Vec<Proc> = procs
            .iter()
            .filter(|p| !macos_procs::has_finished_exiting(p, macos_procs::proc_info(p.pid)))
            .copied()
            .collect();
        if left.is_empty() || Instant::now() >= deadline {
            return left;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lifecycle_defaults_to_persistent_and_reads_per_job() {
        assert_eq!(lifecycle_of(None), (Lifecycle::Persistent, None));
        for v in ["", " ", "persistent", "Persistent", " PERSISTENT "] {
            assert_eq!(
                lifecycle_of(Some(v)),
                (Lifecycle::Persistent, None),
                "{v:?}"
            );
        }
        for v in ["per-job", "per_job", "PER-JOB", " job "] {
            assert_eq!(lifecycle_of(Some(v)), (Lifecycle::PerJob, None), "{v:?}");
        }
    }

    #[test]
    fn an_unknown_lifecycle_is_the_default_with_a_warning() {
        for v in ["perjob", "1", "always", "per job"] {
            let (mode, warning) = lifecycle_of(Some(v));
            assert_eq!(mode, Lifecycle::Persistent, "{v:?}");
            let warning = warning.expect("a warning");
            assert!(
                warning.contains(LIFECYCLE_ENV) && warning.contains(v),
                "{warning}"
            );
        }
    }

    #[test]
    fn the_prewarm_is_on_unless_turned_off() {
        assert!(prewarm_enabled_of(None));
        for v in ["1", "on", "true", "", " ", "yes", " YES "] {
            assert_eq!(prewarm_of(Some(v)), (true, None), "{v:?}");
        }
        for v in ["0", "off", "false", "no", " OFF ", "False"] {
            assert_eq!(prewarm_of(Some(v)), (false, None), "{v:?}");
        }
    }

    #[test]
    fn an_unknown_prewarm_value_is_on_with_a_warning() {
        for v in ["auto", "of", "2", "enabled"] {
            let (on, warning) = prewarm_of(Some(v));
            assert!(on, "{v:?}");
            let warning = warning.expect("a warning");
            assert!(
                warning.contains(PREWARM_ENV) && warning.contains(v),
                "{warning}"
            );
        }
    }

    #[test]
    fn the_prewarm_needs_its_footprint_and_the_reserve_available() {
        let need = PREWARM_IDLE_BYTES + PREWARM_RESERVE_BYTES;
        assert_eq!(need, 23 * GIB / 2, "8.5 + 3 GiB");
        assert_eq!(prewarm_fits(Some(need)), Ok(need));
        assert_eq!(prewarm_fits(Some(30 * GIB)), Ok(30 * GIB));
        let why = prewarm_fits(Some(need - 1)).unwrap_err();
        assert!(
            why.contains("available") && why.contains("11.5 GiB needed"),
            "{why}"
        );
        assert!(prewarm_fits(Some(4 * GIB)).is_err());
        assert!(prewarm_fits(None).unwrap_err().contains("cannot be read"));
    }

    /// The reading is the host's, within its RAM (not a test of the figure, which moves).
    #[test]
    fn the_available_memory_is_read_and_within_the_ram() {
        if std::env::var_os(AVAILABLE_ENV).is_some() {
            return;
        }
        let available = available_bytes().expect("readable on a Mac");
        let ram = sysctl_u64("hw.memsize").unwrap();
        assert!(available > 0 && available <= ram, "{available} of {ram}");
    }

    #[test]
    fn the_servers_prewarm_variable_is_set_only_when_unset_and_the_worker_prewarms() {
        assert_eq!(server_prewarm_value(None, None), Some("1"));
        assert_eq!(server_prewarm_value(Some("on"), None), Some("1"));
        assert_eq!(server_prewarm_value(Some("off"), None), None);
        // The operator's value stands, whatever it is.
        assert_eq!(server_prewarm_value(None, Some("0")), None);
        assert_eq!(server_prewarm_value(None, Some("1")), None);
        assert_eq!(server_prewarm_value(Some("off"), Some("1")), None);
    }

    #[test]
    fn only_a_persistent_proving_worker_prewarms_at_the_handshake() {
        assert!(prewarm_at_handshake(Lifecycle::Persistent, true, false));
        assert!(!prewarm_at_handshake(Lifecycle::Persistent, false, false));
        assert!(!prewarm_at_handshake(Lifecycle::Persistent, true, true));
        assert!(!prewarm_at_handshake(Lifecycle::PerJob, true, false));
        assert!(!prewarm_at_handshake(Lifecycle::PerJob, false, true));
    }

    #[test]
    fn a_per_job_worker_ends_its_server_after_each_job() {
        assert!(!retire_after_job(Lifecycle::Persistent));
        assert!(retire_after_job(Lifecycle::PerJob));
    }

    fn keep(_: u32) {}

    #[test]
    fn a_prewarm_is_taken_once_and_waits_for_its_start() {
        let mut p: Prewarm<u32> = Prewarm::idle();
        assert!(!p.is_pending());
        assert_eq!(p.take(), None, "nothing started");
        p.start(
            |_| {
                std::thread::sleep(Duration::from_millis(200));
                Some(7)
            },
            keep,
            || {},
        );
        assert!(p.is_pending());
        // A second start while one is pending is ignored.
        p.start(|_| Some(8), keep, || {});
        let t = Instant::now();
        assert_eq!(p.take(), Some(7));
        assert!(t.elapsed() >= Duration::from_millis(150), "take waits");
        assert!(!p.is_pending());
        assert_eq!(p.take(), None, "taken once");
        // After a take, a new start runs.
        p.start(|_| Some(9), keep, || {});
        assert_eq!(p.take(), Some(9));
    }

    #[test]
    fn a_prewarm_that_builds_nothing_or_panics_gives_nothing() {
        let mut p: Prewarm<u32> = Prewarm::idle();
        p.start(|_| None, keep, || {});
        assert_eq!(p.take(), None);
        p.start(|_| panic!("the server start panicked"), keep, || {});
        assert_eq!(p.take(), None);
        assert_eq!(p.take(), None);
    }

    /// A stand-in start that runs until its "server" is ended, as a real setup fails at once on a
    /// closed connection. Each test has its own statics (the tests run in parallel).
    macro_rules! stand_in {
        ($ended:ident, $discarded:ident, $start:ident, $end:ident, $discard:ident) => {
            static $ended: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            static $discarded: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            fn $start(_: &AtomicBool) -> Option<u32> {
                let deadline = Instant::now() + Duration::from_secs(30);
                while !$ended.load(std::sync::atomic::Ordering::SeqCst) && Instant::now() < deadline
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Some(1)
            }
            fn $end() {
                $ended.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            fn $discard(_: u32) {
                $discarded.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        };
    }

    /// Abandoning a running start ends its server, so it returns at once, and what it built is
    /// discarded, never handed out.
    #[test]
    fn an_abandoned_prewarm_ends_its_server_and_discards_what_it_built() {
        use std::sync::atomic::Ordering;
        stand_in!(ENDED, DISCARDED, start, end, discard);
        let mut p: Prewarm<u32> = Prewarm::idle();
        p.start(start, discard, end);
        std::thread::sleep(Duration::from_millis(50));
        let t = Instant::now();
        p.abandon("test");
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert!(ENDED.load(Ordering::SeqCst));
        assert_eq!(DISCARDED.load(Ordering::SeqCst), 1);
        assert!(!p.is_pending());
        assert_eq!(p.take(), None);
    }

    /// Abandoning one that has finished discards what it built on the abandoning thread.
    #[test]
    fn an_abandoned_finished_prewarm_is_discarded() {
        use std::sync::atomic::{AtomicU32, Ordering};
        static DISCARDED: AtomicU32 = AtomicU32::new(0);
        fn discard(_: u32) {
            DISCARDED.fetch_add(1, Ordering::SeqCst);
        }
        let mut p: Prewarm<u32> = Prewarm::idle();
        p.start(|_| Some(3), discard, || {});
        std::thread::sleep(Duration::from_millis(100));
        p.abandon("test");
        assert_eq!(DISCARDED.load(Ordering::SeqCst), 1);
    }

    /// Dropping a pending prewarm (an error return out of the worker loop) abandons it.
    #[test]
    fn a_dropped_prewarm_is_abandoned() {
        use std::sync::atomic::Ordering;
        stand_in!(ENDED, DISCARDED, start, end, discard);
        let mut p: Prewarm<u32> = Prewarm::idle();
        p.start(start, discard, end);
        std::thread::sleep(Duration::from_millis(50));
        let t = Instant::now();
        drop(p);
        assert!(t.elapsed() < Duration::from_secs(2));
        assert!(ENDED.load(Ordering::SeqCst));
        assert_eq!(DISCARDED.load(Ordering::SeqCst), 1);
    }

    /// A start that is not done in time is abandoned by the take, which returns nothing.
    #[test]
    fn a_take_gives_up_on_a_prewarm_that_hangs() {
        use std::sync::atomic::Ordering;
        stand_in!(ENDED, DISCARDED, start, end, discard);
        let mut p: Prewarm<u32> = Prewarm::idle();
        p.start(start, discard, end);
        let t = Instant::now();
        assert_eq!(p.take_within(Duration::from_millis(200)), None);
        assert!(t.elapsed() >= Duration::from_millis(200));
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        assert!(ENDED.load(Ordering::SeqCst));
        assert_eq!(DISCARDED.load(Ordering::SeqCst), 1);
        assert!(!p.is_pending());
    }

    /// The start is told it was given up on before its server is ended.
    #[test]
    fn an_abandoned_start_is_told() {
        let mut p: Prewarm<u32> = Prewarm::idle();
        p.start(
            |given_up| {
                while !given_up.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Some(1)
            },
            keep,
            || {},
        );
        std::thread::sleep(Duration::from_millis(50));
        let t = Instant::now();
        p.abandon("test");
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    /// A thread still running when the abandon's wait runs out discards what it builds itself.
    #[test]
    fn a_prewarm_that_outlives_its_abandon_discards_its_own_result() {
        use std::sync::atomic::{AtomicU32, Ordering};
        static DISCARDED: AtomicU32 = AtomicU32::new(0);
        fn discard(_: u32) {
            DISCARDED.fetch_add(1, Ordering::SeqCst);
        }
        let mut p: Prewarm<u32> = Prewarm::idle();
        // Ignores `end` and outlives PREWARM_ABANDON_WAIT.
        p.start(
            |_| {
                std::thread::sleep(PREWARM_ABANDON_WAIT + Duration::from_millis(500));
                Some(4)
            },
            discard,
            || {},
        );
        p.abandon("test");
        assert_eq!(DISCARDED.load(Ordering::SeqCst), 0, "not yet returned");
        std::thread::sleep(Duration::from_secs(2));
        assert_eq!(
            DISCARDED.load(Ordering::SeqCst),
            1,
            "discarded by its thread"
        );
    }

    /// Stand-in server for the retirement test, run from a copy of this test binary under a
    /// server's name: inert unless `ZS9_SERVER` names a file, where it writes the pid of its own
    /// child (a stand-in helper with another name), then sleeps.
    #[test]
    fn server_child() {
        let Some(out) = std::env::var_os("ZS9_SERVER") else {
            return;
        };
        let helper = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        std::fs::write(out, helper.id().to_string()).unwrap();
        std::thread::sleep(Duration::from_secs(60));
        std::process::exit(3);
    }

    /// Against the kernel: the server this process started is found by name with its helper
    /// (whatever the helper's name), nothing else is (a non-server child), and ending them waits
    /// until both have finished exiting. The name is unique to this run.
    #[test]
    fn a_retired_server_and_its_helper_are_found_ended_and_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = format!("sp1-gpu-server-zs9test-{}", std::process::id());
        let exe = dir.path().join(format!("{prefix}-metal"));
        // A copy of this binary (APFS clones it), as a copied system binary is killed at exec.
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        let helper_file = dir.path().join("helper.pid");
        let mut server = std::process::Command::new(&exe)
            .args(["--exact", "server_lifecycle::tests::server_child"])
            .env("ZS9_SERVER", &helper_file)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut bystander = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while std::fs::read_to_string(&helper_file).map_or(true, |s| s.trim().is_empty()) {
            assert!(
                Instant::now() < deadline,
                "the stand-in server never started"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let helper: i32 = std::fs::read_to_string(&helper_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut found: Vec<i32> = server_processes(&prefix).iter().map(|p| p.pid).collect();
        found.sort();
        let mut expected = vec![server.id() as i32, helper];
        expected.sort();
        assert_eq!(
            found, expected,
            "the server and its helper, not the bystander"
        );
        let procs = server_processes(&prefix);
        let t = Instant::now();
        let left = end_processes(&procs, Duration::from_secs(10));
        assert!(left.is_empty(), "still exiting: {left:?}");
        assert!(t.elapsed() < Duration::from_secs(5));
        for p in &procs {
            assert!(macos_procs::has_finished_exiting(
                p,
                macos_procs::proc_info(p.pid)
            ));
        }
        // Gone from the server set; the bystander is untouched.
        assert!(server_processes(&prefix).is_empty());
        assert!(bystander.try_wait().unwrap().is_none());
        let _ = bystander.kill();
        bystander.wait().unwrap();
        let _ = server.wait();
        // Ending what has already ended neither signals nor waits.
        let t = Instant::now();
        assert!(end_processes(&procs, Duration::from_secs(10)).is_empty());
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    /// A recorded process whose pid now belongs to another (its start time differs) reads as
    /// finished: it is neither signalled nor waited for.
    #[test]
    fn a_reused_pid_is_never_signalled() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let mut p = macos_procs::proc_info(child.id() as i32).unwrap();
        // As if the process recorded had exited and this pid were another's now.
        p.start.1 = p.start.1.wrapping_add(1);
        let left = end_processes(&[p], Duration::from_millis(100));
        assert!(left.is_empty(), "a reused pid reads as finished");
        assert!(child.try_wait().unwrap().is_none(), "and is not killed");
        let _ = child.kill();
        child.wait().unwrap();
    }
}
