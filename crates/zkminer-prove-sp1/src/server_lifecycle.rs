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
//!   memory at all, at the cost of a server start, its prover build and a key setup per job. A
//!   per-job worker never starts a server for `Execute` or `ProgramId`, which run on the CPU
//!   prover (on macOS the worker is not confined, so it needs no server first).
//!
//! The same retirement ([`server_processes`], [`end_processes`], `retire_server` in `main.rs`) is
//! the planned server restart between proofs that a change of the server's start-time settings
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
//!   (28.5-31.5 s first setup with a cold shader cache, V8). The first command that needs the server
//!   waits for it ([`Prewarm::take`]); a `Warmup` waits too, so its Groth16 circuit preparation never
//!   runs beside the server's setup.
//!
//! Sticky device errors (SEC1 S6). A server whose Metal device failed keeps every block it frees
//! and answers every request with an error. The worker never keeps one: a confirmed failure during
//! a job ends the worker (`server_error`, exit `WORKER_EXIT_SERVER_LOST`, ZS2), which ends the
//! server; one found by the prewarm's setup ends that server at once, and the next command starts a
//! new one. Every retirement waits until the old server has finished exiting before the next starts,
//! so two servers never hold memory at once and no client reaches a dying one.

use std::sync::OnceLock;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::macos_procs::{self, Proc};

/// `persistent` (default) or `per-job`: see [`Lifecycle`].
pub(crate) const LIFECYCLE_ENV: &str = "ZKMINER_SP1_SERVER_LIFECYCLE";

/// `0`, `off`, `false` or `no` turns the worker's prewarm off: no background server start at the
/// handshake and no `SP1_METAL_PREWARM` for the server. Anything else, or unset: on.
pub(crate) const PREWARM_ENV: &str = "ZKMINER_SP1_PREWARM";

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

/// Whether a knob value turns the prewarm off.
fn value_is_off(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "0" | "off" | "false" | "no"
    )
}

/// Whether the worker prewarms, from [`PREWARM_ENV`]'s value.
pub(crate) fn prewarm_enabled_of(value: Option<&str>) -> bool {
    !value.is_some_and(value_is_off)
}

/// This process's [`prewarm_enabled_of`].
pub(crate) fn prewarm_enabled() -> bool {
    prewarm_enabled_of(std::env::var(PREWARM_ENV).ok().as_deref())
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

/// Whether `Execute` and `ProgramId` start the server before they run the guest on the CPU prover.
/// Linux needs that, because the worker confines itself there and could start none after
/// (`confine_worker`); a Mac worker is not confined, so this is only the persistent lifecycle's
/// warm start, and a per-job worker does not start a server it would hold until its next job.
pub(crate) fn guest_commands_start_server(lifecycle: Lifecycle) -> bool {
    lifecycle == Lifecycle::Persistent
}

/// Whether the server is ended after a `Prove` or `Benchmark`.
pub(crate) fn retire_after_job(lifecycle: Lifecycle) -> bool {
    lifecycle == Lifecycle::PerJob
}

/// A server being started in the background, and what it gave.
///
/// Generic over what the start returns, so it is tested without a real server.
pub(crate) struct Prewarm<P> {
    running: Option<(JoinHandle<Option<P>>, Instant)>,
}

impl<P: Send + 'static> Prewarm<P> {
    /// Nothing started.
    pub(crate) fn idle() -> Self {
        Self { running: None }
    }

    /// Run `start` on a thread of its own, unless one is already pending. `start` returns what it
    /// built, or `None` when it built nothing (it logs why).
    pub(crate) fn start(&mut self, start: impl FnOnce() -> Option<P> + Send + 'static) {
        if self.running.is_some() {
            return;
        }
        let spawned = std::thread::Builder::new()
            .name("sp1-server-prewarm".to_string())
            .spawn(start);
        match spawned {
            Ok(handle) => self.running = Some((handle, Instant::now())),
            // The first command then starts the server, as without the prewarm.
            Err(e) => tracing::warn!("cannot start the SP1 server prewarm thread: {e}"),
        }
    }

    /// Wait for a pending start and return what it built: `None` when none was started, it built
    /// nothing, or it panicked (logged). Each start is taken once.
    pub(crate) fn take(&mut self) -> Option<P> {
        let (handle, started) = self.running.take()?;
        let waited = Instant::now();
        let built = match handle.join() {
            Ok(built) => built,
            Err(_) => {
                tracing::warn!("the SP1 server prewarm panicked; the server starts now instead");
                None
            }
        };
        tracing::info!(
            "SP1 server prewarm {} ({:.1}s after it started, {:.1}s waited)",
            if built.is_some() {
                "ready"
            } else {
                "gave nothing"
            },
            started.elapsed().as_secs_f64(),
            waited.elapsed().as_secs_f64(),
        );
        built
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
        for v in ["1", "on", "true", "", "yes", "auto"] {
            assert!(prewarm_enabled_of(Some(v)), "{v:?}");
        }
        for v in ["0", "off", "false", "no", " OFF ", "False"] {
            assert!(!prewarm_enabled_of(Some(v)), "{v:?}");
        }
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
    fn a_per_job_worker_starts_its_server_only_for_a_job_and_ends_it_after() {
        assert!(guest_commands_start_server(Lifecycle::Persistent));
        assert!(!guest_commands_start_server(Lifecycle::PerJob));
        assert!(!retire_after_job(Lifecycle::Persistent));
        assert!(retire_after_job(Lifecycle::PerJob));
    }

    #[test]
    fn a_prewarm_is_taken_once_and_waits_for_its_start() {
        let mut p: Prewarm<u32> = Prewarm::idle();
        assert_eq!(p.take(), None, "nothing started");
        p.start(|| {
            std::thread::sleep(Duration::from_millis(200));
            Some(7)
        });
        // A second start while one is pending is ignored.
        p.start(|| Some(8));
        let t = Instant::now();
        assert_eq!(p.take(), Some(7));
        assert!(t.elapsed() >= Duration::from_millis(150), "take waits");
        assert_eq!(p.take(), None, "taken once");
        // After a take, a new start runs.
        p.start(|| Some(9));
        assert_eq!(p.take(), Some(9));
    }

    #[test]
    fn a_prewarm_that_builds_nothing_or_panics_gives_nothing() {
        let mut p: Prewarm<u32> = Prewarm::idle();
        p.start(|| None);
        assert_eq!(p.take(), None);
        p.start(|| panic!("the server start panicked"));
        assert_eq!(p.take(), None);
        assert_eq!(p.take(), None);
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
