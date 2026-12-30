//! One builder run (plan §5.2 step 5, §9, §10.1): the runner binary in a fresh job cgroup, its socket
//! registered with the broker, `W` streamed to a sink (the retention store's writer) in pieces of at
//! most 1 MiB and counted against `maxWitnessBytes`, then the outcome classified (§16).
//!
//! On Windows the runner runs in `Role::BuilderRunner`'s sandbox (`zkminer-witness-winsandbox`: an
//! AppContainer of its own holding only its role's capability (no network), a job object holding its memory cap, one process, a low CPU
//! weight, and the process mitigations) instead of a cgroup with Landlock and seccomp. Its channels
//! are inherited handles named first on its argv (`--handles W,SUMMARY,BROKER,MODULE,CONTEXT,LOG`):
//! pipes for `W`, the summary and the log ([`crate::winio::pipe`]), the job pipe for the broker, and
//! read-only handles to delete-on-close files for the module and the context
//! ([`crate::winio::readonly_temp`]). A runner the miner kills ends with
//! `zkminer_witness_winsandbox::EXIT_KILLED` and is reported as killed by signal
//! [`KILLED_SIGNAL`]; a crash (an NTSTATUS exit code such as `0xC0000005`) as killed by that code:
//! Windows has no signals, and both are deaths, never exit codes of the runner's own.

use std::fs::File;
#[cfg(unix)]
use std::io::Write;
use std::io::{self, Read};
#[cfg(unix)]
use std::os::fd::{AsFd, FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use zkminer_witness::abi::{LOG_CAP_BYTES, W_CHUNK_BYTES};
use zkminer_witness::envelope::Limits;
use zkminer_witness::ipc::{decode_summary_pipe, BuilderSummary, SUMMARY_PIPE_MAX_BYTES};
use zkminer_witness::verdict::{a_sleep_can_explain, builder_verdict, BuilderOutcome, SkipReason};
use zkminer_witness_broker::client::{
    job_socketpair, BrokerClient, JobRegistration, JobStats, RunnerCgroups,
};
use zkminer_witness_broker::egress::sanitize_log;
#[cfg(unix)]
use zkminer_witness_sandbox::{prepare_command, Cgroup, CgroupSpec};

use crate::abort::AbortToken;
use crate::spawner::Spawner;

/// Where `W` goes as it streams (the store's `BundleWriter` in the miner).
pub trait WitnessSink: Send + 'static {
    fn write(&mut self, chunk: &[u8]) -> Result<(), String>;
}

/// An in-memory sink (tests and `simulate`).
#[derive(Default)]
pub struct VecSink(pub Vec<u8>);
impl WitnessSink for VecSink {
    fn write(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.0.extend_from_slice(chunk);
        Ok(())
    }
}

/// Runner threads plus slack (the runner uses three; a fourth is spare).
pub const RUNNER_PIDS_MAX: u32 = 4;
/// Memory beyond the guest's linear-memory clamp for wasmtime, Cranelift and the runner itself.
pub const RUNNER_MEMORY_OVERHEAD: u64 = 768 << 20;
/// How long past the runner's own deadline the miner waits before killing it.
pub const OUTER_DEADLINE_GRACE: Duration = Duration::from_secs(3);
/// The diagnostic log kept by the miner (the runner already caps the guest's share at 64 KiB).
const MINER_LOG_CAP: usize = LOG_CAP_BYTES + 16 * 1024;
/// The runner's CPU weight on Windows (a job object's 1–9 scale, 5 the default): low priority, as
/// the cgroup's `cpu.weight` 20 (of a default 100) is on Linux.
#[cfg(windows)]
pub const RUNNER_CPU_WEIGHT_WINDOWS: u32 = 2;
/// The signal a runner the miner killed is reported as on Windows (`SIGKILL`'s number: the
/// cgroup kill's on Linux).
#[cfg(windows)]
pub const KILLED_SIGNAL: i32 = 9;

pub struct BuilderRun<'a> {
    pub binary: &'a Path,
    pub cgroup_root: &'a Path,
    pub job_key: B256,
    pub module: &'a [u8],
    pub context: &'a [u8],
    /// Effective (clamped) limits.
    pub limits: &'a Limits,
}

/// What a run produced. `w_bytes` were delivered to the sink; they are only valid when `verdict` is
/// `None`.
#[derive(Debug)]
pub struct BuilderRunResult {
    pub outcome: BuilderOutcome,
    pub verdict: Option<SkipReason>,
    pub summary: Option<BuilderSummary>,
    pub stats: Option<JobStats>,
    pub w_bytes: u64,
    /// The miner stopped reading because `W` passed `maxWitnessBytes`.
    pub w_overflow: bool,
    /// The abort token fired and the miner killed the runner's cgroup. The run is then judged the
    /// miner's own failure (`RunnerInternal`, never the caller's), but nothing about the job should
    /// be recorded: check this before `verdict`.
    pub aborted: bool,
    /// The machine slept while it ran, with the builder's time not all spent awake, and the sleep
    /// can account for how it ended (`zkminer_witness::verdict::a_sleep_can_explain`: a fetch the
    /// sleep timed out, a channel it broke, or on Windows a deadline that counted it): `aborted`
    /// too, the host's, retried with nothing recorded.
    pub slept: bool,
    pub log: String,
    pub elapsed: Duration,
    /// The runner cgroup's `memory.peak` (module, compiled code and runner together), when the
    /// kernel reports it.
    pub memory_peak: Option<u64>,
}

#[cfg_attr(windows, derive(Default))]
struct Raw {
    exit: Option<i32>,
    signal: Option<i32>,
    oom_killed: bool,
    memory_peak: Option<u64>,
    wall_clock_hit: bool,
    aborted: bool,
    /// The run's stretch slept, with the builder's time not all spent awake
    /// (`slept::spent_asleep`); what the sleep accounts for is judged with the outcome.
    span_slept: bool,
    /// (Windows) free commit was at the host's low-water mark at some sample while it ran.
    host_memory_short: bool,
    summary_bytes: Vec<u8>,
    log: Vec<u8>,
    w_bytes: u64,
    w_overflow: bool,
    sink_error: Option<String>,
    spawn_error: Option<String>,
    /// The broker's session ended while the runner ran, and the runner was killed with it.
    broker_gone: bool,
}

#[cfg(unix)]
fn pipe() -> io::Result<(File, OwnedFd)> {
    let mut fds = [0; 2];
    // SAFETY: pipe2 fills two fds that we then own.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (File::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// A sealed memfd holding `bytes` (read-only for the runner).
#[cfg(unix)]
pub fn sealed_memfd(name: &str, bytes: &[u8]) -> io::Result<OwnedFd> {
    let cname = std::ffi::CString::new(name).map_err(|_| io::Error::other("NUL in memfd name"))?;
    // SAFETY: plain syscalls on a fd we own.
    let fd =
        unsafe { libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut f = unsafe { File::from_raw_fd(fd) };
    f.write_all(bytes)?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedFd::from(f))
}

fn read_capped(mut r: impl Read, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) | Err(_) => return out,
            Ok(n) => {
                let room = cap.saturating_sub(out.len());
                out.extend_from_slice(&buf[..n.min(room)]);
            }
        }
    }
}

#[cfg(unix)]
static RUN_SEQ: AtomicU64 = AtomicU64::new(0);

/// The runner's argv for `limits`.
pub fn runner_args(limits: &Limits) -> Vec<String> {
    vec![
        "--fuel".into(),
        limits.maxBuilderFuel.to_string(),
        "--memory-bytes".into(),
        limits.maxBuilderMemoryBytes.to_string(),
        "--wall-ms".into(),
        (u64::from(limits.maxBuilderSeconds) * 1000).to_string(),
        "--max-witness-bytes".into(),
        limits.maxWitnessBytes.to_string(),
        "--max-request-bytes".into(),
        limits.maxRequestBytes.to_string(),
        "--max-response-bytes".into(),
        limits.maxResponseBytes.to_string(),
    ]
}

/// The blocking core: spawn, stream, wait, kill on the outer deadline. `broker_fd` is the runner's end
/// of the job socket (already registered with the broker); the runner's cgroup is registered in
/// `runners` while it runs, so the end of the broker's session kills it.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn run_blocking<S: WitnessSink>(
    spawner: &Spawner,
    binary: PathBuf,
    cgroup_root: PathBuf,
    job_key: B256,
    module: OwnedFd,
    context: OwnedFd,
    broker_fd: OwnedFd,
    limits: Limits,
    mut sink: S,
    abort: AbortToken,
    runners: &RunnerCgroups,
) -> (Raw, S) {
    let mut raw = Raw {
        exit: None,
        signal: None,
        oom_killed: false,
        memory_peak: None,
        wall_clock_hit: false,
        aborted: false,
        span_slept: false,
        host_memory_short: false,
        summary_bytes: Vec::new(),
        log: Vec::new(),
        w_bytes: 0,
        w_overflow: false,
        sink_error: None,
        spawn_error: None,
        broker_gone: false,
    };
    let name = format!(
        "builder-{}-{}",
        hex_prefix(job_key),
        RUN_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let cgroup = match Cgroup::create(
        &cgroup_root,
        &CgroupSpec {
            name,
            memory_max: limits
                .maxBuilderMemoryBytes
                .saturating_add(RUNNER_MEMORY_OVERHEAD),
            pids_max: RUNNER_PIDS_MAX,
            cpu_max: None,
            cpu_weight: 20,
        },
    ) {
        Ok(c) => c,
        Err(e) => {
            raw.spawn_error = Some(format!("cgroup: {e}"));
            return (raw, sink);
        }
    };
    let pipes = (|| -> io::Result<_> { Ok((pipe()?, pipe()?, pipe()?)) })();
    let ((mut w_read, w_write), (sum_read, sum_write), (log_read, log_write)) = match pipes {
        Ok(p) => p,
        Err(e) => {
            raw.spawn_error = Some(format!("pipes: {e}"));
            return (raw, sink);
        }
    };
    let args = runner_args(&limits);
    let spawned = spawner.run(move || {
        let mut cmd = Command::new(&binary);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log_write));
        let child = prepare_command(
            &mut cmd,
            &cgroup,
            &[
                (w_write.as_fd(), 3),
                (sum_write.as_fd(), 4),
                (broker_fd.as_fd(), 5),
                (module.as_fd(), 6),
                (context.as_fd(), 7),
            ],
        )
        .map_err(io::Error::other)
        .and_then(|()| cmd.spawn());
        // The child holds its own copies now; ours must close so the readers see EOF.
        drop((w_write, sum_write, broker_fd, module, context, cmd));
        (child, cgroup)
    });
    let (child, cgroup) = match spawned {
        Ok((Ok(c), cg)) => (c, cg),
        Ok((Err(e), cg)) => {
            raw.spawn_error = Some(format!("spawn: {e}"));
            let _ = cg.remove();
            return (raw, sink);
        }
        Err(e) => {
            raw.spawn_error = Some(format!("spawner: {e}"));
            return (raw, sink);
        }
    };
    // The runner is in its cgroup now (spawn returns after the exec), with the job socket: from
    // here until it is reaped, the end of the broker's session kills it (at once, if it ended
    // already: the broker may have queued a socket on the job socket before it went).
    let registered = runners.add(cgroup.path());
    let start = Instant::now();
    let budget = Duration::from_secs(u64::from(limits.maxBuilderSeconds));
    // `Instant` stops in a suspend here, so the deadlines spend no sleep; a suspend can still lose
    // a fetch's answer, which the broker then times out after the wake.
    let stretch = zkminer_prover::slept::Stretch::now();
    let deadline = start + budget + OUTER_DEADLINE_GRACE;
    let summary_t = thread::spawn(move || read_capped(sum_read, SUMMARY_PIPE_MAX_BYTES));
    let log_t = thread::spawn(move || read_capped(log_read, MINER_LOG_CAP));
    let cg_path = cgroup.path().to_path_buf();
    // The waiter kills the cgroup at the outer deadline or when the abort token fires (so the W loop
    // below always ends).
    let waiter = thread::spawn(move || {
        let mut child = child;
        let kill = |child: &mut std::process::Child| {
            let _ = std::fs::write(cg_path.join("cgroup.kill"), "1");
            child.wait().expect("wait for the killed runner")
        };
        loop {
            match child.try_wait() {
                Ok(Some(st)) => return (st, Killed::No),
                Ok(None) if abort.is_aborted() => return (kill(&mut child), Killed::Aborted),
                Ok(None) if Instant::now() >= deadline => {
                    return (kill(&mut child), Killed::Deadline)
                }
                Ok(None) => thread::sleep(Duration::from_millis(20)),
                Err(_) => return (kill(&mut child), Killed::Deadline),
            }
        }
    });
    let mut buf = vec![0u8; W_CHUNK_BYTES];
    loop {
        match w_read.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.w_bytes += n as u64;
                if raw.w_bytes > limits.maxWitnessBytes {
                    raw.w_overflow = true;
                    let _ = cgroup.kill();
                    break;
                }
                if raw.sink_error.is_none() {
                    if let Err(e) = sink.write(&buf[..n]) {
                        raw.sink_error = Some(e);
                        let _ = cgroup.kill();
                        break;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                raw.sink_error = Some(format!("reading W: {e}"));
                let _ = cgroup.kill();
                break;
            }
        }
    }
    drop(w_read);
    let (status, killed) = waiter.join().expect("waiter thread");
    match registered {
        Some(id) => runners.remove(id),
        None => raw.broker_gone = true,
    }
    raw.broker_gone |= runners.closed();
    raw.wall_clock_hit = killed == Killed::Deadline;
    raw.aborted = killed == Killed::Aborted;
    raw.exit = status.code();
    raw.signal = status.signal();
    raw.summary_bytes = summary_t.join().unwrap_or_default();
    raw.log = log_t.join().unwrap_or_default();
    raw.oom_killed = cgroup.oom_killed();
    raw.memory_peak = cgroup.memory_peak();
    raw.span_slept = zkminer_prover::slept::spent_asleep(budget, stretch.awake(), stretch.slept());
    let _ = cgroup.remove();
    (raw, sink)
}

/// The runner's `(exit, signal)` from its Windows exit code (see the module docs): the miner's
/// kill is [`KILLED_SIGNAL`]; an exception or fail-fast code (an NTSTATUS with the error or warning
/// severity bit, `0x80000000` and above) is a death by that code; anything else is an exit code.
#[cfg(windows)]
pub fn windows_exit(code: u32) -> (Option<i32>, Option<i32>) {
    if code == zkminer_witness_winsandbox::EXIT_KILLED {
        (None, Some(KILLED_SIGNAL))
    } else if code >= 0x8000_0000 {
        (None, Some(code as i32))
    } else {
        (Some(code as i32), None)
    }
}

/// The blocking core on Windows (see the module docs): spawn into the runner's sandbox, stream,
/// wait, kill on the outer deadline. `broker` is the runner's end of the job pipe (already
/// registered with the broker); a killer of the runner is registered in `runners` while it runs, so
/// the end of the broker's session kills it.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn run_blocking<S: WitnessSink>(
    binary: PathBuf,
    module: File,
    context: File,
    broker: OwnedHandle,
    limits: Limits,
    mut sink: S,
    abort: AbortToken,
    runners: &RunnerCgroups,
) -> (Raw, S) {
    use std::sync::Arc;
    use zkminer_witness_winsandbox as ws;

    use crate::winio::{pipe, StopReads};

    let mut raw = Raw::default();
    // Every read below ends once the runner is gone, whoever else holds a write end.
    let stop = match StopReads::new() {
        Ok(s) => s,
        Err(e) => {
            raw.spawn_error = Some(format!("pipes: {e}"));
            return (raw, sink);
        }
    };
    let pipes = (|| -> io::Result<_> {
        Ok((
            pipe(&stop, W_CHUNK_BYTES as u32)?,
            pipe(&stop, 4096)?,
            pipe(&stop, 64 << 10)?,
        ))
    })();
    let ((mut w_read, w_write), (sum_read, sum_write), (log_read, log_write)) = match pipes {
        Ok(p) => p,
        Err(e) => {
            raw.spawn_error = Some(format!("pipes: {e}"));
            return (raw, sink);
        }
    };
    if let Err(e) = crate::winio::granted(&binary, ws::Role::BuilderRunner) {
        raw.spawn_error = Some(format!("granting the runner binary to its sandbox: {e}"));
        return (raw, sink);
    }
    // Its AppContainer reads this user's registry environment: never beside a copy of the key it
    // could read there (a `setx` copy), as no Low worker is.
    if let Err(why) = zkminer_prover::windows_sandbox::secrets_closed_to_sandboxes() {
        raw.spawn_error = Some(format!(
            "the builder runner is not started: something the witness sandboxes could read is open to them: {why}"
        ));
        return (raw, sink);
    }
    let args = runner_args(&limits);
    let sandbox_limits = ws::Limits {
        memory_bytes: Some(
            limits
                .maxBuilderMemoryBytes
                .saturating_add(RUNNER_MEMORY_OVERHEAD),
        ),
        active_processes: 1,
        cpu_weight: Some(RUNNER_CPU_WEIGHT_WINDOWS),
    };
    // The order of `--handles`: W, SUMMARY, BROKER, MODULE, CONTEXT, LOG. The log is the runner's
    // standard error too (a panic message goes there).
    let spawned = ws::spawn_with_stderr(
        &binary,
        ws::Role::BuilderRunner,
        sandbox_limits,
        &[
            w_write.as_raw_handle(),
            sum_write.as_raw_handle(),
            broker.as_raw_handle(),
            module.as_raw_handle(),
            context.as_raw_handle(),
            log_write.as_raw_handle(),
        ],
        Some(log_write.as_raw_handle()),
        |h| {
            let handles = h
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let mut a: Vec<std::ffi::OsString> = vec!["--handles".into(), handles.into()];
            a.extend(args.into_iter().map(Into::into));
            a
        },
    );
    // The child holds its own copies now; ours must close so the readers see the end (and so the
    // input files go when the runner does).
    drop((w_write, sum_write, broker, module, context, log_write));
    let child = match spawned {
        Ok(c) => Arc::new(c),
        Err(e) => {
            raw.spawn_error = Some(format!("spawn: {e}"));
            return (raw, sink);
        }
    };
    // From here until it is reaped, the end of the broker's session kills it (at once, if it
    // ended already).
    let registered = runners.add_killer({
        let child = child.clone();
        move || {
            let _ = child.kill();
        }
    });
    // The builder's time is the time the machine is awake: `Instant` counts a sleep here, and a
    // deadline on it fired at the wake, judged the builder's own wall clock (final, and the
    // caller's) for the machine's sleep.
    let budget = Duration::from_secs(u64::from(limits.maxBuilderSeconds));
    let stretch = zkminer_prover::slept::Stretch::now();
    let outer = budget + OUTER_DEADLINE_GRACE;
    // The host's free commit while it runs, read as the prove path reads it: a builder whose memory
    // gave out while the host had none to give is not judged on its own cap.
    let low_water = zkminer_prover::memory::LowWater::start(None);
    let summary_t = thread::spawn(move || read_capped(sum_read, SUMMARY_PIPE_MAX_BYTES));
    let log_t = thread::spawn(move || read_capped(log_read, MINER_LOG_CAP));
    // The waiter kills the runner at the outer deadline or when the abort token fires (so the W
    // loop below always ends), then ends every read still pending.
    let waiter = thread::spawn({
        let (child, stop) = (child.clone(), stop.clone());
        move || {
            let kill = |child: &ws::SandboxedChild| {
                let _ = child.kill();
                child.wait().unwrap_or(ws::EXIT_KILLED)
            };
            let r = loop {
                match child.wait_timeout(Duration::from_millis(20)) {
                    Ok(Some(code)) => break (code, Killed::No),
                    Ok(None) if abort.is_aborted() => break (kill(&child), Killed::Aborted),
                    Ok(None) if stretch.awake() >= outer => break (kill(&child), Killed::Deadline),
                    Ok(None) => {}
                    Err(_) => break (kill(&child), Killed::Deadline),
                }
            };
            stop.stop();
            r
        }
    });
    let mut buf = vec![0u8; W_CHUNK_BYTES];
    loop {
        match w_read.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.w_bytes += n as u64;
                if raw.w_bytes > limits.maxWitnessBytes {
                    raw.w_overflow = true;
                    let _ = child.kill();
                    break;
                }
                if raw.sink_error.is_none() {
                    if let Err(e) = sink.write(&buf[..n]) {
                        raw.sink_error = Some(e);
                        let _ = child.kill();
                        break;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                raw.sink_error = Some(format!("reading W: {e}"));
                let _ = child.kill();
                break;
            }
        }
    }
    drop(w_read);
    let (code, killed) = waiter.join().expect("waiter thread");
    match registered {
        Some(id) => runners.remove(id),
        None => raw.broker_gone = true,
    }
    raw.broker_gone |= runners.closed();
    raw.wall_clock_hit = killed == Killed::Deadline;
    raw.aborted = killed == Killed::Aborted;
    (raw.exit, raw.signal) = windows_exit(code);
    // The runner's own deadline is kept on its `Instant`, which counts a sleep, as do the broker's
    // fetch bounds: a run that slept with the builder's time not all spent awake may have ended for
    // the sleep (judged with the outcome).
    raw.span_slept = zkminer_prover::slept::spent_asleep(budget, stretch.awake(), stretch.slept());
    raw.summary_bytes = summary_t.join().unwrap_or_default();
    raw.log = log_t.join().unwrap_or_default();
    // The job's cap refuses a commit rather than killing (an allocation fails, and the runner then
    // dies or reports `MEMORY`): a hit counts as the cgroup's OOM kill unless the run succeeded
    // anyway (W is then whole: nothing was lost to the refusal). A runner the sandbox's watch ended
    // is a hit too: for what it held in sections and kernel pool, which the job's cap does not
    // count, or for the kernel memory its threads and handles hold past its role's bounds.
    if let Some(why) = child.ended_by_watch() {
        tracing::warn!("the builder runner was ended by the miner: {why}");
    }
    raw.oom_killed = child.memory_limit_hit() && raw.exit != Some(zkminer_witness::ipc::exit::OK);
    raw.memory_peak = Some(child.peak_memory()).filter(|&p| p > 0);
    low_water.sample();
    // The prove path's rule, by the miner's own reading: free commit at the low-water mark, and a
    // fall of free commit while it ran or a Windows out-of-memory status (a host that merely sits
    // low ran out because of nothing the run did). A growth the runner says the system refused
    // (`HOST_MEMORY`) needs the low reading only: that refusal is what the fall would show.
    let (start, lowest) = (low_water.started_at(), low_water.lowest());
    raw.host_memory_short = if raw.exit == Some(zkminer_witness::ipc::exit::HOST_MEMORY) {
        lowest.is_some_and(|l| l <= zkminer_prover::memory::HOST_SHORT_LOW_WATER_BYTES)
    } else {
        zkminer_prover::memory::windows_failure_is_host_shortage(
            raw.signal.or(raw.exit),
            start,
            lowest,
        )
    };
    (raw, sink)
}

/// What the miner tells an operator whose builder runner is not the one it came with.
const RUNNER_INSTALL: &str = "Install the zkminer-witness-builder that came with this zkminer \
     (beside it, or where [witness] builder_binary points) and restart the miner";

/// Why a runner that answered `build` is not this miner's: its runner protocol or version differs.
pub fn runner_build_mismatch(
    binary: &Path,
    build: &zkminer_witness::ipc::RunnerBuild,
) -> Option<String> {
    use zkminer_witness::ipc::RUNNER_PROTOCOL_VERSION;
    let ours = env!("CARGO_PKG_VERSION");
    (build.protocol != RUNNER_PROTOCOL_VERSION || build.version != ours).then(|| {
        format!(
            "the builder runner {} is not from this miner's build (runner protocol {}, version {}; \
             the miner's {RUNNER_PROTOCOL_VERSION}, {ours}): it would end runs with exit codes \
             this miner reads by other rules, and requesters would be judged by them. \
             {RUNNER_INSTALL}",
            binary.display(),
            build.protocol,
            build.version
        )
    })
}

/// Asks the builder runner `binary` its build (`zkminer_witness::ipc::RUNNER_BUILD_ARG`, outside the
/// sandbox: it reads nothing and runs no builder) and requires this miner's runner protocol and
/// version ([`runner_build_mismatch`]). One from before the handshake answers none. Called before
/// serving starts and in every self-test round (a binary replaced in place).
pub fn check_runner_build(
    binary: &Path,
    timeout: Duration,
) -> Result<zkminer_witness::ipc::RunnerBuild, String> {
    use zkminer_prover_protocol::proc::{output_with_timeout_capturing_stdout, Outcome};
    let shown = binary.display();
    let mut cmd = std::process::Command::new(binary);
    cmd.arg(zkminer_witness::ipc::RUNNER_BUILD_ARG);
    let (outcome, stdout) = output_with_timeout_capturing_stdout(&mut cmd, timeout, 16 << 10);
    let first = |t: &str| {
        t.lines()
            .next()
            .unwrap_or("")
            .chars()
            .take(200)
            .collect::<String>()
    };
    match outcome {
        Outcome::Ran { success: true, .. } => {}
        Outcome::Ran {
            success: false,
            stderr,
            ..
        } => {
            return Err(format!(
                "the builder runner {shown} did not answer its build handshake ({}): it is not \
                 from this miner's build, or cannot run here. {RUNNER_INSTALL}",
                first(&stderr)
            ))
        }
        Outcome::TimedOut { .. } => {
            return Err(format!(
                "the builder runner {shown} did not answer its build handshake within {} s",
                timeout.as_secs()
            ))
        }
        // Its answer did not all arrive before the deadline: no answer, never a short one.
        Outcome::Incomplete { .. } => {
            return Err(format!(
                "the builder runner {shown}'s build handshake answer was cut short at {} s",
                timeout.as_secs()
            ))
        }
        Outcome::SpawnFailed { err, .. } => {
            return Err(format!(
                "the builder runner {shown} could not be started: {err}"
            ))
        }
        Outcome::Unsettled { err: e, .. } => {
            return Err(format!("the builder runner {shown}'s build handshake: {e}"))
        }
    }
    let build = zkminer_witness::ipc::parse_runner_build(&stdout).ok_or_else(|| {
        format!(
            "the builder runner {shown} answered its build handshake with no runner build \
             ({:?}): it is not from this miner's build. {RUNNER_INSTALL}",
            first(&stdout)
        )
    })?;
    match runner_build_mismatch(binary, &build) {
        Some(why) => Err(why),
        None => Ok(build),
    }
}

/// Why the waiter killed the runner, if it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Killed {
    No,
    Deadline,
    Aborted,
}

#[cfg(unix)]
fn hex_prefix(b: B256) -> String {
    b.0[..6].iter().map(|x| format!("{x:02x}")).collect()
}

/// Runs one builder end to end: registers the job with the broker, runs the sandboxed runner,
/// ends the job, classifies. Returns the sink so the caller can finish the bundle on success.
pub async fn run_builder<S: WitnessSink>(
    spawner: &Spawner,
    broker: &BrokerClient,
    run: &BuilderRun<'_>,
    registration: JobRegistration,
    sink: S,
) -> anyhow::Result<(BuilderRunResult, S)> {
    run_builder_abortable(spawner, broker, run, registration, sink, &AbortToken::new()).await
}

/// [`run_builder`], killing the runner's cgroup as soon as `abort` fires (it is polled with the
/// runner's status, every 20 ms); the result then says `aborted`.
pub async fn run_builder_abortable<S: WitnessSink>(
    spawner: &Spawner,
    broker: &BrokerClient,
    run: &BuilderRun<'_>,
    registration: JobRegistration,
    sink: S,
    abort: &AbortToken,
) -> anyhow::Result<(BuilderRunResult, S)> {
    let started = Instant::now();
    // Everything that can fail before the registration: once registered, the job is ended below
    // whatever happens (a job left registered keeps its sources in the broker for its life).
    #[cfg(unix)]
    let module = sealed_memfd("builder-module", run.module)?;
    #[cfg(unix)]
    let context = sealed_memfd("builder-context", run.context)?;
    // Windows: read-only handles to delete-on-close files (the runner reads them with `seek_read`).
    #[cfg(windows)]
    let module = crate::winio::readonly_temp("builder-module", run.module)?;
    #[cfg(windows)]
    let context = crate::winio::readonly_temp("builder-context", run.context)?;
    let (runner_end, broker_end) = job_socketpair()?;
    if let Err(e) = broker.register_job(registration, broker_end).await {
        // A call that timed out may still be registered by a slow broker: ended (an unknown job is
        // refused harmlessly).
        let _ = broker.end_job(run.job_key).await;
        return Err(anyhow::anyhow!("register_job: {e}"));
    }
    let spawner = spawner.clone();
    // Absolute: the sandbox launcher starts the runner in `/`.
    let binary = std::path::absolute(run.binary).unwrap_or_else(|_| run.binary.to_path_buf());
    let (binary, root, key, limits, abort, runners) = (
        binary,
        run.cgroup_root.to_path_buf(),
        run.job_key,
        run.limits.clone(),
        abort.clone(),
        broker.runners().clone(),
    );
    #[cfg(unix)]
    let joined = tokio::task::spawn_blocking(move || {
        run_blocking(
            &spawner,
            binary,
            root,
            key,
            module,
            context,
            OwnedFd::from(runner_end),
            limits,
            sink,
            abort,
            &runners,
        )
    })
    .await;
    // Windows: no cgroup (the runner gets a job object of its own) and no spawner thread (the job,
    // not the spawning thread, ties the runner's life to the miner).
    #[cfg(windows)]
    let joined = tokio::task::spawn_blocking(move || {
        let _ = (spawner, root, key);
        run_blocking(
            binary, module, context, runner_end, limits, sink, abort, &runners,
        )
    })
    .await;
    let (raw, sink) = match joined {
        Ok(r) => r,
        Err(e) => {
            let _ = broker.end_job(run.job_key).await;
            return Err(anyhow::anyhow!("builder run thread: {e}"));
        }
    };
    let stats = broker.end_job(run.job_key).await.ok();
    let (module_started, summary) = decode_summary_pipe(&raw.summary_bytes);
    // An abort kill is the miner's doing, never the module's; so is a kill with the broker.
    let miner_side_failure = raw.sink_error.is_some()
        || raw.spawn_error.is_some()
        || stats.is_none()
        || raw.aborted
        || raw.broker_gone;
    let mut outcome = BuilderOutcome {
        exit: raw.exit,
        oom_killed: raw.oom_killed,
        wall_clock_hit: raw.wall_clock_hit,
        operator_failure: stats.is_some_and(|s| s.operator_failure),
        source_lagging: stats.is_some_and(|s| s.lagging_unconfirmed),
        fetch_in_flight_at_end: stats.is_some_and(|s| s.fetch_in_flight_at_end),
        in_flight_operator_wait: stats.is_some_and(|s| s.in_flight_operator_wait),
        module_started,
        signal: raw.signal,
        miner_side_failure,
        host_memory_short: raw.host_memory_short,
    };
    // A sleep of the machine while it ran, with the builder's time not all spent awake, that can
    // account for how it ended: a fetch the sleep timed out (the broker's bounds count a sleep on
    // Windows, and an answer a suspend lost comes back late anywhere, the builder then giving up
    // or trapping), or on Windows a deadline that counted it. The host's: nothing recorded, tried
    // again. Judged as the builder's, it was final for 8 days and held against the caller.
    let slept = raw.span_slept && !raw.w_overflow && a_sleep_can_explain(&outcome, cfg!(windows));
    outcome.miner_side_failure |= slept;
    let verdict = if raw.w_overflow {
        Some(SkipReason::BuilderWitnessTooLarge)
    } else {
        builder_verdict(&outcome)
    };
    let mut log = sanitize_log(&raw.log, MINER_LOG_CAP * 2);
    for e in [raw.spawn_error.as_deref(), raw.sink_error.as_deref()]
        .into_iter()
        .flatten()
    {
        log.push_str("\n[miner] ");
        log.push_str(e);
    }
    Ok((
        BuilderRunResult {
            outcome,
            verdict,
            summary,
            stats,
            w_bytes: raw.w_bytes,
            w_overflow: raw.w_overflow,
            aborted: raw.aborted || slept,
            slept,
            log,
            elapsed: started.elapsed(),
            memory_peak: raw.memory_peak,
        },
        sink,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A runner is this miner's only with its runner protocol and its version: either differing
    /// names both, and the install text.
    #[test]
    fn a_runner_of_another_build_is_refused_by_name() {
        use zkminer_witness::ipc::{RunnerBuild, RUNNER_PROTOCOL_VERSION};
        let bin = Path::new("zkminer-witness-builder");
        let ours = RunnerBuild {
            protocol: RUNNER_PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION").into(),
        };
        assert_eq!(runner_build_mismatch(bin, &ours), None);
        for other in [
            RunnerBuild {
                protocol: RUNNER_PROTOCOL_VERSION + 1,
                ..ours.clone()
            },
            RunnerBuild {
                version: "0.0.1-other".into(),
                ..ours.clone()
            },
        ] {
            let why = runner_build_mismatch(bin, &other).expect("refused");
            assert!(
                why.contains(&other.version) && why.contains("Install the zkminer-witness-builder"),
                "{why}"
            );
        }
    }

    /// Both platforms' runs report whether they slept with the builder's time not all spent awake,
    /// the outcome decides what the sleep accounts for (fetches anywhere, the clock on Windows), and
    /// a Windows run reads the host's commit while it lasts.
    #[test]
    fn a_run_reads_its_sleep_and_the_hosts_commit() {
        let src = include_str!("builder_run.rs");
        // The code, not these tests (which name what they look for).
        let src = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        let set = "raw.span_slept = zkminer_prover::slept::spent_asleep(budget, stretch.awake(), stretch.slept());";
        assert_eq!(src.matches(set).count(), 2);
        assert!(src.contains("a_sleep_can_explain(&outcome, cfg!(windows))"));
        assert!(src.contains("zkminer_prover::memory::windows_failure_is_host_shortage("));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use zkminer_witness::ipc::exit;

    fn outcome(code: u32, module_started: bool) -> BuilderOutcome {
        let (exit, signal) = windows_exit(code);
        BuilderOutcome {
            exit,
            signal,
            module_started,
            ..Default::default()
        }
    }

    /// A Windows exit code is classified as on Linux: the runner's own codes as exit codes, the
    /// miner's kill and a crash as deaths, never as success.
    #[test]
    fn windows_exit_codes_classify_like_linux_statuses() {
        assert_eq!(windows_exit(0), (Some(exit::OK), None));
        assert_eq!(builder_verdict(&outcome(0, true)), None);
        assert_eq!(
            builder_verdict(&outcome(exit::FUEL as u32, true)),
            Some(SkipReason::BuilderFuelExhausted)
        );
        assert_eq!(
            builder_verdict(&outcome(exit::INTERNAL as u32, false)),
            Some(SkipReason::RunnerInternal)
        );
        // An uncaught panic (101) once the module started: a trap, as on Linux.
        assert_eq!(
            builder_verdict(&outcome(101, true)),
            Some(SkipReason::BuilderTrap)
        );
        // The miner's kill.
        assert_eq!(
            windows_exit(zkminer_witness_winsandbox::EXIT_KILLED),
            (None, Some(KILLED_SIGNAL))
        );
        // Crashes: an access violation, a fail-fast (Rust's abort), a stack overflow, a failed DLL
        // initialisation (the runner never started).
        for code in [
            0xC000_0005u32,
            0xC000_0409,
            0xC000_00FD,
            0xC000_0142,
            0x8000_0003,
        ] {
            assert_eq!(windows_exit(code), (None, Some(code as i32)));
            assert_eq!(
                builder_verdict(&outcome(code, true)),
                Some(SkipReason::BuilderCrashed),
                "{code:#x}"
            );
            assert_eq!(
                builder_verdict(&outcome(code, false)),
                Some(SkipReason::RunnerCrashed),
                "{code:#x}"
            );
        }
    }
}
