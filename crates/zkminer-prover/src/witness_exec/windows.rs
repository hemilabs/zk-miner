//! The Windows launcher of the sandboxed witness execute (see the parent module's docs).

use std::ffi::OsString;
use std::io::Write;
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use zkminer_prover_protocol::{
    write_message, Sp1WitnessExecuteRequest, Sp1WitnessExecuteResponse, WitnessExecuteBuild,
    WitnessExecuteFailure, WitnessExecuteRequest, WitnessExecuteResponse, WITNESS_EXECUTE_ARG,
    WITNESS_EXECUTE_BUILD_ARG, WITNESS_EXECUTE_HANDLES_ARG,
};
use zkminer_witness_winsandbox::{self as ws, pipe};

use super::{
    parse_build, parse_response, parse_sp1_response, read_capped, read_tail, with_launcher_peak,
    WitnessExecError, LOG_TAIL_BYTES, MAX_RESPONSE_BYTES,
};

/// The signal a kill by the miner reads as: `SIGKILL`, what `cgroup.kill` delivers on Linux.
pub const KILLED_SIGNAL: i32 = 9;

/// The pipes' buffer size hint.
const PIPE_BUFFER_BYTES: u32 = 64 << 10;

/// How long a pending wait sleeps at most between looks at `cancel` and the deadline.
const POLL_MAX: Duration = Duration::from_millis(25);

/// The execute worker's job-object limits (the Windows counterpart of `CgroupSpec`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecSpec {
    /// For logs (the cgroup name on Linux).
    pub name: String,
    /// The job's committed-memory cap (`memory.max` on Linux). Committed, not resident: Windows
    /// charges an allocation when it is made, so the cap refuses it rather than killing later.
    /// The job object counts private commit only; what the worker commits in pagefile-backed
    /// sections (SP1's trace chunks are such) counts against the cap too, measured by the
    /// sandbox's watch, which ends the job once both together are past it.
    pub memory_max: u64,
    /// The job's CPU weight on the job object's 1–9 scale (5 is a normal process's share).
    pub cpu_weight: u32,
}

/// Runs one sandboxed witness execute and returns its response.
///
/// - `binary`: the risc0 CPU worker (`zkminer-prove-risc0-cpu`), run with [`WITNESS_EXECUTE_ARG`]
///   inside `Role::ExecuteWorker`'s sandbox; the program file (only: it links the C runtime
///   statically) is granted read and execute to that AppContainer once per process. (The SP1
///   worker: [`run_sp1_witness_execute`].)
/// - `req`: written to the worker's request pipe as one frame.
/// - `w`: `W`, a read-only file handle (the store's sealed `w.bin`, or a read-only temp file);
///   the worker refuses one it could write. It must stay open until this returns.
/// - `timeout`: wall clock from the spawn; past it the job is killed.
/// - `cancel`: polled; once set the job is killed and this returns `Signaled` with signal
///   [`KILLED_SIGNAL`] (the caller then reports its own reason).
///
/// Returns once the worker is gone.
pub fn run_witness_execute(
    binary: &Path,
    spec: ExecSpec,
    req: &WitnessExecuteRequest,
    w: BorrowedHandle<'_>,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<WitnessExecuteResponse, WitnessExecError> {
    let mut frame = Vec::new();
    write_message(&mut frame, req).map_err(|e| WitnessExecError::Request(e.to_string()))?;
    let finished = run_in(binary, &spec, Some(frame), Some(w), timeout, cancel)?;
    finished.outcome(&spec, timeout, |stdout, overflowed| {
        parse_response(req, stdout, overflowed)
    })
}

/// [`run_witness_execute`] for an SP1 job: the SP1 worker (`zkminer-prove-sp1`) as `binary`, in the
/// same sandbox (`Role::ExecuteWorker`), with the SP1 frames and the job memory cap configured for
/// it in `spec`. The SP1 worker must import no DLL from its own directory, as the risc0 CPU worker
/// must (the spawn refuses it otherwise): the release builds it with the C runtime linked in.
pub fn run_sp1_witness_execute(
    binary: &Path,
    spec: ExecSpec,
    req: &Sp1WitnessExecuteRequest,
    w: BorrowedHandle<'_>,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<Sp1WitnessExecuteResponse, WitnessExecError> {
    let mut frame = Vec::new();
    write_message(&mut frame, req).map_err(|e| WitnessExecError::Request(e.to_string()))?;
    let finished = run_in(binary, &spec, Some(frame), Some(w), timeout, cancel)?;
    // The job's peak commit: what the cap limits, and no figure the worker reports of itself.
    let peak = finished.peak_memory;
    finished
        .outcome(&spec, timeout, parse_sp1_response)
        .map(|r| with_launcher_peak(r, Some(peak).filter(|&p| p > 0)))
}

/// Asks the execute worker `binary` which build it is (see the Linux function's docs): run in the
/// same sandbox with [`WITNESS_EXECUTE_BUILD_ARG`], it answers one [`WitnessExecuteBuild`] frame and
/// exits, reading no request and running no guest.
pub fn witness_execute_build(
    binary: &Path,
    spec: ExecSpec,
    timeout: Duration,
) -> Result<WitnessExecuteBuild, WitnessExecError> {
    let never = AtomicBool::new(false);
    let finished = run_in(binary, &spec, None, None, timeout, &never)?;
    finished.outcome(&spec, timeout, parse_build)
}

/// What one run of the worker left behind.
struct Finished {
    code: u32,
    timed_out: bool,
    cancelled: bool,
    memory_limit_hit: bool,
    /// The job's peak commit (`PeakJobMemoryUsed`), in bytes.
    peak_memory: u64,
    stdout: Vec<u8>,
    stdout_overflowed: bool,
    log_tail: String,
}

impl Finished {
    /// The run judged as on Linux: the timeout first, then the memory cap, then the exit.
    fn outcome<T>(
        self,
        spec: &ExecSpec,
        timeout: Duration,
        parse: impl FnOnce(&[u8], bool) -> Result<T, String>,
    ) -> Result<T, WitnessExecError> {
        let log_tail = self.log_tail;
        if self.timed_out {
            return Err(WitnessExecError::Timeout {
                after: timeout,
                log_tail,
            });
        }
        if self.cancelled {
            return Err(WitnessExecError::Signaled {
                signal: KILLED_SIGNAL,
                log_tail,
            });
        }
        // The cap refuses a commit rather than killing: a hit counts unless the worker succeeded
        // anyway (its response is then whole).
        if self.memory_limit_hit && self.code != 0 {
            return Err(WitnessExecError::OomKilled {
                memory_max: spec.memory_max,
                log_tail,
            });
        }
        match exit_kind(self.code) {
            Exit::Code(0) => parse(&self.stdout, self.stdout_overflowed)
                .map_err(|reason| WitnessExecError::MalformedOutput { reason, log_tail }),
            Exit::Code(code) => Err(WitnessExecError::Exit {
                code,
                failure: WitnessExecuteFailure::from_code(code),
                log_tail,
            }),
            Exit::Signal(signal) => Err(WitnessExecError::Signaled { signal, log_tail }),
        }
    }
}

/// A Windows exit code, read as Linux reads a wait status.
#[derive(Debug, PartialEq, Eq)]
enum Exit {
    Code(i32),
    Signal(i32),
}

/// The miner's kill ([`ws::EXIT_KILLED`]) is [`KILLED_SIGNAL`]; an exception or fail-fast code (an
/// NTSTATUS with the error or warning severity bit, `0x80000000` and above) is a death by that
/// code; anything else is an exit code (as the builder runner's are read).
fn exit_kind(code: u32) -> Exit {
    if code == ws::EXIT_KILLED {
        Exit::Signal(KILLED_SIGNAL)
    } else if code >= 0x8000_0000 {
        Exit::Signal(code as i32)
    } else {
        Exit::Code(code as i32)
    }
}

/// Spawns the worker in its sandbox with `frame` (an execute; `None`: the build handshake) and `w`,
/// waits for it (killing it at `timeout` or once `cancel` is set) and drains its response and log.
fn run_in(
    binary: &Path,
    spec: &ExecSpec,
    frame: Option<Vec<u8>>,
    w: Option<BorrowedHandle<'_>>,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<Finished, WitnessExecError> {
    ws::grant_program_once(binary, ws::Role::ExecuteWorker)?;
    // An AppContainer reads this user's registry environment: never beside a copy of the key it
    // could read there (a `setx` copy), as no Low worker is.
    crate::windows_sandbox::secrets_closed_to_sandboxes()
        .map_err(|why| WitnessExecError::Spawn(std::io::Error::other(why)))?;
    let pipes_err = |e: std::io::Error| {
        WitnessExecError::Sandbox(ws::SandboxError::Os {
            what: "the execute worker's pipes",
            source: e,
        })
    };
    // Every read and write below ends once the worker is gone, whoever else holds an end.
    let stop = pipe::StopReads::new().map_err(pipes_err)?;
    let (mut resp_read, resp_write) = pipe::pipe(&stop, PIPE_BUFFER_BYTES).map_err(pipes_err)?;
    let (mut log_read, log_write) = pipe::pipe(&stop, PIPE_BUFFER_BYTES).map_err(pipes_err)?;
    let request = match frame {
        Some(frame) => Some((
            pipe::pipe_out(&stop, PIPE_BUFFER_BYTES).map_err(pipes_err)?,
            frame,
        )),
        None => None,
    };
    let build = request.is_none();
    // The order of `--handles`: REQUEST, RESPONSE, W (the build handshake: RESPONSE).
    let mut inherit = Vec::with_capacity(3);
    if let Some(((_, req_read), _)) = &request {
        inherit.push(req_read.as_raw_handle());
    }
    inherit.push(resp_write.as_raw_handle());
    if let Some(w) = w {
        inherit.push(w.as_raw_handle());
    }
    let limits = ws::Limits {
        memory_bytes: Some(spec.memory_max),
        active_processes: 1,
        cpu_weight: Some(spec.cpu_weight.clamp(1, 9)),
    };
    let spawned = ws::spawn_with_stderr(
        binary,
        ws::Role::ExecuteWorker,
        limits,
        &inherit,
        Some(log_write.as_raw_handle()),
        |h| {
            let list = h
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let mut a: Vec<OsString> = vec![WITNESS_EXECUTE_ARG.into()];
            if build {
                a.push(WITNESS_EXECUTE_BUILD_ARG.into());
            }
            a.push(WITNESS_EXECUTE_HANDLES_ARG.into());
            a.push(list.into());
            a
        },
    );
    // The worker holds its own copies now; ours must close so the readers see the end.
    drop((resp_write, log_write));
    let writer = request.map(|((req_write, req_read), frame)| {
        drop(req_read);
        (req_write, frame)
    });
    let child = spawned?;
    let started = Instant::now();
    tracing::debug!("witness execute {}: worker pid {}", spec.name, child.pid());

    // A worker that dies early makes the write fail (the pipe breaks, or the stop ends it): its
    // exit says why.
    let writer = writer.map(|(mut req_write, frame)| {
        std::thread::spawn(move || {
            let _ = req_write.write_all(&frame);
        })
    });
    let reader = std::thread::spawn(move || read_capped(&mut resp_read, MAX_RESPONSE_BYTES));
    let logger = std::thread::spawn(move || read_tail(&mut log_read, LOG_TAIL_BYTES));

    // The guest's time is the time the machine is awake: `Instant` counts a sleep here, and a
    // deadline on it fired at the wake, the job then judged the guest's (an SP1 execute's timeout
    // is a guest failure) for the machine's sleep.
    let awake = crate::slept::AwakeMark::now();
    let (mut timed_out, mut cancelled) = (false, false);
    let mut poll = Duration::from_millis(1);
    let kill_and_reap = |child: &ws::SandboxedChild| -> Result<u32, WitnessExecError> {
        if let Err(e) = child.kill() {
            tracing::warn!("witness execute: killing its job: {e}");
        }
        child.wait().map_err(WitnessExecError::Wait)
    };
    let code = loop {
        match child.wait_timeout(poll.min(timeout.saturating_sub(awake.elapsed()))) {
            Ok(Some(code)) => break Ok(code),
            Ok(None) => {}
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait_timeout(Duration::from_secs(10));
                break Err(WitnessExecError::Wait(e));
            }
        }
        if cancel.load(Ordering::SeqCst) {
            cancelled = true;
            break kill_and_reap(&child);
        }
        if awake.elapsed() >= timeout {
            timed_out = true;
            break kill_and_reap(&child);
        }
        poll = (poll * 2).min(POLL_MAX);
    };
    let peak_memory = child.peak_memory();
    tracing::debug!(
        "witness execute {}: {code:?} after {:.2}s, job peak commit {peak_memory} bytes, and up to {} \
         bytes in sections",
        spec.name,
        started.elapsed().as_secs_f64(),
        child.peak_shared_memory(),
    );
    // Ended by the sandbox's own measure of it (sections and kernel pool, which the job's cap does
    // not count; threads and handles past its role's bounds): judged below as the cap's hit is.
    if let Some(why) = child.ended_by_watch() {
        tracing::warn!("witness execute {}: ended by the miner: {why}", spec.name);
    }
    // The worker is gone: everything it wrote is in the pipes. End the reads once they are drained,
    // and a write it never read.
    stop.stop();
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    let (stdout, stdout_overflowed) = reader.join().unwrap_or_default();
    let log_tail = logger.join().unwrap_or_default();
    let memory_limit_hit = child.memory_limit_hit();
    Ok(Finished {
        code: code?,
        timed_out,
        cancelled,
        memory_limit_hit,
        peak_memory,
        stdout,
        stdout_overflowed,
        log_tail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_read_as_linux_wait_statuses() {
        assert_eq!(exit_kind(0), Exit::Code(0));
        assert_eq!(
            exit_kind(WitnessExecuteFailure::CycleLimit.code() as u32),
            Exit::Code(85)
        );
        assert_eq!(exit_kind(101), Exit::Code(101));
        assert_eq!(exit_kind(ws::EXIT_KILLED), Exit::Signal(KILLED_SIGNAL));
        for code in [0xC000_0005u32, 0xC000_0409, 0xC000_00FD, 0x8000_0003] {
            assert_eq!(exit_kind(code), Exit::Signal(code as i32), "{code:#x}");
        }
    }

    fn finished(code: u32) -> Finished {
        Finished {
            code,
            timed_out: false,
            cancelled: false,
            memory_limit_hit: false,
            peak_memory: 0,
            stdout: Vec::new(),
            stdout_overflowed: false,
            log_tail: "tail".into(),
        }
    }

    #[test]
    fn a_run_is_judged_timeout_first_then_memory_then_exit() {
        let spec = ExecSpec {
            name: "t".into(),
            memory_max: 1 << 30,
            cpu_weight: 2,
        };
        let t = Duration::from_secs(1);
        let ok = |_: &[u8], _: bool| Ok::<(), String>(());
        let mut f = finished(ws::EXIT_KILLED);
        f.timed_out = true;
        f.memory_limit_hit = true;
        assert!(matches!(
            f.outcome(&spec, t, ok),
            Err(WitnessExecError::Timeout { .. })
        ));
        let mut f = finished(ws::EXIT_KILLED);
        f.cancelled = true;
        assert!(matches!(
            f.outcome(&spec, t, ok),
            Err(WitnessExecError::Signaled {
                signal: KILLED_SIGNAL,
                ..
            })
        ));
        let mut f = finished(0xC000_0409);
        f.memory_limit_hit = true;
        let e = f.outcome(&spec, t, ok).unwrap_err();
        assert!(
            matches!(e, WitnessExecError::OomKilled { memory_max, .. } if memory_max == 1 << 30)
        );
        assert_eq!(e.log_tail(), Some("tail"));
        // A worker that hit the cap and still answered: its answer stands.
        let mut f = finished(0);
        f.memory_limit_hit = true;
        assert!(f.outcome(&spec, t, ok).is_ok());
        assert!(matches!(
            finished(86).outcome(&spec, t, ok),
            Err(WitnessExecError::Exit {
                code: 86,
                failure: Some(WitnessExecuteFailure::Sandbox),
                ..
            })
        ));
        assert!(matches!(
            finished(0xC000_0005).outcome(&spec, t, ok),
            Err(WitnessExecError::Signaled { .. })
        ));
        let bad = |_: &[u8], _: bool| Err::<(), String>("no".into());
        assert!(matches!(
            finished(0).outcome(&spec, t, bad),
            Err(WitnessExecError::MalformedOutput { .. })
        ));
    }
}
