//! The binary's contract: argv and fds (plan §10.1).
//!
//! ```text
//! zkminer-witness-builder --fuel N --memory-bytes N --wall-ms N \
//!     --max-witness-bytes N --max-request-bytes N --max-response-bytes N
//! ```
//!
//! Every flag is required, appears once, and takes a plain decimal number; nothing else is accepted
//! (no secrets travel on argv). `--wall-ms` counts from process start.
//!
//! `zkminer-witness-builder --build`, alone, is the build handshake ([`answer_build`]): the runner
//! writes `zkminer_witness::ipc::runner_build_answer` on stdout and exits 0, before anything else it
//! does (it reads nothing and runs no builder). The miner serves witness jobs only with a runner whose
//! answer names its own runner protocol and version.
//!
//! | fd | direction | content |
//! |---|---|---|
//! | 2 | write | diagnostics ([`RunnerIo::log`]) |
//! | 3 | write | `W`, raw, in pieces of ≤ `W_CHUNK_BYTES` |
//! | 4 | write | [`abi::MODULE_STARTED_MARKER`] just before instantiation (never for a module rejected before), then the 48-byte [`BuilderSummary`], once, last ([`decode_summary_pipe`](zkminer_witness::ipc::decode_summary_pipe) reads both) |
//! | 5 | read/write | the job's `SOCK_STREAM` socket to the broker (`ipc` fetch frames) |
//! | 6 | read | the module bytes (a sealed memfd; read with `pread` from offset 0) |
//! | 7 | read | `abi.encode(BuilderContextV1)` (a sealed memfd; same) |
//!
//! On Windows the same six channels are inherited handles, not fixed fd numbers: the miner passes
//! their values first on argv as `--handles W,SUMMARY,BROKER,MODULE,CONTEXT,LOG` (decimal), which
//! the binary takes off before the flags above are parsed. The broker channel is one end of a
//! duplex named pipe opened for overlapped I/O ([`crate::winpipe`]); the module and the context are
//! read-only file handles; the rest are anonymous pipes.
//!
//! The process exit status is the summary's exit code.
//!
//! The job cgroup's `pids.max` must be at least 3: the runner has three threads (see [`run`](crate::run)).
//! With fewer it exits INTERNAL before compiling anything.

use std::fs::File;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::fd::{FromRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(windows)]
use std::os::windows::fs::FileExt;
#[cfg(windows)]
use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
use std::time::{Duration, Instant};

#[cfg(unix)]
use zkminer_witness::abi;
use zkminer_witness::ipc::{exit, BuilderSummary};

use crate::prepass::MAX_MODULE_BYTES;
use crate::{run, RunnerConfig, RunnerIo};

/// Largest context the runner reads (a real one is a few KiB: the envelope body is ≤ 28,480 bytes).
pub const MAX_CONTEXT_BYTES: usize = 1 << 20;

/// The limits passed on argv.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Args {
    pub fuel: u64,
    pub memory_bytes: u64,
    pub wall_ms: u64,
    pub max_witness_bytes: u64,
    pub max_request_bytes: u32,
    pub max_response_bytes: u32,
}

impl Args {
    /// The run's configuration, with the deadline `wall_ms` after `process_start`.
    pub fn config(&self, process_start: Instant) -> RunnerConfig {
        RunnerConfig {
            fuel: self.fuel,
            memory_bytes: self.memory_bytes,
            deadline: process_start + Duration::from_millis(self.wall_ms),
            max_witness_bytes: self.max_witness_bytes,
            max_request_bytes: self.max_request_bytes,
            max_response_bytes: self.max_response_bytes,
        }
    }
}

const FLAGS: [&str; 6] = [
    "--fuel",
    "--memory-bytes",
    "--wall-ms",
    "--max-witness-bytes",
    "--max-request-bytes",
    "--max-response-bytes",
];

/// The build handshake: for argv (without `argv[0]`) that is
/// [`zkminer_witness::ipc::RUNNER_BUILD_ARG`] alone, writes the runner's answer to `out` and returns
/// the exit code; `None` for any other argv (a run's, which [`parse_args`] reads).
pub fn answer_build(args: &[std::ffi::OsString], out: &mut impl Write) -> Option<i32> {
    if args.len() != 1 || args[0] != zkminer_witness::ipc::RUNNER_BUILD_ARG {
        return None;
    }
    // A runner that cannot make compiled code executable here judges every module invalid: it
    // answers no build, so the miner does not serve with it and says why.
    if let Err(why) = code_publication_check() {
        let _ = writeln!(io::stderr(), "[runner] cannot run a module here: {why}");
        return Some(zkminer_witness::ipc::exit::INTERNAL);
    }
    let answer = zkminer_witness::ipc::runner_build_answer(env!("CARGO_PKG_VERSION"));
    Some(
        match out.write_all(answer.as_bytes()).and_then(|()| out.flush()) {
            Ok(()) => zkminer_witness::ipc::exit::OK,
            Err(_) => zkminer_witness::ipc::exit::INTERNAL,
        },
    )
}

/// A module of one function returning 0, built in (no requester's bytes).
const TRIVIAL_MODULE: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic, version
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type: () -> i32
    0x03, 0x02, 0x01, 0x00, // func 0 of type 0
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x00, 0x0b, // body: i32.const 0
];

/// Compiles [`TRIVIAL_MODULE`] with the runner's own engine, which makes its code executable as a
/// builder's would be: what Arbitrary Code Guard on this binary (ERROR_DYNAMIC_CODE_BLOCKED, 1655),
/// or a host that cannot commit the code, refuses for every module.
fn code_publication_check() -> Result<(), String> {
    let engine = crate::engine::engine().map_err(|e| format!("its engine: {e:#}"))?;
    wasmtime::Module::from_binary(&engine, TRIVIAL_MODULE)
        .map(drop)
        .map_err(|e| {
            let acg = e.chain().any(|c| {
                c.downcast_ref::<io::Error>()
                    .is_some_and(|io| io.raw_os_error() == Some(1655))
            });
            if acg {
                format!(
                    "Windows refused to make compiled code executable (Arbitrary Code Guard is on \
                     for this program: turn it off for zkminer-witness-builder.exe): {e:#}"
                )
            } else {
                format!("compiling a trivial module failed: {e:#}")
            }
        })
}

/// Parses argv (without `argv[0]`).
pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut values: [Option<u64>; 6] = [None; 6];
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let i = FLAGS
            .iter()
            .position(|f| f == flag)
            .ok_or_else(|| format!("unknown argument {flag:?}"))?;
        let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{flag}: not a decimal number"));
        }
        let n: u64 = v.parse().map_err(|_| format!("{flag}: out of range"))?;
        if values[i].replace(n).is_some() {
            return Err(format!("{flag} given twice"));
        }
    }
    let get = |i: usize| values[i].ok_or_else(|| format!("{} is required", FLAGS[i]));
    let u32_of = |i: usize| -> Result<u32, String> {
        u32::try_from(get(i)?).map_err(|_| format!("{}: out of range", FLAGS[i]))
    };
    Ok(Args {
        fuel: get(0)?,
        memory_bytes: get(1)?,
        wall_ms: get(2)?,
        max_witness_bytes: get(3)?,
        max_request_bytes: u32_of(4)?,
        max_response_bytes: u32_of(5)?,
    })
}

/// The runner's fds, owned. The binary builds this from the fixed numbers in [`abi::fd`]; tests
/// pass any fds.
#[derive(Debug)]
pub struct RunnerFds {
    pub witness: OwnedIo,
    pub summary: OwnedIo,
    pub broker: OwnedIo,
    pub module: OwnedIo,
    pub context: OwnedIo,
    pub log: OwnedIo,
}

/// An owned descriptor: an fd on Unix, a handle on Windows.
#[cfg(unix)]
pub type OwnedIo = OwnedFd;
/// An owned descriptor: an fd on Unix, a handle on Windows.
#[cfg(windows)]
pub type OwnedIo = OwnedHandle;

/// The flag that carries the inherited handles on Windows (see the module docs).
pub const HANDLES_FLAG: &str = "--handles";

/// Takes `--handles W,SUMMARY,BROKER,MODULE,CONTEXT,LOG` off the front of `args` (where the miner
/// puts it): the six values, and the remaining arguments for [`parse_args`]. `None` if the flag is
/// not first or its value is not six decimal numbers.
pub fn split_handles(args: &[String]) -> Option<([usize; 6], &[String])> {
    if args.first().map(String::as_str) != Some(HANDLES_FLAG) {
        return None;
    }
    let values: Vec<usize> = args
        .get(1)?
        .split(',')
        .map(|v| v.parse().ok())
        .collect::<Option<_>>()?;
    let values: [usize; 6] = values.try_into().ok()?;
    if values.iter().any(|&v| v == 0) {
        return None;
    }
    Some((values, &args[2..]))
}

impl RunnerFds {
    /// Takes ownership of the six inherited handles named by `--handles` (see [`split_handles`]),
    /// in its order.
    ///
    /// # Safety
    /// Each value must be a handle this process inherited for this purpose and nothing else owns.
    #[cfg(windows)]
    pub unsafe fn from_handles(h: [usize; 6]) -> Self {
        // SAFETY: per this function's contract.
        let take = |v: usize| unsafe { OwnedHandle::from_raw_handle(v as RawHandle) };
        Self {
            witness: take(h[0]),
            summary: take(h[1]),
            broker: take(h[2]),
            module: take(h[3]),
            context: take(h[4]),
            log: take(h[5]),
        }
    }

    /// Takes ownership of fds 2–7.
    ///
    /// # Safety
    /// Fds 2–7 must be open and not owned by anything else in the process (true at the top of the
    /// binary's `main`, where the miner placed them).
    #[cfg(unix)]
    pub unsafe fn from_standard_fds() -> Self {
        // SAFETY: per this function's contract.
        unsafe {
            Self {
                witness: OwnedFd::from_raw_fd(abi::fd::W),
                summary: OwnedFd::from_raw_fd(abi::fd::SUMMARY),
                broker: OwnedFd::from_raw_fd(abi::fd::BROKER),
                module: OwnedFd::from_raw_fd(abi::fd::MODULE),
                context: OwnedFd::from_raw_fd(abi::fd::CONTEXT),
                log: OwnedFd::from_raw_fd(abi::fd::LOG),
            }
        }
    }
}

/// Reads at `offset` without moving the file position (`pread` on Unix; on Windows `seek_read`,
/// which moves it, harmlessly here: the handle is read only through this function).
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(unix)]
    return file.read_at(buf, offset);
    #[cfg(windows)]
    return file.seek_read(buf, offset);
}

/// Whether a positioned read failed because the descriptor is a pipe (ESPIPE on Unix; on Windows,
/// ReadFile on a pipe with an offset fails with ERROR_INVALID_PARAMETER).
fn is_unseekable(e: &io::Error) -> bool {
    #[cfg(unix)]
    return e.raw_os_error() == Some(libc::ESPIPE);
    #[cfg(windows)]
    return e.raw_os_error() == Some(87);
}

/// Reads a whole input from offset 0 (the miner may hand a memfd whose offset is at its end),
/// falling back to a plain read for a pipe. `None` if it holds more than `max` bytes.
fn read_input(fd: OwnedIo, max: usize) -> io::Result<Option<Vec<u8>>> {
    let file = File::from(fd);
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 64 << 10];
    let mut offset = 0u64;
    loop {
        let n = match read_at(&file, &mut chunk, offset) {
            Ok(n) => n,
            Err(e) if is_unseekable(&e) && offset == 0 => {
                let mut rest = Vec::new();
                (&file).take(max as u64 + 1).read_to_end(&mut rest)?;
                return Ok((rest.len() <= max).then_some(rest));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            return Ok(Some(buf));
        }
        if buf.len() + n > max {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
        offset += n as u64;
    }
}

/// Everything the binary does after `restrict_self`: reads the inputs, runs the builder (which
/// writes the started marker to the summary fd), writes the summary to the summary fd, and returns
/// the exit code. `process_start` is when `main` began; the wall clock counts from it.
pub fn main_with_fds(args: &[String], fds: RunnerFds, process_start: Instant) -> i32 {
    let RunnerFds {
        witness,
        summary: summary_fd,
        broker,
        module,
        context,
        log,
    } = fds;
    let mut log = File::from(log);
    let mut out = File::from(summary_fd);
    let summary = (|| {
        let internal = BuilderSummary {
            exit_code: exit::INTERNAL,
            ..Default::default()
        };
        let args = match parse_args(args) {
            Ok(a) => a,
            Err(e) => {
                let _ = writeln!(log, "[runner] {e}");
                return internal;
            }
        };
        let module = match read_input(module, MAX_MODULE_BYTES) {
            Ok(Some(m)) => m,
            Ok(None) => {
                let _ = writeln!(
                    log,
                    "[runner] invalid module: more than {MAX_MODULE_BYTES} bytes"
                );
                return BuilderSummary {
                    exit_code: exit::INVALID_MODULE,
                    ..Default::default()
                };
            }
            Err(e) => {
                let _ = writeln!(log, "[runner] module fd: {e}");
                return internal;
            }
        };
        let context = match read_input(context, MAX_CONTEXT_BYTES) {
            Ok(Some(c)) => c,
            Ok(None) => {
                let _ = writeln!(
                    log,
                    "[runner] context of more than {MAX_CONTEXT_BYTES} bytes"
                );
                return internal;
            }
            Err(e) => {
                let _ = writeln!(log, "[runner] context fd: {e}");
                return internal;
            }
        };
        let (run_log, marker) = match (log.try_clone(), out.try_clone()) {
            (Ok(l), Ok(m)) => (l, m),
            (Err(e), _) | (_, Err(e)) => {
                let _ = writeln!(log, "[runner] dup of the log or summary fd: {e}");
                return internal;
            }
        };
        #[cfg(unix)]
        let broker = UnixStream::from(broker);
        #[cfg(windows)]
        let broker = crate::winpipe::PipeChannel::from_handle(broker);
        let io = RunnerIo {
            witness: File::from(witness),
            broker,
            log: run_log,
            marker,
        };
        run(&module, &context, &args.config(process_start), io)
    })();
    if let Err(e) = out.write_all(&summary.encode()) {
        let _ = writeln!(log, "[runner] summary channel: {e}");
    }
    summary.exit_code
}

#[cfg(test)]
mod build_tests {
    use super::*;

    /// `--build` alone answers with this runner's protocol and version and exits 0; any other argv
    /// is a run's, which refuses the flag.
    #[test]
    fn the_build_handshake_answers_alone_and_a_run_refuses_it() {
        let mut out = Vec::new();
        let args = vec![std::ffi::OsString::from("--build")];
        assert_eq!(answer_build(&args, &mut out), Some(0));
        let build = zkminer_witness::ipc::parse_runner_build(std::str::from_utf8(&out).unwrap())
            .expect("an answer");
        assert_eq!(
            build.protocol,
            zkminer_witness::ipc::RUNNER_PROTOCOL_VERSION
        );
        assert_eq!(build.version, env!("CARGO_PKG_VERSION"));
        for other in [vec![], vec!["--build", "--fuel"], vec!["--fuel", "1"]] {
            let other: Vec<std::ffi::OsString> = other.into_iter().map(Into::into).collect();
            assert_eq!(answer_build(&other, &mut Vec::new()), None);
        }
        assert!(parse_args(&["--build".to_string()]).is_err());
    }

    /// The check the handshake makes compiles here (no code guard on the test binary).
    #[test]
    fn the_trivial_module_compiles_and_publishes() {
        code_publication_check().unwrap();
    }
}
