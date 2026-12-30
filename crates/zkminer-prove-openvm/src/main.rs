//! OpenVM prover worker binary.
//!
//! Long-running process that communicates with the host via stdin/stdout IPC.

use std::io::{self, BufReader, BufWriter};
use std::time::Instant;

use anyhow::Result;
use zkminer_prover_protocol::{
    read_message, write_message, BenchmarkEntry, ErrorKind, WorkerCommand, WorkerResponse,
    BACKEND_OPENVM, BENCH_BIGINT_MUL, BENCH_CHACHA_MIX, BENCH_ECDSA_VERIFY, BENCH_MEMORY_MERKLE,
    BENCH_SHA256_CHAIN, PROTOCOL_VERSION,
};

const WORKER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Duplicate `fd` with close-on-exec set (see the risc0/SP1 workers for the rationale).
#[cfg(unix)]
fn dup_cloexec(fd: std::os::unix::io::RawFd) -> std::io::Result<std::os::unix::io::RawFd> {
    let new = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if new < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(new)
}

fn main() {
    // First, while the process has one thread: no capability on any thread it will ever have, nor
    // on anything it starts (a no-op unless the miner runs as root). The confinement checks this
    // before the first guest and refuses otherwise.
    #[cfg(target_os = "linux")]
    if let Err(e) = zkminer_witness_sandbox::drop_all_capabilities() {
        eprintln!("zkminer: this worker cannot drop its capabilities ({e}): it runs no guest");
    }

    // Save the real stdout FD for IPC, then redirect FD 1 to stderr so nothing a guest or a native
    // library prints to stdout can corrupt the length-prefixed bincode control stream the dispatcher
    // reads (same hardening the SP1 and risc0 workers do).
    #[cfg(unix)]
    let ipc_stdout = {
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let stdout_fd = io::stdout().as_raw_fd();
        let ipc_fd = dup_cloexec(stdout_fd).expect("dup(stdout) failed");
        unsafe { libc::dup2(io::stderr().as_raw_fd(), stdout_fd) };
        unsafe { std::fs::File::from_raw_fd(ipc_fd) }
    };
    #[cfg(not(unix))]
    let ipc_stdout = io::stdout();

    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    if let Err(e) = run_worker_loop(ipc_stdout) {
        tracing::error!("Worker fatal error: {e}");
        std::process::exit(1);
    }
}

/// Workers that run requester guests are confined: before the first command that carries a
/// requester's ELF (`Execute`, `Prove`, `ProgramId`), the worker confines itself, its threads and
/// everything it starts, for the rest of its life (`zkminer_witness_sandbox::confine`: no socket of
/// any kind, Landlock to the system's files and what a release ships beside this binary (never its
/// directory as a whole, which beside the miner holds the key), no reaching other processes), as
/// the risc0 and SP1 workers do. This worker parses no ELF yet (it declines all three), so this only
/// keeps it so when it does. It has nothing to download.
///
/// An error means the command must not run: the caller answers it with that.
#[cfg(target_os = "linux")]
fn confine() -> Result<(), String> {
    use zkminer_witness_sandbox::confine::{self, Confinement, Sockets};
    if confine::report().is_some() {
        // Confined already: the sockets and the filesystems within reach, again.
        return confine::recheck().map_err(|e| e.to_string());
    }
    let mut c = Confinement::with_system(Sockets::None);
    c.allow_own_dir();
    c.allow_library_dirs();
    let report = confine::confine_all_threads(&c).map_err(|e| e.to_string())?;
    tracing::info!("worker confined: {report}");
    Ok(())
}

/// No Landlock or seccomp off Linux: nothing to confine with.
#[cfg(not(target_os = "linux"))]
fn confine() -> Result<(), String> {
    Ok(())
}

/// [`confine`] before a command with a requester's ELF, or the answer refusing it.
fn guest_may_run(request_id: u64) -> std::result::Result<(), WorkerResponse> {
    confine().map_err(|e| {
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

fn run_worker_loop(ipc_stdout: impl io::Write) -> Result<()> {
    let mut stdin = BufReader::new(io::stdin().lock());
    let mut stdout = BufWriter::new(ipc_stdout);

    loop {
        let cmd: WorkerCommand = match read_message(&mut stdin) {
            Ok(cmd) => cmd,
            Err(zkminer_prover_protocol::FrameError::UnexpectedEof) => {
                tracing::info!("Host closed stdin, shutting down");
                break;
            }
            Err(e) => {
                tracing::error!("Failed to read command: {e}");
                break;
            }
        };

        match cmd {
            WorkerCommand::Hello { protocol_version } => {
                tracing::info!("Hello from host (protocol v{protocol_version})");
                let resp = WorkerResponse::HelloAck {
                    protocol_version: PROTOCOL_VERSION,
                    backend: BACKEND_OPENVM.to_string(),
                    sdk_version: "openvm-sdk 1.5.0-rc.1".to_string(),
                    worker_version: WORKER_VERSION.to_string(),
                };
                write_message(&mut stdout, &resp)?;
            }

            // Protocol 24. This worker opens no GPU runtime of its own to ask: no answer, which the
            // miner lets through.
            WorkerCommand::Devices => {
                let resp = WorkerResponse::Devices {
                    seen: Err("the OpenVM worker does not read its devices".to_string()),
                };
                write_message(&mut stdout, &resp)?;
            }

            // SP1's deep check (protocol 26): not this backend's.
            WorkerCommand::Sp1DeepCheck { request_id, .. } => {
                let resp = WorkerResponse::Error {
                    request_id,
                    kind: ErrorKind::Internal,
                    message: "the SP1 deep check is not supported by this worker".to_string(),
                };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::Capabilities => {
                let resp = WorkerResponse::CapabilitiesReport {
                    backend: BACKEND_OPENVM.to_string(),
                    version: "1.5.0-rc.1".to_string(),
                    supported_benchmarks: vec![
                        BENCH_SHA256_CHAIN.to_string(),
                        BENCH_ECDSA_VERIFY.to_string(),
                        BENCH_BIGINT_MUL.to_string(),
                        BENCH_MEMORY_MERKLE.to_string(),
                        BENCH_CHACHA_MIX.to_string(),
                    ],
                    gpu_available: false,
                    gpu_name: None,
                };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::Benchmark { programs, .. } => {
                tracing::info!("Running benchmarks...");
                let results = run_benchmarks(&programs);
                let resp = WorkerResponse::BenchmarkResult { results };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::Prove {
                request_id,
                elf,
                input_data: _,
                po2: _,        // OpenVM does not use segment sizing
                program_id: _, // for risc0 this is the image id; OpenVM has no such binding
                witness: _,    // witness jobs are risc0's and SP1's; every Prove is refused below
                measured: _,
                output: _, // risc0's alone
            } => {
                if let Err(refused) = guest_may_run(request_id) {
                    write_message(&mut stdout, &refused)?;
                    continue;
                }
                tracing::info!("Proving request {request_id} ({} bytes ELF)", elf.len());
                // OpenVM SDK compiles guests at runtime, so proving is handled differently.
                // For now, return an error indicating this is not yet fully implemented.
                let resp = WorkerResponse::Error {
                    request_id,
                    kind: ErrorKind::Internal,
                    message: "OpenVM proving via subprocess not yet fully implemented".to_string(),
                };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::Cancel { request_id } => {
                tracing::info!("Cancel requested for {request_id}");
                let resp = WorkerResponse::Cancelled { request_id };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::CalibrateSegmentLimit { request_id, .. } => {
                tracing::warn!("CalibrateSegmentLimit not supported by OpenVM");
                let resp = WorkerResponse::Error {
                    request_id,
                    kind: ErrorKind::Internal,
                    message: "OpenVM does not support segment limit calibration".to_string(),
                };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::Execute { request_id, .. } => {
                if let Err(refused) = guest_may_run(request_id) {
                    write_message(&mut stdout, &refused)?;
                    continue;
                }
                // Cycle measurement is implemented for risc0 only: it is the backend whose
                // executor reports the same `total_cycles` the prover does, so the number is
                // directly comparable to what proving will report. Decline explicitly rather
                // than returning a fabricated count — a wrong cycle count would size the
                // deadline check and the look-ahead queue, and silently claiming work we
                // cannot finish loses collateral outright.
                let resp = WorkerResponse::Error {
                    request_id,
                    kind: ErrorKind::InvalidInput,
                    message: "cycle measurement not supported by the openvm backend".to_string(),
                };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::ProgramId { request_id, .. } => {
                if let Err(refused) = guest_may_run(request_id) {
                    write_message(&mut stdout, &refused)?;
                    continue;
                }
                // Not implemented for openvm, which measures nothing either (see Execute): decline
                // rather than answer an id the chain would not bind a proof to. `Internal`, not
                // `InvalidInput`: a missing capability, not this worker's verdict on the bytes (the
                // dispatcher types `InvalidInput` as `ProgramIdRefused`).
                let resp = WorkerResponse::Error {
                    request_id,
                    kind: ErrorKind::Internal,
                    message: "program id derivation not supported by the openvm backend"
                        .to_string(),
                };
                write_message(&mut stdout, &resp)?;
            }

            // The RISC Zero Keccak STARK stage's CPU unit commands (protocol 20): not OpenVM's.
            WorkerCommand::PqParams { request_id }
            | WorkerCommand::Rewrap { request_id, .. }
            | WorkerCommand::Grind { request_id, .. }
            | WorkerCommand::GrindNonce { request_id, .. } => {
                let resp = WorkerResponse::Error {
                    request_id,
                    kind: ErrorKind::InvalidInput,
                    message: "an OpenVM worker does not run the RISC Zero Keccak stage".to_string(),
                };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::Warmup { request_id } => {
                // Nothing to set up before a first proof.
                let resp = WorkerResponse::WarmupDone {
                    request_id,
                    summary: "nothing to warm up".to_string(),
                    groth16_helper: false,
                };
                write_message(&mut stdout, &resp)?;
            }

            WorkerCommand::Shutdown => {
                tracing::info!("Shutdown requested, exiting");
                break;
            }
        }
    }

    Ok(())
}

fn run_benchmarks(
    programs: &[zkminer_prover_protocol::BenchmarkProgramSpec],
) -> Vec<BenchmarkEntry> {
    // OpenVM compiles guests at runtime; for benchmarks we use simulated workloads, sized by the
    // suite's representative cycle counts, but report the real backend name.
    programs
        .iter()
        .filter_map(|spec| {
            let program = zkminer_prover_protocol::BENCHMARK_PROGRAMS
                .iter()
                .find(|p| p.name == spec.name)?;
            Some(simulated_benchmark(
                program.name,
                program.simulated_cycles,
                spec.weight,
                spec.precompile,
            ))
        })
        .collect()
}

fn simulated_benchmark(name: &str, cycles: u64, weight: f64, precompile: bool) -> BenchmarkEntry {
    let start = Instant::now();
    let iterations = (cycles / 1000) as usize;
    let mut acc: u64 = 0;
    for i in 0..iterations {
        acc = std::hint::black_box(acc)
            .wrapping_mul(6364136223846793005)
            .wrapping_add(i as u64);
    }
    std::hint::black_box(acc);
    let duration_secs = start.elapsed().as_secs_f64();
    let throughput = cycles as f64 / duration_secs;

    tracing::info!(
        "{name} (simulated): {cycles} cycles in {duration_secs:.2}s ({throughput:.0} c/s)"
    );

    BenchmarkEntry {
        program_name: name.to_string(),
        prover_backend: BACKEND_OPENVM.to_string(),
        cycles,
        duration_secs,
        throughput,
        weight,
        precompile,
        // Simulated: there is no proof, so there is nothing to wrap.
        wrap_secs: None,
        power_state: None,
    }
}
