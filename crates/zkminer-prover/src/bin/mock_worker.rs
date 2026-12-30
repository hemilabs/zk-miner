//! Mock worker binary for integration tests.
//!
//! Speaks the worker IPC protocol (Hello/HelloAck handshake, Benchmark, Prove, Warmup, and canned
//! answers to Execute and CalibrateSegmentLimit)
//! and can be configured via environment variables:
//!
//! - `MOCK_HANG_ON`: `"benchmark"`, `"prove"`, `"execute"`, `"both"`, `"warmup"` or `"calibrate"` —
//!   hangs (sleeps forever) on the specified command type. `"both"` covers benchmark + prove +
//!   execute. Unset or empty = respond normally. `"execute"` holds a measurement in flight until it
//!   is SIGKILLed.
//! - `MOCK_CRASH_ON`: `"benchmark"`, `"prove"`, `"execute"`, `"both"` or `"warmup"` — exits
//!   immediately with code 1 on the specified command type, simulating a worker crash.
//! - `MOCK_FAIL_ON`: `"warmup"` or `"benchmark"` — answers that command with an `Error` (the worker
//!   stays up), as a real worker does when its GPU pipelines fail to build (W10-BENCH). The message is
//!   `MOCK_FAIL_MESSAGE` (default "mock: forced failure"). `"prove"` answers a Prove (after
//!   `MOCK_PROVE_DELAY_SECS`) with an `Internal` error, as the SP1 worker refuses a proof when its
//!   server cannot start (SP1 Metal port ZS11). With `MOCK_REFUSED_FILE` set, it first writes the
//!   refused marker for that request there, as the SP1 worker does for a refusal while paused.
//! - `MOCK_DEAF_AFTER_COMMANDS`: after answering this many commands (the handshake is the first)
//!   the worker stays alive and never reads its input again, as a worker that a guest took over
//!   may.
//! - `MOCK_PIPE_HOLDER`: on a Prove, first start a child that inherits this worker's output pipe
//!   and outlives it (ten minutes), then `"exit"` (exit 1 at once: the pipe stays open in the
//!   child) or `"hang"`. `MOCK_PIPE_HOLDER_PID_FILE`: a file the child's pid is written to.
//! - `MOCK_LOCK_SELF`: on a Prove (before `MOCK_HANG_ON` applies), give this process an access
//!   list that grants nobody anything, so that it can no longer be opened by its pid (Windows; a
//!   no-op elsewhere).
//! - `MOCK_HOLD_MIB`: at start, allocate and touch this many MiB and hold them for the worker's
//!   life, as SP1's measure worker holds its CPU prover on a Mac (SP1 Metal port ZS11).
//! - `MOCK_BENCH_ROWS`: `"all"` answers each `Benchmark` request with one made-up row per requested
//!   program (1M cycles in 1 s), as a worker on which everything proved; unset = no rows (W10-BENCH).
//!   `MOCK_BENCH_DROP`: comma-separated program names left out of those rows, as a real worker leaves
//!   out a program that failed to prove and verify (`zkop-mix` drops the score).
//! - `MOCK_BENCH_LIE`: what the rows of `MOCK_BENCH_ROWS` say that is not so, as a worker that a
//!   guest took over may: `rate` (a throughput of 1e30 beside honest cycles and seconds), `wrap` (a
//!   wrap of 8.5e18 s), `backend` (rows filed under `sp1`), `twice` (the first program's row a
//!   second time) or `extra` (a row for a program nobody asked for).
//! - `MOCK_BENCH_DRIP`: `<count>:<ms>`: answer a Benchmark of more than one program (the suite,
//!   whose progress the miner follows) with this many `BenchmarkProgress` frames for its first
//!   program, one every so many milliseconds, and then nothing.
//! - `MOCK_CRASH_CODE`: the exit code for `MOCK_CRASH_ON`. Default: 1.
//! - `MOCK_CRASH_AFTER`: how many commands of the `MOCK_CRASH_ON` kind are answered before the
//!   crash. Default: 0 (the first one crashes).
//! - `MOCK_SERVER_OOM`: set to anything to have a child, standing in for a prover's server, allocate
//!   until the kernel kills it, before `MOCK_CRASH_ON` applies on `"prove"`: a host OOM killing a
//!   server and not the worker. First lowers this worker's own cgroup limit to 256 MiB, and exits 99
//!   if it cannot, so the child can never eat the host.
//! - `MOCK_HOLD_SHM`: a `/dev/shm` name to create and map before hanging on an Execute, as SP1's native
//!   executor stages a guest there, and leaves it behind if killed.
//! - `MOCK_DEVICES`: the PCI addresses a `Devices` is answered with, comma-separated (empty:
//!   none). Unset, the answer is that it cannot say (`Err`), which the miner lets through.
//! - `MOCK_BACKEND`: backend name for the HelloAck response. Default: `"mock"`.
//! - `MOCK_SDK_VERSION` / `MOCK_PROTOCOL_VERSION`: the HelloAck's `sdk_version` (default
//!   `"mock 0.1.0"`) and `protocol_version` (default this build's), to stand in for a worker built on
//!   another risc0 or protocol (P31-19).
//! - `MOCK_JOURNAL_HEX` / `MOCK_SEAL_HEX`: replay a fixed receipt. Execute reports the journal, and
//!   Prove returns the journal and the seal, whatever the ELF and input. With a real receipt (the
//!   contract suite's RISC Zero fixture), the miner can claim and fulfil on a chain whose verifier
//!   accepts it, without proving (crates/zkminer-cli/tests/localnet.rs). Unset = an empty journal
//!   and seal.
//! - `MOCK_SUCCINCT_HEX`: the succinct receipt a Prove whose `output` wants one (a Keccak STARK
//!   id's) returns beside its journal (default the bytes `mock succinct`); the single leg then
//!   returns no seal, the hybrid the Groth16 one.
//! - `MOCK_PROVE_DELAY_SECS`: how long a Prove takes (default 0), so a test can act while a lock
//!   is held.
//! - `MOCK_HOST_ENTROPY_READS`: what an Execute reports as `host_entropy_reads`: a number, or
//!   `unknown` for `None`. Default: 0.
//! - `MOCK_PROTOCOL_VERSION`: the protocol version HelloAck reports. Default: this build's.
//! - `MOCK_PROVE_ERROR_KIND`: answer every Prove with a `WorkerResponse::Error` of this kind
//!   (`resource_exhausted`, `proof_failed`, `invalid_input` or `program_mismatch`), and
//!   `MOCK_PROVE_ERROR_MESSAGE` as its message. `MOCK_PROVE_ERROR_AFTER`: how many Proves this
//!   process answers with a proof first (default 0), as a worker that a proof's guest took over
//!   may fail every later job.
//! - `MOCK_PROVE_FLOOD`: `<kind>:<count>`: before it answers a Prove, send this many frames nobody
//!   asked for, as a worker that a guest took over may: `unexpected` (a `WarmupDone` with a
//!   megabyte of text each), `stage` (stage reports whose count moves within one stage) or
//!   `changes` (stage reports that change stage every time).
//! - `MOCK_OOM_UNLESS_CAP_AT_MOST`: answer a Prove, and a Benchmark, with a `ResourceExhausted`
//!   error unless `ZKMINER_SP1_ELEMENT_THRESHOLD_CAP` (the SP1 shard-size cap the dispatcher spawns
//!   a worker with) is set to at most this: a program, or a card, that fits only at the smaller size.
//! - `MOCK_RECORD_TO`: a file each Benchmark and Prove appends a line to, saying what it was sent
//!   (`benchmark po2=<po2>`) or what it ran with (`prove cap=<ZKMINER_SP1_ELEMENT_THRESHOLD_CAP>`).
//! - A witness Prove with a proof nonce (an SP1 job's, protocol 22) returns `MOCK_SEAL_HEX` with
//!   the nonce's word at `seal[68..100]`, where an SP1 Groth16 seal carries it (a seal shorter than
//!   that is returned as it is).
//! - `MOCK_WITNESS_DIVERGE`: set to anything to answer a witness Prove with `JournalDiverged`: the
//!   journal is the bundle's `input_path`, the hash the complement of the expected one, and the cycles
//!   its `w_len`. Unset = a witness Prove is answered as an inline one.
//! - `MOCK_LURKER`: a file name. On its first command (a guest can run only on a command) the worker
//!   starts a `sleep` that leaves its process group and session (`setsid`), as nothing in a
//!   confined worker can, and writes its pid there: what ends the worker's cgroup must end it too.
//! - `MOCK_SETUP_SECS`: a one-time setup of this many seconds (default 0), paid by the first
//!   Warmup, Execute or ProgramId, as SP1's measure worker builds its CPU prover on first use.
//! - `MOCK_WARMUP_LOG`: a file each Warmup appends a line to, so a test can count them.
//! - `MOCK_EXECUTE_LIE_AFTER`: after this many Executes answered by this process, an Execute
//!   reports 1 cycle, as a worker that an earlier guest took over may lie about every later job.
//! - `MOCK_BENCHMARK_SECS`: how long each Benchmark request takes (default 0): a benchmark is several
//!   (the warm-up, the suite), so a test can make the whole run outlast a per-step deadline.
//! - `MOCK_PROTOCOL_VERSION`: the protocol version the HelloAck reports, as a worker built for
//!   another version would. Default: this build's.
//! - `MOCK_PQ_UNIT`: act as the Keccak STARK CPU unit: `PqParams` is answered with
//!   [`MOCK_PQ_PARAMS`], and each `Rewrap` (after `MOCK_REWRAP_MS`, default 0) with a made-up
//!   receipt (`ok`), with the `InvalidInput` refusal a unit gives a receipt that does not verify
//!   (`refuse`), with nothing (`hang`), or, first, with a `GrindNeeded` whose `GrindNonce` it waits
//!   for (`grind`). Each `Rewrap` appends `rewrap pid=<pid>` to `MOCK_RECORD_TO`, and `grind`
//!   appends the nonce it was sent. Unset: `PqParams` and `Rewrap` are refused, as a GPU worker
//!   refuses them.
//! - `MOCK_HANG_ON=grind`: a card's `Grind` is never answered, as a wedged kernel's.

use std::io::{self, BufReader, BufWriter};
use std::time::Duration;

use zkminer_prover_protocol::types::ErrorKind;
use zkminer_prover_protocol::{
    read_message, write_message, FrameError, WorkerCommand, WorkerResponse, PROTOCOL_VERSION,
};

/// The Keccak stage parameters `MOCK_PQ_UNIT` reports (a test passes them as the host's own).
const MOCK_PQ_PARAMS: [u8; 32] = [0x5a; 32];

#[cfg(unix)]
fn start_lurker() {
    if let Some(file) = std::env::var_os("MOCK_LURKER") {
        use std::os::unix::process::CommandExt;
        let mut c = std::process::Command::new("sleep");
        c.arg("600")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // SAFETY: setsid is async-signal-safe.
        unsafe {
            c.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let lurker = c.spawn().expect("MOCK_LURKER: spawn");
        std::fs::write(&file, lurker.id().to_string()).expect("MOCK_LURKER: pid file");
        std::mem::forget(lurker);
    }
}

#[cfg(not(unix))]
fn start_lurker() {}

/// `MOCK_LOCK_SELF`: an empty access list on this process, which refuses every later open of it by
/// pid (a handle from before, such as the one it was created with, keeps its rights).
#[cfg(windows)]
fn lock_self() {
    use std::ffi::c_void;
    #[repr(C)]
    struct Acl {
        revision: u8,
        sbz1: u8,
        size: u16,
        ace_count: u16,
        sbz2: u16,
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: i32,
            info: u32,
            owner: *const c_void,
            group: *const c_void,
            dacl: *const Acl,
            sacl: *const c_void,
        ) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
    }
    const SE_KERNEL_OBJECT: i32 = 6;
    const DACL_SECURITY_INFORMATION: u32 = 4;
    let nobody = Acl {
        revision: 2,
        sbz1: 0,
        size: std::mem::size_of::<Acl>() as u16,
        ace_count: 0,
        sbz2: 0,
    };
    // SAFETY: this process's own pseudo-handle, and a valid empty ACL that outlives the call.
    let rc = unsafe {
        SetSecurityInfo(
            GetCurrentProcess(),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null(),
            std::ptr::null(),
            &nobody,
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0, "MOCK_LOCK_SELF: SetSecurityInfo failed");
}

#[cfg(not(windows))]
fn lock_self() {}

/// `MOCK_PIPE_HOLDER`: a child of this worker that holds its output pipe open and outlives it.
fn start_pipe_holder() {
    let holder = std::process::Command::new(std::env::current_exe().unwrap())
        .env("MOCK_BE_PIPE_HOLDER", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::inherit())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("MOCK_PIPE_HOLDER: spawn");
    if let Some(file) = std::env::var_os("MOCK_PIPE_HOLDER_PID_FILE") {
        std::fs::write(file, holder.id().to_string()).expect("MOCK_PIPE_HOLDER_PID_FILE");
    }
    std::mem::forget(holder);
}

fn main() {
    // A `MOCK_PIPE_HOLDER` child: it only holds the pipe it inherited.
    if std::env::var_os("MOCK_BE_PIPE_HOLDER").is_some() {
        std::thread::sleep(Duration::from_secs(600));
        return;
    }
    // The Windows miner's Medium-integrity install step before a Low worker's warm-up: nothing to
    // install, answered as a real worker answers it.
    if std::env::args().any(|a| a == zkminer_prover_protocol::types::INSTALL_ARTIFACTS_ARG) {
        let mut out = io::stdout().lock();
        let resp = WorkerResponse::WarmupDone {
            request_id: 0,
            summary: "mock: nothing to install".to_string(),
            groth16_helper: false,
        };
        write_message(&mut out, &resp).unwrap();
        std::process::exit(0);
    }
    if std::env::var_os("MOCK_BE_MEMORY_HOG").is_some() {
        let mut held: Vec<Vec<u8>> = Vec::new();
        loop {
            held.push(vec![1u8; 16 * 1024 * 1024]);
        }
    }
    // Held (and written, so it is resident) until the process exits.
    let held: Vec<u8> = std::env::var("MOCK_HOLD_MIB")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .map_or_else(Vec::new, |mib| vec![1u8; mib << 20]);
    let _held = std::hint::black_box(held);
    let hang_on = std::env::var("MOCK_HANG_ON").unwrap_or_default();
    let crash_on = std::env::var("MOCK_CRASH_ON").unwrap_or_default();
    let crash_code: i32 = std::env::var("MOCK_CRASH_CODE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let mut crash_after: u32 = std::env::var("MOCK_CRASH_AFTER")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    // Whether the crash is due at a command of the `MOCK_CRASH_ON` kind, counting it otherwise.
    let mut crash_due = move || {
        let due = crash_after == 0;
        crash_after = crash_after.saturating_sub(1);
        due
    };
    let fail_on = std::env::var("MOCK_FAIL_ON").unwrap_or_default();
    let fail_message =
        std::env::var("MOCK_FAIL_MESSAGE").unwrap_or_else(|_| "mock: forced failure".to_string());
    let backend = std::env::var("MOCK_BACKEND").unwrap_or_else(|_| "mock".to_string());
    let journal = hex_env("MOCK_JOURNAL_HEX");
    let seal = hex_env("MOCK_SEAL_HEX");
    let record = |line: String| {
        if let Some(path) = std::env::var_os("MOCK_RECORD_TO") {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .expect("MOCK_RECORD_TO");
            writeln!(file, "{line}").expect("MOCK_RECORD_TO");
        }
    };
    let cap = std::env::var("ZKMINER_SP1_ELEMENT_THRESHOLD_CAP").ok();
    // `MOCK_OOM_UNLESS_CAP_AT_MOST`: runs out of memory at this worker's cap.
    let oom_at_cap = std::env::var("MOCK_OOM_UNLESS_CAP_AT_MOST")
        .ok()
        .map(|most| {
            most.trim()
                .parse::<u64>()
                .expect("MOCK_OOM_UNLESS_CAP_AT_MOST")
        })
        .is_some_and(|most| {
            cap.as_deref()
                .and_then(|c| c.trim().parse::<u64>().ok())
                .is_none_or(|c| c > most)
        });
    let prove_delay = Duration::from_secs(
        std::env::var("MOCK_PROVE_DELAY_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
    );
    let benchmark_delay = Duration::from_secs(
        std::env::var("MOCK_BENCHMARK_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
    );
    let mut setup = Some(Duration::from_secs(
        std::env::var("MOCK_SETUP_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
    ));
    // Pays the one-time setup if it has not been paid yet.
    let mut set_up = move || {
        if let Some(d) = setup.take() {
            std::thread::sleep(d);
        }
    };
    let pq_unit = std::env::var("MOCK_PQ_UNIT").unwrap_or_default();
    let rewrap_delay = Duration::from_millis(
        std::env::var("MOCK_REWRAP_MS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
    );

    let mut stdin = BufReader::new(io::stdin().lock());
    let mut stdout = BufWriter::new(io::stdout().lock());

    let deaf_after: Option<u32> = std::env::var("MOCK_DEAF_AFTER_COMMANDS")
        .ok()
        .map(|v| v.trim().parse().expect("MOCK_DEAF_AFTER_COMMANDS"));
    let mut commands = 0u32;
    let mut first = true;
    let prove_error_after: u32 = std::env::var("MOCK_PROVE_ERROR_AFTER")
        .ok()
        .map(|v| v.trim().parse().expect("MOCK_PROVE_ERROR_AFTER"))
        .unwrap_or(0);
    let mut proves = 0u32;
    let lie_after: Option<u32> = std::env::var("MOCK_EXECUTE_LIE_AFTER")
        .ok()
        .map(|v| v.trim().parse().expect("MOCK_EXECUTE_LIE_AFTER"));
    let mut executes = 0u32;
    loop {
        if deaf_after.is_some_and(|n| commands >= n) {
            // Alive, and reading nothing more.
            loop {
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
        commands += 1;
        let cmd: WorkerCommand = match read_message(&mut stdin) {
            Ok(cmd) => cmd,
            Err(FrameError::UnexpectedEof) => break,
            Err(_) => break,
        };
        if std::mem::replace(&mut first, false) {
            start_lurker();
        }

        match cmd {
            WorkerCommand::Hello {
                protocol_version: _,
            } => {
                let resp = WorkerResponse::HelloAck {
                    protocol_version: std::env::var("MOCK_PROTOCOL_VERSION")
                        .ok()
                        .map(|v| v.trim().parse().expect("MOCK_PROTOCOL_VERSION"))
                        .unwrap_or(PROTOCOL_VERSION),
                    backend: backend.clone(),
                    sdk_version: std::env::var("MOCK_SDK_VERSION")
                        .unwrap_or_else(|_| "mock 0.1.0".to_string()),
                    worker_version: "0.1.0".to_string(),
                };
                write_message(&mut stdout, &resp).unwrap();
            }

            // `MOCK_DEVICES`: the PCI addresses it answers, comma-separated (empty: none); unset,
            // it cannot say.
            WorkerCommand::Devices => {
                let seen = match std::env::var("MOCK_DEVICES") {
                    Ok(list) => Ok(list
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()),
                    Err(_) => Err("mock: not read".to_string()),
                };
                write_message(&mut stdout, &WorkerResponse::Devices { seen }).unwrap();
            }

            WorkerCommand::Capabilities => {
                let resp = WorkerResponse::CapabilitiesReport {
                    backend: backend.clone(),
                    version: "0.1.0".to_string(),
                    supported_benchmarks: vec![],
                    gpu_available: false,
                    gpu_name: None,
                };
                write_message(&mut stdout, &resp).unwrap();
            }

            WorkerCommand::Benchmark { programs, po2 } => {
                record(format!("benchmark po2={po2:?}"));
                if (crash_on == "benchmark" || crash_on == "both") && crash_due() {
                    std::process::exit(crash_code);
                }
                if hang_on == "benchmark" || hang_on == "both" {
                    // Hang forever — the watchdog will SIGKILL us
                    loop {
                        std::thread::sleep(Duration::from_secs(3600));
                    }
                }
                std::thread::sleep(benchmark_delay);
                if let Some(drip) = std::env::var("MOCK_BENCH_DRIP")
                    .ok()
                    .filter(|_| programs.len() > 1)
                {
                    let (count, ms) = drip.split_once(':').expect("MOCK_BENCH_DRIP");
                    let count: u32 = count.parse().expect("MOCK_BENCH_DRIP");
                    let ms: u64 = ms.parse().expect("MOCK_BENCH_DRIP");
                    let row = mock_benchmark_row(&backend, &programs[0], "");
                    for _ in 0..count {
                        std::thread::sleep(Duration::from_millis(ms));
                        let frame = WorkerResponse::BenchmarkProgress {
                            entry: row.clone(),
                            program_index: 1,
                            total_programs: programs.len() as u32,
                        };
                        // The miner may stop reading and end this worker: no panic then.
                        if write_message(&mut stdout, &frame).is_err() {
                            std::process::exit(0);
                        }
                    }
                    loop {
                        std::thread::sleep(Duration::from_secs(3600));
                    }
                }
                let resp = if fail_on == "benchmark" {
                    WorkerResponse::Error {
                        request_id: 0,
                        kind: zkminer_prover_protocol::types::ErrorKind::ProofFailed,
                        message: fail_message.clone(),
                    }
                } else if oom_at_cap {
                    WorkerResponse::Error {
                        request_id: 0,
                        kind: ErrorKind::ResourceExhausted,
                        message: "mock: an SP1 benchmark ran out of GPU memory at this shard size"
                            .to_string(),
                    }
                } else {
                    WorkerResponse::BenchmarkResult {
                        results: mock_benchmark_rows(&backend, &programs),
                    }
                };
                write_message(&mut stdout, &resp).unwrap();
            }

            WorkerCommand::Prove {
                request_id,
                elf: _,
                input_data: _,
                po2,
                program_id: _,
                witness,
                measured: _,
                output,
            } => {
                if std::env::var_os("MOCK_SERVER_OOM").is_some() {
                    if limit_own_cgroup_memory(256 * 1024 * 1024).is_err() {
                        std::process::exit(99);
                    }
                    let _ = std::process::Command::new(std::env::current_exe().unwrap())
                        .env("MOCK_BE_MEMORY_HOG", "1")
                        .stdout(std::process::Stdio::null())
                        .status();
                }
                if (crash_on == "prove" || crash_on == "both") && crash_due() {
                    std::process::exit(crash_code);
                }
                match std::env::var("MOCK_PIPE_HOLDER").as_deref() {
                    Ok("exit") => {
                        start_pipe_holder();
                        std::process::exit(1);
                    }
                    Ok("hang") => {
                        start_pipe_holder();
                        loop {
                            std::thread::sleep(Duration::from_secs(3600));
                        }
                    }
                    Ok(other) => panic!("MOCK_PIPE_HOLDER={other}"),
                    Err(_) => {}
                }
                if std::env::var_os("MOCK_LOCK_SELF").is_some() {
                    lock_self();
                }
                if hang_on == "prove" || hang_on == "both" {
                    loop {
                        std::thread::sleep(Duration::from_secs(3600));
                    }
                }
                std::thread::sleep(prove_delay);
                record(format!("prove cap={}", cap.as_deref().unwrap_or("none")));
                if fail_on == "prove" {
                    // As the SP1 worker marks a refusal while paused before it sends it (ZS11).
                    if let Some(path) = std::env::var_os("MOCK_REFUSED_FILE") {
                        let marker = zkminer_prover::sp1_metal_coexist::Marker {
                            kind: zkminer_prover::sp1_metal_coexist::Kind::Refused,
                            pid: std::process::id(),
                            at: zkminer_prover::sp1_metal_coexist::now_unix()
                                .as_secs()
                                .max(1),
                            bytes: 0,
                            what: request_id.to_string(),
                        };
                        zkminer_prover::sp1_metal_coexist::write(
                            std::path::Path::new(&path),
                            &marker,
                        )
                        .unwrap();
                    }
                    let resp = WorkerResponse::Error {
                        request_id,
                        kind: zkminer_prover_protocol::types::ErrorKind::Internal,
                        message: fail_message.clone(),
                    };
                    write_message(&mut stdout, &resp).unwrap();
                    continue;
                }
                if let Ok(flood) = std::env::var("MOCK_PROVE_FLOOD") {
                    use zkminer_prover_protocol::{ProveStage, StageReport};
                    let (kind, count) = flood.split_once(':').expect("MOCK_PROVE_FLOOD");
                    let count: u32 = count.parse().expect("MOCK_PROVE_FLOOD");
                    for i in 1..=count {
                        let frame = match kind {
                            "unexpected" => WorkerResponse::WarmupDone {
                                request_id,
                                summary: "x".repeat(1 << 20),
                                groth16_helper: false,
                            },
                            "stage" | "changes" => WorkerResponse::ProveStage {
                                request_id,
                                report: StageReport {
                                    stage: if kind == "changes" && i % 2 == 0 {
                                        ProveStage::Finish
                                    } else {
                                        ProveStage::Prove
                                    },
                                    done: i,
                                    total: count,
                                    total_final: true,
                                },
                            },
                            other => panic!("MOCK_PROVE_FLOOD={other}"),
                        };
                        // The miner may stop reading and end this worker: no panic then.
                        if write_message(&mut stdout, &frame).is_err() {
                            std::process::exit(0);
                        }
                    }
                }
                let oom = oom_at_cap;
                let proved_before = proves;
                proves += 1;
                let error_kind = match std::env::var("MOCK_PROVE_ERROR_KIND").as_deref() {
                    Ok(_) if proved_before < prove_error_after => None,
                    Ok("resource_exhausted") => Some(ErrorKind::ResourceExhausted),
                    Ok("proof_failed") => Some(ErrorKind::ProofFailed),
                    Ok("invalid_input") => Some(ErrorKind::InvalidInput),
                    Ok("program_mismatch") => Some(ErrorKind::ProgramMismatch),
                    Ok(other) => panic!("MOCK_PROVE_ERROR_KIND={other}"),
                    Err(_) => oom.then_some(ErrorKind::ResourceExhausted),
                };
                if let Some(kind) = error_kind {
                    let resp = WorkerResponse::Error {
                        request_id,
                        kind,
                        message: std::env::var("MOCK_PROVE_ERROR_MESSAGE")
                            .unwrap_or_else(|_| "mock: out of GPU memory".to_string()),
                    };
                    write_message(&mut stdout, &resp).unwrap();
                    continue;
                }
                // A witness proof whose run did not reproduce its bundle: what the run committed is the
                // input path's bytes, so a test sees the bundle reached the worker.
                if let Some(w) = witness
                    .as_ref()
                    .filter(|_| std::env::var_os("MOCK_WITNESS_DIVERGE").is_some())
                {
                    let resp = WorkerResponse::JournalDiverged {
                        request_id,
                        journal: w.input_path.as_bytes().to_vec(),
                        journal_len: w.input_path.len() as u32,
                        journal_sha256: w.expect_journal_sha256.map(|b| !b),
                        exit_kind: zkminer_prover_protocol::GUEST_EXIT_HALTED,
                        exit_code: 0,
                        cycles: w.w_len,
                    };
                    write_message(&mut stdout, &resp).unwrap();
                    continue;
                }
                // 1,000 cycles, plus the segment size asked for, so a test can see which arrived. A
                // proof asked to end in the Keccak STARK stage's input (`output`, protocol 20) returns
                // a stand-in succinct receipt (`MOCK_SUCCINCT_HEX`, default `mock succinct`), and the
                // single leg no Groth16 seal, as the risc0 worker answers.
                let succinct = output.wants_succinct().then(|| {
                    Some(hex_env("MOCK_SUCCINCT_HEX"))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| b"mock succinct".to_vec())
                });
                let mut seal = if output.wants_groth16() {
                    seal.clone()
                } else {
                    Vec::new()
                };
                // As an SP1 worker proves a nonce-marker job: its seal carries the nonce word.
                if let (Some(limbs), Some(word)) = (
                    witness.as_ref().and_then(|w| w.proof_nonce),
                    seal.get_mut(68..100),
                ) {
                    let n = limbs
                        .iter()
                        .enumerate()
                        .fold(0u128, |n, (i, l)| n | (u128::from(*l) << (31 * (3 - i))));
                    word.fill(0);
                    word[16..].copy_from_slice(&n.to_be_bytes());
                }
                let resp = WorkerResponse::ProofResult {
                    request_id,
                    journal: journal.clone(),
                    seal,
                    duration_secs: 0.01,
                    cycles: 1000 + u64::from(po2.unwrap_or(0)),
                    succinct,
                };
                write_message(&mut stdout, &resp).unwrap();
            }

            // Measures nothing: answers like a guest of 1,000 cycles (plus the segment size asked
            // for, so a test can see which arrived) that commits `journal`, so a caller sees a
            // well-formed reply rather than a hang.
            WorkerCommand::Execute {
                request_id, po2, ..
            } => {
                if (crash_on == "execute" || crash_on == "both") && crash_due() {
                    std::process::exit(crash_code);
                }
                set_up();
                #[cfg(unix)]
                if let Ok(name) = std::env::var("MOCK_HOLD_SHM") {
                    hold_shm(&name);
                }
                if hang_on == "execute" || hang_on == "both" {
                    // Hang forever — simulating an in-flight measurement that holds its slot and its
                    // ledger reservations until it is SIGKILLed (by the measure watchdog, or by a
                    // committed proof preempting it). Lets a test hold a measurement in flight
                    // deterministically. The sleep loop is interruptible only by the signal.
                    loop {
                        std::thread::sleep(Duration::from_secs(3600));
                    }
                }
                let lies = lie_after.is_some_and(|n| executes >= n);
                executes += 1;
                let resp = WorkerResponse::ExecuteResult {
                    request_id,
                    cycles: if lies {
                        1
                    } else {
                        1000 + u64::from(po2.unwrap_or(0))
                    },
                    duration_secs: 0.01,
                    journal_len: journal.len() as u64,
                    peak_host_bytes: 0,
                    journal: Some(journal.clone()),
                    host_entropy_reads: match std::env::var("MOCK_HOST_ENTROPY_READS") {
                        Ok(v) if v == "unknown" => None,
                        Ok(v) => Some(v.trim().parse().expect("MOCK_HOST_ENTROPY_READS")),
                        Err(_) => Some(0),
                    },
                    user_cycles: Some(1000),
                    keccak_cycles: Some(0),
                    sp1_check: None,
                };
                write_message(&mut stdout, &resp).unwrap();
            }

            // SP1's deep check (protocol 26), as a measurement of 1,000 cycles whose deeper layers
            // passed: the full check when it was asked for, the precompile layer otherwise. Crashes
            // and hangs as `Execute` does.
            WorkerCommand::Sp1DeepCheck {
                request_id,
                request,
                ..
            } => {
                if (crash_on == "execute" || crash_on == "both") && crash_due() {
                    std::process::exit(crash_code);
                }
                set_up();
                if hang_on == "execute" || hang_on == "both" {
                    loop {
                        std::thread::sleep(Duration::from_secs(3600));
                    }
                }
                use zkminer_prover_protocol::sp1_check::{FullCheckOutcome, Sp1CheckSummary};
                let resp = WorkerResponse::ExecuteResult {
                    request_id,
                    cycles: 1000,
                    duration_secs: 0.01,
                    journal_len: journal.len() as u64,
                    peak_host_bytes: 0,
                    journal: Some(journal.clone()),
                    host_entropy_reads: Some(0),
                    user_cycles: Some(1000),
                    keccak_cycles: Some(0),
                    sp1_check: Some(Sp1CheckSummary {
                        identity: "mock/deep".to_string(),
                        precompile_capped: false,
                        precompile_events: 0,
                        full_check: if request.full_check_cpu_secs > 0 {
                            FullCheckOutcome::Passed
                        } else {
                            FullCheckOutcome::NotAsked
                        },
                        tiers: Vec::new(),
                        check_secs: 0.01,
                        full_check_secs: 0.0,
                        threads: 1,
                        precompile_checked: request.precompile_check,
                        deep: None,
                    }),
                };
                write_message(&mut stdout, &resp).unwrap();
            }

            // Measures nothing either: one segment of 1,000 cycles at whatever po2 was asked for.
            // `MOCK_CALIBRATION_OOM_AT=<po2>`: from that size up, the answer the risc0 worker gives
            // when its HAL's allocation fails (the size does not fit the card).
            WorkerCommand::CalibrateSegmentLimit { request_id, po2 } => {
                if hang_on == "calibrate" {
                    // Hang forever — the watchdog will SIGKILL us
                    loop {
                        std::thread::sleep(Duration::from_secs(3600));
                    }
                }
                let oom_at = std::env::var("MOCK_CALIBRATION_OOM_AT")
                    .ok()
                    .map(|v| v.trim().parse::<u8>().expect("MOCK_CALIBRATION_OOM_AT"));
                let resp = if oom_at.is_some_and(|at| po2 >= at) {
                    WorkerResponse::Error {
                        request_id,
                        kind: ErrorKind::ResourceExhausted,
                        message: format!(
                            "Po2 calibration at po2={po2}: risc0 prover panicked: allocation \
                             failed on evaluated (mock)"
                        ),
                    }
                } else {
                    WorkerResponse::CalibrationResult {
                        request_id,
                        po2,
                        segment_count: 1,
                        total_cycles: 1000,
                        prove_duration_secs: 0.01,
                    }
                };
                write_message(&mut stdout, &resp).unwrap();
            }

            WorkerCommand::Cancel { request_id } => {
                let resp = WorkerResponse::Cancelled { request_id };
                write_message(&mut stdout, &resp).unwrap();
            }

            WorkerCommand::Warmup { request_id } => {
                if crash_on == "warmup" {
                    // A dying worker's last words, which the dispatcher quotes (W10-BFIX).
                    eprintln!("mock worker: crashing on warmup");
                    // What Rust's panic handler prints last, which is not the reason.
                    eprintln!(
                        "note: run with `RUST_BACKTRACE=1` environment variable to display a \
                         backtrace"
                    );
                    std::process::exit(crash_code);
                }
                if let Some(log) = std::env::var_os("MOCK_WARMUP_LOG") {
                    use std::io::Write;
                    let mut f = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(log)
                        .unwrap();
                    writeln!(f, "{}", std::process::id()).unwrap();
                }
                if hang_on == "warmup" {
                    // Hang forever — the watchdog will SIGKILL us
                    loop {
                        std::thread::sleep(Duration::from_secs(3600));
                    }
                }
                set_up();
                let resp = if fail_on == "warmup" {
                    WorkerResponse::Error {
                        request_id,
                        kind: zkminer_prover_protocol::types::ErrorKind::ProofFailed,
                        message: fail_message.clone(),
                    }
                } else {
                    WorkerResponse::WarmupDone {
                        request_id,
                        summary: "nothing to warm up".to_string(),
                        groth16_helper: false,
                    }
                };
                write_message(&mut stdout, &resp).unwrap();
            }

            // Derives nothing: answers keccak256 of the ELF, so a test can tell ELFs apart and serve a
            // matching (or deliberately mismatching) programId. `MOCK_PROGRAM_ID_FAIL=1` refuses the
            // ELF, as a worker does one its SDK cannot parse.
            WorkerCommand::ProgramId { request_id, elf } => {
                if crash_on == "program_id" {
                    std::process::exit(1);
                }
                if hang_on == "program_id" {
                    loop {
                        std::thread::sleep(Duration::from_secs(3600));
                    }
                }
                set_up();
                let resp = if std::env::var_os("MOCK_PROGRAM_ID_FAIL").is_some() {
                    WorkerResponse::Error {
                        request_id,
                        kind: zkminer_prover_protocol::types::ErrorKind::InvalidInput,
                        message: "mock: this ELF does not parse".to_string(),
                    }
                } else {
                    WorkerResponse::ProgramIdResult {
                        request_id,
                        program_id: alloy_primitives::keccak256(&elf).0,
                        duration_secs: 0.01,
                    }
                };
                write_message(&mut stdout, &resp).unwrap();
            }

            // `MOCK_PQ_UNIT`: a Keccak STARK CPU unit (see the module docs).
            WorkerCommand::PqParams { request_id } if !pq_unit.is_empty() => {
                let resp = WorkerResponse::PqParamsResult {
                    request_id,
                    pq_params: MOCK_PQ_PARAMS,
                };
                write_message(&mut stdout, &resp).unwrap();
            }
            WorkerCommand::Rewrap { request_id, .. } if !pq_unit.is_empty() => {
                record(format!("rewrap pid={}", std::process::id()));
                std::thread::sleep(rewrap_delay);
                let mut grind_on_gpu = false;
                match pq_unit.as_str() {
                    "hang" => loop {
                        std::thread::sleep(Duration::from_secs(3600));
                    },
                    "refuse" => {
                        let resp = WorkerResponse::Error {
                            request_id,
                            kind: ErrorKind::InvalidInput,
                            message: "mock: the receipt does not verify".to_string(),
                        };
                        write_message(&mut stdout, &resp).unwrap();
                        continue;
                    }
                    "grind" => {
                        let ask = WorkerResponse::GrindNeeded {
                            request_id,
                            state: [7; 32],
                            bits: 8,
                            start: 0,
                        };
                        write_message(&mut stdout, &ask).unwrap();
                        match read_message::<_, WorkerCommand>(&mut stdin) {
                            Ok(WorkerCommand::GrindNonce { nonce, .. }) => {
                                record(format!("grind nonce={nonce:?}"));
                                grind_on_gpu = nonce.is_some();
                            }
                            _ => break,
                        }
                    }
                    _ => {}
                }
                let resp = WorkerResponse::RewrapResult {
                    request_id,
                    stark_receipt: b"mock keccak receipt".to_vec(),
                    stage_secs: rewrap_delay.as_secs_f64(),
                    grind_secs: 0.0,
                    grind_on_gpu,
                };
                write_message(&mut stdout, &resp).unwrap();
            }
            WorkerCommand::Grind { .. } if hang_on == "grind" => loop {
                std::thread::sleep(Duration::from_secs(3600));
            },
            // Otherwise the mock is not a Keccak STARK CPU unit, nor a card that grinds.
            WorkerCommand::PqParams { request_id }
            | WorkerCommand::Rewrap { request_id, .. }
            | WorkerCommand::Grind { request_id, .. }
            | WorkerCommand::GrindNonce { request_id, .. } => {
                let resp = WorkerResponse::Error {
                    request_id,
                    kind: zkminer_prover_protocol::types::ErrorKind::InvalidInput,
                    message: "mock: no Keccak STARK stage".to_string(),
                };
                write_message(&mut stdout, &resp).unwrap();
            }

            WorkerCommand::Shutdown => break,
        }
    }
}

/// Map a new `/dev/shm/<name>` shared, touch it, and keep it mapped for good. Named only once it is
/// mapped, so that a test that sees the name knows a kill will find the mapping.
#[cfg(unix)]
fn hold_shm(name: &str) {
    use std::os::fd::AsRawFd;
    const LEN: usize = 1024 * 1024;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(format!("/dev/shm/{name}.partial"))
        .expect("create the /dev/shm file");
    file.set_len(LEN as u64).expect("size the /dev/shm file");
    let mapped = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            LEN,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    assert_ne!(mapped, libc::MAP_FAILED, "map the /dev/shm file");
    unsafe { std::ptr::write_bytes(mapped as *mut u8, 1, LEN) };
    std::fs::rename(
        format!("/dev/shm/{name}.partial"),
        format!("/dev/shm/{name}"),
    )
    .expect("name the /dev/shm file");
}

/// Lower `memory.max` of the cgroup this process is in, and read it back.
#[cfg(not(windows))]
fn limit_own_cgroup_memory(bytes: u64) -> io::Result<()> {
    let own = std::fs::read_to_string("/proc/self/cgroup")?;
    let relative = own
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or(io::ErrorKind::NotFound)?;
    let file = format!("/sys/fs/cgroup{}/memory.max", relative.trim());
    std::fs::write(&file, bytes.to_string())?;
    if std::fs::read_to_string(&file)?.trim() != bytes.to_string() {
        return Err(io::ErrorKind::Other.into());
    }
    Ok(())
}

/// Windows has no cgroups (and a path rooted at `/` there is a file at the current drive's root).
#[cfg(windows)]
fn limit_own_cgroup_memory(_bytes: u64) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// The bytes of a hex environment variable (an optional `0x` prefix allowed); empty when unset.
fn hex_env(name: &str) -> Vec<u8> {
    let Ok(v) = std::env::var(name) else {
        return Vec::new();
    };
    let v = v.trim().trim_start_matches("0x");
    assert!(v.len() % 2 == 0, "{name} has an odd number of hex digits");
    (0..v.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&v[i..i + 2], 16).unwrap_or_else(|_| panic!("{name} is not hex"))
        })
        .collect()
}

/// One made-up row for `p`: 1M cycles in 1 s, but for what `lie` (`MOCK_BENCH_LIE`) says of it.
fn mock_benchmark_row(
    backend: &str,
    p: &zkminer_prover_protocol::BenchmarkProgramSpec,
    lie: &str,
) -> zkminer_prover_protocol::BenchmarkEntry {
    zkminer_prover_protocol::BenchmarkEntry {
        program_name: p.name.clone(),
        prover_backend: if lie == "backend" { "sp1" } else { backend }.to_string(),
        cycles: 1_000_000,
        duration_secs: 1.0,
        throughput: if lie == "rate" { 1e30 } else { 1_000_000.0 },
        weight: p.weight,
        precompile: p.precompile,
        wrap_secs: p
            .measure_wrap
            .then_some(if lie == "wrap" { 8.5e18 } else { 0.5 }),
        power_state: None,
    }
}

/// The rows `MOCK_BENCH_ROWS` / `MOCK_BENCH_DROP` ask for (see the module docs), as
/// `MOCK_BENCH_LIE` has them.
fn mock_benchmark_rows(
    backend: &str,
    programs: &[zkminer_prover_protocol::BenchmarkProgramSpec],
) -> Vec<zkminer_prover_protocol::BenchmarkEntry> {
    if std::env::var("MOCK_BENCH_ROWS").as_deref() != Ok("all") {
        return Vec::new();
    }
    let drop = std::env::var("MOCK_BENCH_DROP").unwrap_or_default();
    let dropped: Vec<&str> = drop.split(',').map(str::trim).collect();
    let lie = std::env::var("MOCK_BENCH_LIE").unwrap_or_default();
    let mut rows: Vec<_> = programs
        .iter()
        .filter(|p| !dropped.contains(&p.name.as_str()))
        .map(|p| mock_benchmark_row(backend, p, &lie))
        .collect();
    if let Some(mut again) = rows.first().cloned() {
        match lie.as_str() {
            "twice" => rows.push(again),
            "extra" => {
                again.program_name = "not-asked-for".to_string();
                rows.push(again);
            }
            _ => {}
        }
    }
    rows
}
