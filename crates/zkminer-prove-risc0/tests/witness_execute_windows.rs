//! Windows: the CPU worker's one-shot witness execute (`--witness-execute`) in its real sandbox,
//! launched as the miner launches it (`zkminer_prover::witness_exec::run_witness_execute`: the
//! execute worker's AppContainer and job object, the request, response and `W` as inherited
//! handles named on argv), on the real fibonacci guest (`--export-guest`), which reads its `n` from
//! the input and commits `fib(n)`.
//!
//! The worker must be built with its guests (`ZKMINER_RISC0_GUESTS_DIR`, rzup does not run on
//! Windows); a release build executes in seconds:
//!
//! ```text
//! ZKMINER_RISC0_GUESTS_DIR=<dir> cargo test --release -p zkminer-prove-risc0 --features cpu \
//!     --test witness_execute_windows
//! ```
#![cfg(all(windows, feature = "cpu"))]

use std::fs::File;
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zkminer_prover::witness_exec::{
    run_witness_execute, witness_execute_build, ExecSpec, WitnessExecError,
};
use zkminer_prover_protocol::{
    sys_rand::risc0_seed, WitnessExecuteFailure, WitnessExecuteRequest, WitnessExecuteResponse,
    GUEST_EXIT_HALTED, WITNESS_EXECUTE_ARG, WITNESS_EXECUTE_BUILD_ARG, WITNESS_EXECUTE_HANDLES_ARG,
};

const WORKER: &str = env!("CARGO_BIN_EXE_zkminer-prove-risc0-cpu");

/// The job's committed-memory cap unless a test says otherwise: committed, not resident, so above
/// the 512 MiB the Linux test gives `memory.max`.
const MEMORY_MAX: u64 = 1 << 30;
const TIMEOUT: Duration = Duration::from_secs(120);

/// The worker's fibonacci guest and its image id, as `--export-guest` writes and prints them.
fn fibonacci() -> &'static (Vec<u8>, [u8; 32]) {
    static GUEST: OnceLock<(Vec<u8>, [u8; 32])> = OnceLock::new();
    GUEST.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fibonacci.elf");
        let out = Command::new(WORKER)
            .args(["--export-guest", "fibonacci"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let printed = String::from_utf8(out.stdout).unwrap();
        let hex = printed.trim().trim_start_matches("0x");
        let id: Vec<u8> = (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let elf = std::fs::read(&path).unwrap();
        assert!(
            !elf.is_empty(),
            "the worker was built without its guests (ZKMINER_RISC0_GUESTS_DIR)"
        );
        (elf, id.try_into().unwrap())
    })
}

fn fib(n: u32) -> u64 {
    let (mut a, mut b) = (0u64, 1u64);
    for _ in 0..n {
        (a, b) = (b, a.wrapping_add(b));
    }
    a
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Where [`job`] keeps `w`: named by its hash, so two jobs in one directory never share a file.
fn w_path(dir: &Path, w: &[u8]) -> PathBuf {
    let hex: String = sha256(w).iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("w-{hex}.bin"))
}

/// `W` in a file opened read-only, and the request for it.
fn job(
    dir: &Path,
    w: &[u8],
    prefix: &[u8],
    po2s: &[u8],
    seed: [u8; 32],
) -> (File, WitnessExecuteRequest) {
    let path = w_path(dir, w);
    std::fs::write(&path, w).unwrap();
    let req = WitnessExecuteRequest {
        elf: fibonacci().0.clone(),
        prefix: prefix.to_vec(),
        w_len: w.len() as u64,
        input_sha256: sha256(&[prefix, w].concat()),
        sys_rand_seed: seed,
        po2s: po2s.to_vec(),
        keccak_po2: 17,
        max_cycles: None,
    };
    (File::open(&path).unwrap(), req)
}

/// Every start goes through here: this process is not the miner, so it says it has no secrets for
/// the sandbox's guard to look at (the real `~/.zkminer` is left alone).
fn spec(name: &str) -> ExecSpec {
    zkminer_prover::windows_sandbox::test_no_secrets_to_protect();
    ExecSpec {
        name: format!("wexec-{name}-{}", std::process::id()),
        memory_max: MEMORY_MAX,
        cpu_weight: 2,
    }
}

fn run(
    name: &str,
    w: &File,
    req: &WitnessExecuteRequest,
) -> Result<WitnessExecuteResponse, WitnessExecError> {
    run_witness_execute(
        Path::new(WORKER),
        spec(name),
        req,
        w.as_handle(),
        TIMEOUT,
        &AtomicBool::new(false),
    )
}

fn exit_failure(e: &WitnessExecError) -> Option<WitnessExecuteFailure> {
    match e {
        WitnessExecError::Exit { failure, .. } => *failure,
        _ => None,
    }
}

/// Cycles and the journal at each po2; the journal is the same at every one; the image id is the
/// guest's; and a job with the journal prefix reads the prefix first.
#[test]
fn executes_at_every_po2_in_the_sandbox() {
    let dir = tempfile::tempdir().unwrap();
    // ~400k cycles: several segments at po2 16, one at 20.
    let n = 40_000u32;
    let (w, req) = job(dir.path(), &n.to_le_bytes(), &[], &[16, 18, 20], [1; 32]);
    let started = Instant::now();
    let resp =
        run("po2s", &w, &req).unwrap_or_else(|e| panic!("{e}\n{}", e.log_tail().unwrap_or("")));
    eprintln!("three po2s in {:.2}s", started.elapsed().as_secs_f64());
    assert_eq!(resp.image_id, fibonacci().1, "the guest's image id");
    assert_eq!(resp.results.len(), 3);
    let journal = fib(n).to_le_bytes();
    for (r, po2) in resp.results.iter().zip([16, 18, 20]) {
        assert_eq!(r.po2, po2);
        assert_eq!((r.exit_kind, r.exit_code), (GUEST_EXIT_HALTED, 0));
        assert_eq!(r.journal, journal, "po2 {po2}");
        assert_eq!((r.journal_len, r.journal_sha256), (8, sha256(&journal)));
        assert!(r.segment_bytes > 0 && r.peak_host_bytes > 0, "{r:?}");
        eprintln!(
            "po2 {po2}: {} cycles, {} segment bytes, peak working set {} MiB",
            r.cycles,
            r.segment_bytes,
            r.peak_host_bytes >> 20
        );
    }
    let [a, b, c] = [0, 1, 2].map(|i| resp.results[i].cycles);
    assert!(a > 1 << 16, "several segments at 16: {a}");
    assert!(
        c.is_power_of_two() && c <= 1 << 20,
        "one segment at 20: {c}"
    );
    assert!(b >= c / 2, "{b} {c}");
    assert!(resp.results[0].segment_bytes > resp.results[2].segment_bytes);

    // The 64-byte prefix comes first: fibonacci reads its n from the prefix's first word.
    let mut prefix = [0u8; 64];
    prefix[..4].copy_from_slice(&12u32.to_le_bytes());
    let (w, req) = job(
        dir.path(),
        b"W after the prefix",
        &prefix,
        &[16, 22],
        [1; 32],
    );
    let resp = run("prefix", &w, &req).unwrap();
    assert!(resp
        .results
        .iter()
        .all(|r| r.journal == 144u64.to_le_bytes()));
}

/// The build handshake (`--witness-execute --build`) names exactly the build every response of the
/// binary names, without a request, a `W` or a guest.
#[test]
fn the_build_handshake_names_the_responses_build() {
    let build = witness_execute_build(Path::new(WORKER), spec("build"), TIMEOUT)
        .unwrap_or_else(|e| panic!("{e}\n{}", e.log_tail().unwrap_or("")));
    assert!(build.sdk_version.starts_with("risc0-zkvm "), "{build:?}");
    let dir = tempfile::tempdir().unwrap();
    let (w, req) = job(dir.path(), &10u32.to_le_bytes(), &[], &[16], [1; 32]);
    let resp = run("build-then", &w, &req).unwrap();
    assert_eq!(
        (resp.sdk_version, resp.worker_version),
        (build.sdk_version, build.worker_version)
    );
}

/// An input that is not the request's is refused with its typed exit code, before any execution.
#[test]
fn a_wrong_input_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (w, mut req) = job(dir.path(), &10u32.to_le_bytes(), &[], &[20], [1; 32]);
    req.input_sha256[0] ^= 1;
    let e = run("hash", &w, &req).unwrap_err();
    assert_eq!(
        exit_failure(&e),
        Some(WitnessExecuteFailure::InputMismatch),
        "{e}"
    );
    req.input_sha256[0] ^= 1;
    req.w_len += 1;
    let e = run("len", &w, &req).unwrap_err();
    assert_eq!(
        exit_failure(&e),
        Some(WitnessExecuteFailure::InputMismatch),
        "{e}"
    );
    req.w_len -= 1;
    req.prefix = vec![0; 64];
    let e = run("prefix", &w, &req).unwrap_err();
    assert_eq!(
        exit_failure(&e),
        Some(WitnessExecuteFailure::InputMismatch),
        "{e}"
    );
}

/// The seed is the request's, and the guest's journal does not depend on it when it reads no
/// randomness.
#[test]
fn the_seed_is_the_requests() {
    let dir = tempfile::tempdir().unwrap();
    let w = 1000u32.to_le_bytes();
    let seed_a = risc0_seed(&fibonacci().1, &sha256(&w));
    let (f, req_a) = job(dir.path(), &w, &[], &[16, 20], seed_a);
    let a = run("seed-a", &f, &req_a).unwrap();
    let req_b = WitnessExecuteRequest {
        sys_rand_seed: [0xa5; 32],
        ..req_a.clone()
    };
    let b = run("seed-b", &f, &req_b).unwrap();
    for (x, y) in a.results.iter().zip(&b.results) {
        assert_eq!(
            (&x.journal, x.journal_sha256, x.cycles),
            (&y.journal, y.journal_sha256, y.cycles)
        );
    }
    assert_eq!(a.results[0].journal, fib(1000).to_le_bytes());
}

/// The typed failures: an ELF risc0 refuses, a cycle cap, a malformed request, a writable W; a
/// delete-on-close file behind a read-only handle (what the miner hands out) is accepted.
#[test]
fn failures_are_typed_by_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let input = 40_000u32.to_le_bytes();
    let (w, req) = job(dir.path(), &input, &[], &[16], [1; 32]);

    let bad_elf = WitnessExecuteRequest {
        elf: b"\x7fELF but no program".to_vec(),
        ..req.clone()
    };
    let e = run("elf", &w, &bad_elf).unwrap_err();
    assert_eq!(
        exit_failure(&e),
        Some(WitnessExecuteFailure::InvalidElf),
        "{e}"
    );
    eprintln!("bad ELF, log tail: {:?}", e.log_tail());

    let capped = WitnessExecuteRequest {
        max_cycles: Some(1 << 17),
        ..req.clone()
    };
    let e = run("cap", &w, &capped).unwrap_err();
    assert_eq!(
        exit_failure(&e),
        Some(WitnessExecuteFailure::CycleLimit),
        "{e}"
    );

    let bad_po2 = WitnessExecuteRequest {
        po2s: vec![15],
        ..req.clone()
    };
    let e = run("po2", &w, &bad_po2).unwrap_err();
    assert_eq!(
        exit_failure(&e),
        Some(WitnessExecuteFailure::BadRequest),
        "{e}"
    );

    // W must not be writable: a handle with write access, or only with delete access, is refused.
    let path = w_path(dir.path(), &input);
    let writable = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let e = run("rw", &writable, &req).unwrap_err();
    assert_eq!(
        exit_failure(&e),
        Some(WitnessExecuteFailure::BadRequest),
        "{e}"
    );
    let deletable = std::fs::OpenOptions::new()
        .access_mode(
            0x8000_0000 /* GENERIC_READ */ | 0x0001_0000, /* DELETE */
        )
        .share_mode(7)
        .open(&path)
        .unwrap();
    let e = run("delete", &deletable, &req).unwrap_err();
    assert_eq!(
        exit_failure(&e),
        Some(WitnessExecuteFailure::BadRequest),
        "{e}"
    );

    // A delete-on-close file reopened read-only, its writable handle closed.
    let temp = dir.path().join("w-temp.bin");
    let mut owner = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .access_mode(0xC000_0000 /* GENERIC_READ | GENERIC_WRITE */ | 0x0001_0000)
        .share_mode(1 | 4 /* FILE_SHARE_READ | FILE_SHARE_DELETE */)
        .custom_flags(0x0400_0000 /* FILE_FLAG_DELETE_ON_CLOSE */)
        .open(&temp)
        .unwrap();
    owner.write_all(&input).unwrap();
    let ro = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(7)
        .open(&temp)
        .unwrap();
    drop(owner);
    let resp =
        run("temp", &ro, &req).unwrap_or_else(|e| panic!("{e}\n{}", e.log_tail().unwrap_or("")));
    assert_eq!(resp.results[0].journal, fib(40_000).to_le_bytes());
    drop(ro);
    assert!(!temp.exists(), "deleted with its last handle");
}

/// The launcher's other outcomes, from the real worker: the timeout kills the job, and a memory cap
/// the input cannot fit in is an OOM.
#[test]
fn a_timeout_and_an_oom_are_their_own_errors() {
    let dir = tempfile::tempdir().unwrap();
    // Billions of cycles: far past a one-second budget.
    let (w, req) = job(dir.path(), &u32::MAX.to_le_bytes(), &[], &[20], [1; 32]);
    let started = Instant::now();
    let never = AtomicBool::new(false);
    let e = run_witness_execute(
        Path::new(WORKER),
        spec("timeout"),
        &req,
        w.as_handle(),
        Duration::from_secs(1),
        &never,
    )
    .unwrap_err();
    assert!(matches!(e, WitnessExecError::Timeout { .. }), "{e}");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "killed promptly: {:?}",
        started.elapsed()
    );

    // 64 MiB of W into a 32 MiB job.
    let big = vec![7u8; 64 << 20];
    let (w, req) = job(dir.path(), &big, &[], &[20], [1; 32]);
    let small = ExecSpec {
        memory_max: 32 << 20,
        ..spec("oom")
    };
    let e = run_witness_execute(
        Path::new(WORKER),
        small,
        &req,
        w.as_handle(),
        TIMEOUT,
        &never,
    )
    .unwrap_err();
    assert!(
        matches!(e, WitnessExecError::OomKilled { .. }),
        "{e}\n{}",
        e.log_tail().unwrap_or("")
    );
}

/// `cancel` (the pipeline's abort token) kills the running worker's job promptly, and reads as the
/// kill it is (signal 9, as `cgroup.kill` on Linux).
#[test]
fn cancel_kills_the_running_worker() {
    let dir = tempfile::tempdir().unwrap();
    let (w, req) = job(dir.path(), &u32::MAX.to_le_bytes(), &[], &[20], [1; 32]);
    let cancel = Arc::new(AtomicBool::new(false));
    let setter = {
        let cancel = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            cancel.store(true, Ordering::SeqCst);
            Instant::now()
        })
    };
    let e = run_witness_execute(
        Path::new(WORKER),
        spec("cancel"),
        &req,
        w.as_handle(),
        TIMEOUT,
        &cancel,
    )
    .unwrap_err();
    let returned = Instant::now();
    let cancelled = setter.join().unwrap();
    assert!(
        matches!(e, WitnessExecError::Signaled { signal: 9, .. }),
        "{e}"
    );
    assert!(
        returned.duration_since(cancelled) < Duration::from_secs(5),
        "{:?}",
        returned.duration_since(cancelled)
    );
}

/// Outside an AppContainer the worker refuses before it reads anything ([`WitnessExecuteFailure::Sandbox`]),
/// as it does on Linux when it cannot restrict itself.
#[test]
fn the_worker_refuses_to_run_outside_its_sandbox() {
    for args in [
        &[WITNESS_EXECUTE_ARG, WITNESS_EXECUTE_HANDLES_ARG, "1,2,3"][..],
        &[
            WITNESS_EXECUTE_ARG,
            "--build",
            WITNESS_EXECUTE_HANDLES_ARG,
            "1",
        ],
    ] {
        let out = Command::new(WORKER)
            .args(args)
            .env_remove("ZKMINER_TEST_WITNESS_EXECUTE_UNSANDBOXED")
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(WitnessExecuteFailure::Sandbox.code()),
            "{args:?}"
        );
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("AppContainer"));
    }
}

/// In its AppContainer but in a job with no memory cap (not as the launcher starts it), the worker
/// refuses as it does outside one, before it reads anything.
#[test]
fn the_worker_refuses_to_run_outside_a_confining_job() {
    use std::io::Read;
    use std::os::windows::io::AsRawHandle;
    use zkminer_witness_winsandbox as ws;

    ws::grant_program_once(Path::new(WORKER), ws::Role::ExecuteWorker).unwrap();
    let (mut said_read, said_write) = std::io::pipe().unwrap();
    let (_response_read, response_write) = std::io::pipe().unwrap();
    let child = ws::spawn_with_stderr(
        Path::new(WORKER),
        ws::Role::ExecuteWorker,
        ws::Limits {
            memory_bytes: None,
            active_processes: 1,
            cpu_weight: None,
        },
        &[response_write.as_raw_handle()],
        Some(said_write.as_raw_handle()),
        |h| {
            vec![
                WITNESS_EXECUTE_ARG.into(),
                WITNESS_EXECUTE_BUILD_ARG.into(),
                WITNESS_EXECUTE_HANDLES_ARG.into(),
                h[0].to_string().into(),
            ]
        },
    )
    .unwrap();
    drop((said_write, response_write));
    let code = ws::wait_or_kill(&child, TIMEOUT).unwrap();
    let mut said = String::new();
    let _ = said_read.read_to_string(&mut said);
    assert_eq!(
        code,
        Some(WitnessExecuteFailure::Sandbox.code() as u32),
        "{said}"
    );
    assert!(
        said.contains("not confined by the execute worker's job")
            && said.contains("no memory limit"),
        "{said}"
    );
}
