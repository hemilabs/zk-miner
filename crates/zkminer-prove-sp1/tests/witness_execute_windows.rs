//! Windows: the SP1 worker's one-shot witness execute (`--witness-execute`) in its real sandbox,
//! launched as the miner launches it (`zkminer_prover::witness_exec::run_sp1_witness_execute`: the
//! execute worker's AppContainer and job object, the request, response and `W` as inherited
//! handles named on argv), on the fibonacci guest, which reads its `n` from the input and commits
//! `fib(n)`.
//!
//! The worker must be built with its guests (`ZKMINER_SP1_GUESTS_DIR`: Succinct's toolchain has no
//! Windows build) and as the release builds it (the C runtime linked in, so it imports no DLL from
//! its own directory); in release, as a debug SP1 executor is slow:
//!
//! ```text
//! RUSTFLAGS='-C target-cpu=x86-64-v3 -C target-feature=+adx,+crt-static' \
//!   ZKMINER_SP1_GUESTS_DIR=<dir> cargo test --release -p zkminer-prove-sp1 \
//!   --test witness_execute_windows
//! ```
//!
//! No GPU, no server.
#![cfg(windows)]

use std::fs::File;
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zkminer_prover::witness_exec::{
    run_sp1_witness_execute, witness_execute_build, ExecSpec, WitnessExecError,
};
use zkminer_prover_protocol::{
    Sp1WitnessExecuteRequest, Sp1WitnessExecuteResponse, WitnessExecuteFailure,
    WITNESS_EXECUTE_ARG, WITNESS_EXECUTE_HANDLES_ARG,
};

const WORKER: &str = env!("CARGO_BIN_EXE_zkminer-prove-sp1");
const FIBONACCI: &[u8] = include_bytes!(env!("SP1_ELF_fibonacci-sp1-guest"));

/// The job's committed-memory cap unless a test says otherwise. Committed, not resident: SP1's gas
/// pass reserves its trace chunks whole.
const MEMORY_MAX: u64 = 8 << 30;
const TIMEOUT: Duration = Duration::from_secs(300);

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

fn elf() -> Vec<u8> {
    assert!(
        !FIBONACCI.is_empty(),
        "the worker was built without its guests (ZKMINER_SP1_GUESTS_DIR)"
    );
    FIBONACCI.to_vec()
}

/// Where [`job`] keeps `w`: named by its hash, so two jobs in one directory never share a file.
fn w_path(dir: &Path, w: &[u8]) -> PathBuf {
    let hex: String = sha256(w).iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("w-{hex}.bin"))
}

/// `W` in a file opened read-only, and the request for it.
fn job(dir: &Path, w: &[u8], prefix: &[u8]) -> (File, Sp1WitnessExecuteRequest) {
    let path = w_path(dir, w);
    std::fs::write(&path, w).unwrap();
    let req = Sp1WitnessExecuteRequest {
        elf: elf(),
        prefix: prefix.to_vec(),
        w_len: w.len() as u64,
        input_sha256: sha256(&[prefix, w].concat()),
        proof_nonce: None,
        max_cycles: None,
        memory_limit: 24 << 30,
    };
    (File::open(&path).unwrap(), req)
}

/// Every start goes through here: this process is not the miner, so it says it has no secrets for
/// the sandbox's guard to look at (the real `~/.zkminer` is left alone).
fn spec(name: &str) -> ExecSpec {
    zkminer_prover::windows_sandbox::test_no_secrets_to_protect();
    ExecSpec {
        name: format!("wexec-sp1-{name}-{}", std::process::id()),
        memory_max: MEMORY_MAX,
        cpu_weight: 2,
    }
}

fn run(
    name: &str,
    w: &File,
    req: &Sp1WitnessExecuteRequest,
) -> Result<Sp1WitnessExecuteResponse, WitnessExecError> {
    run_sp1_witness_execute(
        Path::new(WORKER),
        spec(name),
        req,
        w.as_handle(),
        TIMEOUT,
        &AtomicBool::new(false),
    )
}

fn ok(r: Result<Sp1WitnessExecuteResponse, WitnessExecError>) -> Sp1WitnessExecuteResponse {
    r.unwrap_or_else(|e| panic!("{e}\n{}", e.log_tail().unwrap_or("")))
}

fn exit_failure(e: &WitnessExecError) -> Option<WitnessExecuteFailure> {
    match e {
        WitnessExecError::Exit { failure, .. } => *failure,
        _ => None,
    }
}

/// What the measure path reports for `input`: the CPU prover's execution, as `run_execute_sp1`
/// runs it, and its `sp1_proving_cost`.
fn measured(input: &[u8]) -> (Vec<u8>, u64) {
    use sp1_sdk::blocking::Prover;
    let cpu = sp1_sdk::blocking::ProverClient::builder().cpu().build();
    let mut stdin = sp1_sdk::SP1Stdin::new();
    stdin.write_slice(input);
    let context = sp1_sdk::SP1ContextBuilder::new().build();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (pv, _, report) = runtime
        .block_on(cpu.inner().execute(FIBONACCI, stdin, context))
        .unwrap();
    let cost = report
        .gas()
        .unwrap_or_else(|| report.total_instruction_count());
    (pv.to_vec(), cost)
}

/// The guest runs in the sandbox, commits fib(n), and costs what the measure path measures; a job
/// with the journal prefix reads the prefix first; the proof nonce does not change what it commits.
#[test]
fn executes_in_the_sandbox_as_the_measure_path_measures() {
    // The launcher logs each run's peak commit at debug.
    let _ = tracing_subscriber::fmt()
        .with_env_filter("zkminer_prover=debug")
        .with_test_writer()
        .try_init();
    let dir = tempfile::tempdir().unwrap();
    let n = 100_000u32;
    let w = n.to_le_bytes();
    let (f, req) = job(dir.path(), &w, &[]);
    let started = Instant::now();
    let resp = ok(run("fib", &f, &req));
    eprintln!(
        "fib({n}) in {:.2}s: {} cycles, job peak commit {} MiB",
        started.elapsed().as_secs_f64(),
        resp.cycles,
        resp.peak_host_bytes >> 20
    );
    let pv = fib(n).to_le_bytes();
    assert_eq!(resp.exit_code, 0);
    assert_eq!(resp.public_values, pv);
    assert_eq!(
        (resp.public_values_len, resp.public_values_sha256),
        (8, sha256(&pv))
    );
    assert!(resp.peak_host_bytes > 0);
    assert!(resp.sdk_version.starts_with("sp1-sdk "), "{resp:?}");
    let (measured_pv, measured_cost) = measured(&w);
    assert_eq!(resp.public_values, measured_pv);
    assert_eq!(resp.cycles, measured_cost, "the measure path's cost");

    // The 64-byte prefix comes first: fibonacci reads its n from the prefix's first word.
    let mut prefix = [0u8; 64];
    prefix[..4].copy_from_slice(&12u32.to_le_bytes());
    let (f, req) = job(dir.path(), b"W after the prefix", &prefix);
    assert_eq!(
        ok(run("prefix", &f, &req)).public_values,
        144u64.to_le_bytes()
    );

    // Under the proof-nonce marker: W alone, and the nonce, which the guest does not read.
    let (f, mut req) = job(dir.path(), &w, &[]);
    req.proof_nonce = Some([0xdead_beef, 1, 2, u32::MAX]);
    let nonced = ok(run("nonce", &f, &req));
    assert_eq!(nonced.public_values, pv);
}

/// The build handshake (`--witness-execute --build`) names exactly the build every response of the
/// binary names, without a request, a `W` or a guest, within the miner's handshake memory cap.
#[test]
fn the_build_handshake_names_the_responses_build() {
    let small = ExecSpec {
        memory_max: 256 << 20,
        ..spec("build")
    };
    let build = witness_execute_build(Path::new(WORKER), small, TIMEOUT)
        .unwrap_or_else(|e| panic!("{e}\n{}", e.log_tail().unwrap_or("")));
    assert!(build.sdk_version.starts_with("sp1-sdk "), "{build:?}");
    let dir = tempfile::tempdir().unwrap();
    let (w, req) = job(dir.path(), &10u32.to_le_bytes(), &[]);
    let resp = ok(run("build-then", &w, &req));
    assert_eq!(
        (resp.sdk_version, resp.worker_version),
        (build.sdk_version, build.worker_version)
    );
}

/// A RISC-V ELF of one executable segment at `STACK_TOP` (0x7800_0000) holding `code` (little-endian
/// instruction words), entered at its start: no guest toolchain needed.
fn elf_of(code: &[u32]) -> Vec<u8> {
    const VADDR: u64 = 0x7800_0000;
    let text: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut e = Vec::new();
    // ELF64 header: little-endian, version 1, executable, RISC-V.
    e.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    e.extend_from_slice(&2u16.to_le_bytes()); // e_type: ET_EXEC
    e.extend_from_slice(&0xf3u16.to_le_bytes()); // e_machine: EM_RISCV
    e.extend_from_slice(&1u32.to_le_bytes()); // e_version
    e.extend_from_slice(&VADDR.to_le_bytes()); // e_entry
    e.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    e.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    e.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    e.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    e.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    e.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
    e.extend_from_slice(&[0; 6]); // e_shentsize, e_shnum, e_shstrndx
                                  // The one program header: PT_LOAD, R|X, its bytes right after it.
    let offset = 64u64 + 56;
    e.extend_from_slice(&1u32.to_le_bytes()); // p_type
    e.extend_from_slice(&5u32.to_le_bytes()); // p_flags: R|X
    e.extend_from_slice(&offset.to_le_bytes());
    e.extend_from_slice(&VADDR.to_le_bytes()); // p_vaddr
    e.extend_from_slice(&VADDR.to_le_bytes()); // p_paddr
    e.extend_from_slice(&(text.len() as u64).to_le_bytes()); // p_filesz
    e.extend_from_slice(&(text.len() as u64).to_le_bytes()); // p_memsz
    e.extend_from_slice(&4u64.to_le_bytes()); // p_align
    e.extend_from_slice(&text);
    e
}

/// A guest that loops on a register for ever (`addi x29, x29, 1; jal x0, -4`), touching no memory,
/// is stopped at its cap by the executor itself, in seconds: before the pinned SP1 checked the cap
/// only as a gas chunk closed, which such a guest never makes happen, and the execute ran to its
/// wall-clock timeout.
#[test]
fn a_guest_that_touches_no_memory_stops_at_its_cap() {
    let dir = tempfile::tempdir().unwrap();
    let (w, req) = job(dir.path(), &[0u8; 4], &[]);
    let looping = Sp1WitnessExecuteRequest {
        elf: elf_of(&[0x001e_8e93, 0xffdf_f06f]),
        max_cycles: Some(20_000_000),
        ..req
    };
    let started = Instant::now();
    let e = run("register-loop", &w, &looping).unwrap_err();
    eprintln!("register loop: {e} after {:?}", started.elapsed());
    assert_eq!(exit_failure(&e), Some(WitnessExecuteFailure::CycleLimit));
    assert!(
        started.elapsed() < Duration::from_secs(120),
        "stopped by the timeout, not the cap: {:?}",
        started.elapsed()
    );
}

/// `value` into register `rd`, zero-extended (`lui; addiw; slli 32; srli 32`), as a guest passes
/// a digest word to its commit ecall.
fn li(rd: u32, value: u32) -> [u32; 4] {
    let low = value & 0xfff;
    let upper = (value.wrapping_add(0x800) >> 12) & 0xf_ffff;
    [
        (upper << 12) | (rd << 7) | 0x37,
        (low << 20) | (rd << 15) | (rd << 7) | 0x1b,
        (32 << 20) | (rd << 15) | (1 << 12) | (rd << 7) | 0x13,
        (32 << 20) | (rd << 15) | (5 << 12) | (rd << 7) | 0x13,
    ]
}

/// A guest that makes each `(syscall, index, word)` ecall and then halts with exit code 0, writing
/// no public values.
fn committing_guest(ecalls: &[(u32, u32, u32)]) -> Vec<u8> {
    guest_after(&[], ecalls)
}

/// [`committing_guest`] that first runs `code`.
fn guest_after(code: &[u32], ecalls: &[(u32, u32, u32)]) -> Vec<u8> {
    const ECALL: u32 = 0x0000_0073;
    let mut code = code.to_vec();
    for &(syscall, index, word) in ecalls {
        code.extend(li(5, syscall)); // t0
        code.extend(li(10, index)); // a0
        code.extend(li(11, word)); // a1
        code.push(ECALL);
    }
    code.extend(li(5, 0)); // HALT
    code.extend(li(10, 0));
    code.push(ECALL);
    elf_of(&code)
}

/// The ecalls of an ordinary guest's halt with no public values: each `COMMIT` word of
/// sha256(""), then each `COMMIT_DEFERRED_PROOFS` word zero.
fn halt_commits() -> Vec<(u32, u32, u32)> {
    const COMMIT: u32 = 0x10;
    const COMMIT_DEFERRED_PROOFS: u32 = 0x1a;
    let digest = sha256(b"");
    let mut ecalls: Vec<(u32, u32, u32)> = (0..8u32)
        .map(|i| {
            let at = i as usize * 4;
            let word = u32::from_le_bytes(digest[at..at + 4].try_into().unwrap());
            (COMMIT, i, word)
        })
        .collect();
    ecalls.extend((0..8u32).map(|i| (COMMIT_DEFERRED_PROOFS, i, 0)));
    ecalls
}

/// A guest whose commits no proof can carry (raw ecalls) is refused as unprovable before any
/// claim: a `COMMIT_DEFERRED_PROOFS` past the digest's eight words, a deferred-proofs word
/// committed non-zero and then zero, and a public-values word committed wrong and then right.
/// Before, each executed cleanly with a digest that passed every check, and only its proof failed.
/// The same halt without them executes, so the refusal is the commits'.
#[test]
fn a_guest_whose_commits_no_proof_can_carry_is_unprovable() {
    let dir = tempfile::tempdir().unwrap();
    let (w, req) = job(dir.path(), &[0u8; 4], &[]);
    let with = |ecalls: Vec<(u32, u32, u32)>| Sp1WitnessExecuteRequest {
        elf: committing_guest(&ecalls),
        max_cycles: Some(1_000_000),
        ..req.clone()
    };
    let resp = ok(run("clean-halt", &w, &with(halt_commits())));
    assert_eq!(resp.exit_code, 0);

    let mut past = halt_commits();
    past.push((0x1a, 8, 0));
    let mut zeroed = halt_commits();
    zeroed.insert(8, (0x1a, 0, 5));
    let mut rewritten = halt_commits();
    rewritten.insert(0, (0x10, 0, rewritten[0].2 ^ 1));
    for (name, ecalls) in [("past", past), ("zeroed", zeroed), ("rewritten", rewritten)] {
        let e = run(name, &w, &with(ecalls)).unwrap_err();
        assert_eq!(
            exit_failure(&e),
            Some(WitnessExecuteFailure::Unprovable),
            "{name}: {e}"
        );
    }
    // Not only commits: a store below 2^16 (`sd x0, 8(x0)`), where the registers live, executes but
    // no load or store chip proves it.
    let low_store = Sp1WitnessExecuteRequest {
        elf: guest_after(&[0x0000_3423], &halt_commits()),
        max_cycles: Some(1_000_000),
        ..req.clone()
    };
    let e = run("low-store", &w, &low_store).unwrap_err();
    assert_eq!(
        exit_failure(&e),
        Some(WitnessExecuteFailure::Unprovable),
        "{e}"
    );
}

/// The typed failures: an input that is not the request's, both markers at once, an ELF SP1
/// refuses, the cost cap, a writable W.
#[test]
fn failures_are_typed_by_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let input = 100_000u32.to_le_bytes();
    let (w, req) = job(dir.path(), &input, &[]);
    let fails = |name: &str, req: &Sp1WitnessExecuteRequest, w: &File| {
        let e = run(name, w, req).unwrap_err();
        eprintln!("{name}: {e}");
        exit_failure(&e)
    };

    let mut bad = req.clone();
    bad.input_sha256[0] ^= 1;
    assert_eq!(
        fails("hash", &bad, &w),
        Some(WitnessExecuteFailure::InputMismatch)
    );
    let mut bad = req.clone();
    bad.w_len += 1;
    assert_eq!(
        fails("len", &bad, &w),
        Some(WitnessExecuteFailure::InputMismatch)
    );
    let both = Sp1WitnessExecuteRequest {
        prefix: vec![0; 64],
        proof_nonce: Some([1; 4]),
        ..req.clone()
    };
    assert_eq!(
        fails("markers", &both, &w),
        Some(WitnessExecuteFailure::BadRequest)
    );
    let bad_elf = Sp1WitnessExecuteRequest {
        elf: b"\x7fELF but no program".to_vec(),
        ..req.clone()
    };
    assert_eq!(
        fails("elf", &bad_elf, &w),
        Some(WitnessExecuteFailure::InvalidElf)
    );

    // The cap is in proving-cost units: just under the run's cost is over it, the cost itself is not.
    let cost = ok(run("cost", &w, &req)).cycles;
    let at = Sp1WitnessExecuteRequest {
        max_cycles: Some(cost),
        ..req.clone()
    };
    assert_eq!(ok(run("at-cap", &w, &at)).cycles, cost);
    let under = Sp1WitnessExecuteRequest {
        max_cycles: Some(cost - 1),
        ..req.clone()
    };
    assert_eq!(
        fails("over-cap", &under, &w),
        Some(WitnessExecuteFailure::CycleLimit)
    );
    // Far under: the executor stops the guest at its instruction cap, long before it ends.
    let far = Sp1WitnessExecuteRequest {
        max_cycles: Some(1_000),
        ..req.clone()
    };
    assert_eq!(
        fails("far-over-cap", &far, &w),
        Some(WitnessExecuteFailure::CycleLimit)
    );

    // SP1's guest-memory limit is the request's (the prove workers'), not the default: a guest over
    // it fails in-band, as the prove worker's execution before the proof would; 0 is no limit to
    // run under.
    let tight = Sp1WitnessExecuteRequest {
        memory_limit: 1 << 16,
        ..req.clone()
    };
    assert_eq!(
        fails("memory-limit", &tight, &w),
        Some(WitnessExecuteFailure::GuestFault)
    );
    let zero = Sp1WitnessExecuteRequest {
        memory_limit: 0,
        ..req.clone()
    };
    assert_eq!(
        fails("memory-limit-0", &zero, &w),
        Some(WitnessExecuteFailure::BadRequest)
    );

    // W must not be writable: a handle with write access, or only with delete access, is refused.
    let path = w_path(dir.path(), &input);
    let writable = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    assert_eq!(
        fails("rw", &req, &writable),
        Some(WitnessExecuteFailure::BadRequest)
    );
    let deletable = std::fs::OpenOptions::new()
        .access_mode(
            0x8000_0000 /* GENERIC_READ */ | 0x0001_0000, /* DELETE */
        )
        .share_mode(7)
        .open(&path)
        .unwrap();
    assert_eq!(
        fails("delete", &req, &deletable),
        Some(WitnessExecuteFailure::BadRequest)
    );

    // A delete-on-close file reopened read-only, its writable handle closed: what the miner hands
    // out for a W outside the store.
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
    assert_eq!(
        ok(run("temp", &ro, &req)).public_values,
        fib(100_000).to_le_bytes()
    );
    drop(ro);
    assert!(!temp.exists(), "deleted with its last handle");
}

/// The launcher's other outcomes, from the real worker: the timeout kills the job, a memory cap the
/// input cannot fit in is an OOM, and `cancel` kills the running worker promptly (signal 9, as
/// `cgroup.kill` on Linux).
#[test]
fn a_timeout_an_oom_and_a_cancel_are_their_own_errors() {
    let dir = tempfile::tempdir().unwrap();
    // Billions of instructions: far past a two-second budget.
    let (w, req) = job(dir.path(), &u32::MAX.to_le_bytes(), &[]);
    let never = AtomicBool::new(false);
    let started = Instant::now();
    let e = run_sp1_witness_execute(
        Path::new(WORKER),
        spec("timeout"),
        &req,
        w.as_handle(),
        Duration::from_secs(2),
        &never,
    )
    .unwrap_err();
    assert!(matches!(e, WitnessExecError::Timeout { .. }), "{e}");
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "killed promptly: {:?}",
        started.elapsed()
    );

    let cancel = Arc::new(AtomicBool::new(false));
    let setter = {
        let cancel = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            cancel.store(true, Ordering::SeqCst);
            Instant::now()
        })
    };
    let e = run_sp1_witness_execute(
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
    assert!(returned.duration_since(cancelled) < Duration::from_secs(5));

    // 64 MiB of W into a 32 MiB job.
    let big = vec![7u8; 64 << 20];
    let (w, req) = job(dir.path(), &big, &[]);
    let small = ExecSpec {
        memory_max: 32 << 20,
        ..spec("oom")
    };
    let e = run_sp1_witness_execute(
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

/// Outside an AppContainer the worker refuses before it reads anything
/// ([`WitnessExecuteFailure::Sandbox`]), as it does on Linux when it cannot restrict itself.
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
        let out = Command::new(WORKER).args(args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(WitnessExecuteFailure::Sandbox.code()),
            "{args:?}"
        );
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("AppContainer"));
    }
}
