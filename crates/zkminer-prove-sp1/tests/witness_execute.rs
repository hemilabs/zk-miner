//! Linux: the SP1 worker's one-shot witness execute (`--witness-execute`) under the real sandbox
//! (Landlock, the execute worker's seccomp profile, no new privileges), launched as the miner
//! launches it (`zkminer_prover::witness_exec::run_sp1_witness_execute`: a job cgroup with the SP1
//! flavour's `pids.max`, fds 0-3, an empty environment), on the fibonacci guest. The Linux
//! counterpart of `executor_canary`: SP1's portable executor must run a guest with no file, socket
//! or process to reach.
//!
//! Needs a delegated cgroup; in release (a debug SP1 executor is slow):
//!
//! ```text
//! systemd-run --user --scope -q -p Delegate=yes -- \
//!     env ZKMINER_SANDBOX_TESTS_REQUIRED=1 CARGO_TARGET_DIR=... \
//!     cargo test --release -p zkminer-prove-sp1 --test witness_execute
//! ```
//!
//! Elsewhere it prints `SKIPPED` to stderr and returns (or fails, with ZKMINER_SANDBOX_TESTS_REQUIRED).
#![cfg(target_os = "linux")]

use std::fs::File;
use std::io::Write;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zkminer_prover::witness_exec::{
    run_sp1_witness_execute, witness_execute_build, CgroupSpec, ExecFlavour, WitnessExecError,
};
use zkminer_prover_protocol::{
    Sp1WitnessExecuteRequest, Sp1WitnessExecuteResponse, WitnessExecuteFailure,
};
use zkminer_witness_sandbox::{delegated_root, landlock_abi, SandboxError, MIN_LANDLOCK_ABI};

const WORKER: &str = env!("CARGO_BIN_EXE_zkminer-prove-sp1");
const FIBONACCI: &[u8] = include_bytes!(env!("SP1_ELF_fibonacci-sp1-guest"));

/// SP1's gas pass holds trace chunks of up to ~2 GiB; a small guest touches far less.
const MEMORY_MAX: u64 = 8 << 30;
const TIMEOUT: Duration = Duration::from_secs(300);

fn skip(test: &str, reason: &str) {
    if std::env::var_os("ZKMINER_SANDBOX_TESTS_REQUIRED").is_some() {
        panic!("{test}: sandbox unavailable: {reason}");
    }
    let _ = writeln!(std::io::stderr(), "SKIPPED {test}: {reason}");
}

fn delegated(test: &str) -> Option<PathBuf> {
    let abi = landlock_abi();
    if abi < MIN_LANDLOCK_ABI {
        skip(test, &format!("Landlock ABI {abi} < {MIN_LANDLOCK_ABI}"));
        return None;
    }
    match delegated_root() {
        Ok(root) => Some(root),
        Err(e @ SandboxError::NotDelegated { .. }) => {
            skip(test, &e.to_string());
            None
        }
        Err(e) => panic!("{test}: delegated_root: {e}"),
    }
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

/// `W` in a file opened read-only, and the request for it.
fn job(dir: &Path, w: &[u8], prefix: &[u8]) -> (File, Sp1WitnessExecuteRequest) {
    assert!(
        !FIBONACCI.is_empty(),
        "the worker was built without its guests"
    );
    let hex: String = sha256(w).iter().map(|b| format!("{b:02x}")).collect();
    let path = dir.join(format!("w-{hex}.bin"));
    std::fs::write(&path, w).unwrap();
    let req = Sp1WitnessExecuteRequest {
        elf: FIBONACCI.to_vec(),
        prefix: prefix.to_vec(),
        w_len: w.len() as u64,
        input_sha256: sha256(&[prefix, w].concat()),
        proof_nonce: None,
        max_cycles: None,
        memory_limit: 24 << 30,
    };
    (File::open(&path).unwrap(), req)
}

fn spec(name: &str) -> CgroupSpec {
    CgroupSpec {
        name: format!("wexec-sp1-{name}-{}", std::process::id()),
        memory_max: MEMORY_MAX,
        pids_max: ExecFlavour::Sp1.pids_max(),
        cpu_max: None,
        cpu_weight: 50,
    }
}

fn run(
    root: &Path,
    name: &str,
    w: &File,
    req: &Sp1WitnessExecuteRequest,
) -> Result<Sp1WitnessExecuteResponse, WitnessExecError> {
    run_sp1_witness_execute(Path::new(WORKER), root, spec(name), req, w.as_fd(), TIMEOUT)
}

fn ok(r: Result<Sp1WitnessExecuteResponse, WitnessExecError>) -> Sp1WitnessExecuteResponse {
    r.unwrap_or_else(|e| panic!("{e}\n{}", e.log_tail().unwrap_or("")))
}

fn sealed_memfd(bytes: &[u8]) -> File {
    use std::os::fd::FromRawFd;
    // SAFETY: memfd_create with a static name; the fd is owned by the File.
    let fd =
        unsafe { libc::memfd_create(c"w".as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    assert!(fd >= 0);
    let mut f = unsafe { File::from_raw_fd(fd) };
    f.write_all(bytes).unwrap();
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: fcntl on an open fd.
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) }, 0);
    f
}

/// The guest runs under the sandbox in the SP1 flavour's `pids.max`, from a read-only file and from
/// a sealed memfd, with the prefix first when there is one; the build handshake names the build
/// every response names; a wrong input and a cost cap are typed.
#[test]
fn executes_under_the_sandbox() {
    let test = "executes_under_the_sandbox";
    let Some(root) = delegated(test) else { return };
    let dir = tempfile::tempdir().unwrap();
    let n = 100_000u32;
    let (w, req) = job(dir.path(), &n.to_le_bytes(), &[]);
    let started = Instant::now();
    let resp = ok(run(&root, "fib", &w, &req));
    eprintln!(
        "fib({n}) in {:.2}s: {} cycles, cgroup memory.peak {} MiB",
        started.elapsed().as_secs_f64(),
        resp.cycles,
        resp.peak_host_bytes >> 20
    );
    let pv = fib(n).to_le_bytes();
    assert_eq!(
        (resp.exit_code, resp.public_values.as_slice()),
        (0, &pv[..])
    );
    assert_eq!(resp.public_values_sha256, sha256(&pv));
    assert!(resp.cycles > u64::from(n) && resp.peak_host_bytes > 0);

    let memfd = sealed_memfd(&n.to_le_bytes());
    let from_memfd = ok(run(&root, "memfd", &memfd, &req));
    assert_eq!(
        (from_memfd.public_values, from_memfd.cycles),
        (resp.public_values.clone(), resp.cycles)
    );

    let mut prefix = [0u8; 64];
    prefix[..4].copy_from_slice(&12u32.to_le_bytes());
    let (w2, req2) = job(dir.path(), b"W after the prefix", &prefix);
    assert_eq!(
        ok(run(&root, "prefix", &w2, &req2)).public_values,
        144u64.to_le_bytes()
    );

    let build = witness_execute_build(Path::new(WORKER), &root, spec("build"), TIMEOUT)
        .unwrap_or_else(|e| panic!("{e}\n{}", e.log_tail().unwrap_or("")));
    assert_eq!(
        (build.sdk_version, build.worker_version),
        (resp.sdk_version.clone(), resp.worker_version.clone())
    );

    let mut bad = req.clone();
    bad.input_sha256[0] ^= 1;
    let e = run(&root, "hash", &w, &bad).unwrap_err();
    assert!(
        matches!(
            e,
            WitnessExecError::Exit {
                failure: Some(WitnessExecuteFailure::InputMismatch),
                ..
            }
        ),
        "{e}"
    );
    let capped = Sp1WitnessExecuteRequest {
        max_cycles: Some(resp.cycles - 1),
        ..req.clone()
    };
    let e = run(&root, "cap", &w, &capped).unwrap_err();
    assert!(
        matches!(
            e,
            WitnessExecError::Exit {
                failure: Some(WitnessExecuteFailure::CycleLimit),
                ..
            }
        ),
        "{e}"
    );
}
