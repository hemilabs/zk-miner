//! The Keccak STARK stage through the workers (protocol 20; plan risc0-full §3.3, §7.2-§7.3):
//!
//! - `the_cpu_unit_rewraps_a_succinct_receipt`: the CPU worker (this crate built with `cpu`) answers
//!   `PqParams` with the host's value and `Rewrap`s a Poseidon2 succinct receipt into a Keccak
//!   identity receipt that verifies under `VerifierContext::keccak_identity()` with the same claim
//!   and a 90,584-byte seal; bytes that are not a receipt, and a receipt identity.zkr cannot
//!   re-prove (`UnusableInnerReceipt`), are refused as `InvalidInput`. CPU only:
//!   the 32-bit query proof of work is ground on this host's cores (≈45 s on 16, ≈85 s on 8).
//! - `a_gpu_worker_returns_the_succinct_receipt`: the GPU worker named by `ZKMINER_GPU_WORKER`
//!   proves the fibonacci guest with `output: KeccakStark` (no seal, the succinct receipt) and
//!   `output: Hybrid` (a 256-byte Groth16 seal and the succinct receipt), and refuses `Rewrap`;
//!   the CPU unit then re-proves the GPU's succinct receipt.
//! - `a_gpu_worker_grinds_the_proof_of_work`: the GPU worker's kernel alone (`Grind`, no proof), its
//!   nonces checked against the CPU grinder; `ZKMINER_GRIND_MAX_BITS` caps the widths.
//!
//! ```text
//! cargo build --release -p zkminer-prove-risc0 --features cpu --bin zkminer-prove-risc0-cpu
//! ZKMINER_PQ_INNER_RECEIPT=<a bincode SuccinctReceipt<ReceiptClaim>> \
//!   cargo test --release -p zkminer-prove-risc0 --features cpu --test pq_stage -- --ignored \
//!   --nocapture --test-threads=1 the_cpu_unit
//! CUDA_DEVICE_ORDER=PCI_BUS_ID ZKMINER_GPU_WORKER=target/release/zkminer-prove-risc0-cuda \
//!   cargo test --release -p zkminer-prove-risc0 --features cpu --test pq_stage -- --ignored \
//!   --nocapture --test-threads=1 a_gpu_worker
//! ZKMINER_GPU_WORKER=target/release/zkminer-prove-risc0-rocm ZKMINER_GRIND_MAX_BITS=28 \
//!   cargo test --release -p zkminer-prove-risc0 --features cpu --test pq_stage -- --ignored \
//!   --nocapture --test-threads=1 a_gpu_worker_grinds
//! ```
//!
//! Without `ZKMINER_PQ_INNER_RECEIPT` the test reads the risc0 fork's checked-in test receipt (the
//! loop guest's, `identity-keccak-inner.bin`) under a checkout named by `ZKMINER_PQ_RISC0_SRC`; the
//! CPU test is skipped when neither is set.
#![cfg(all(feature = "cpu", any(target_os = "linux", target_os = "windows")))]

use std::io::{BufReader, Read};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use risc0_zkvm::sha::Digestible;
use risc0_zkvm::{
    ReceiptClaim, SuccinctReceipt, SuccinctReceiptVerifierParameters, VerifierContext,
};
use zkminer_prover_protocol::{
    read_message, write_message, ErrorKind, OutputKind, WorkerCommand, WorkerResponse,
    PROTOCOL_VERSION,
};

const SEAL_BYTES: usize = 90_584;

struct Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    log: Arc<Mutex<String>>,
}

impl Worker {
    fn spawn(path: &str, home: &std::path::Path) -> Self {
        // The home on Linux and Windows (`dirs` reads USERPROFILE there): a temporary one.
        let mut child = Command::new(path)
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env(
                "RUST_LOG",
                std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {path}: {e}"));
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut stderr = child.stderr.take().unwrap();
        let log = Arc::new(Mutex::new(String::new()));
        let sink = log.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = stderr.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                eprint!("{text}");
                sink.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_str(&text);
            }
        });
        let mut w = Worker {
            child,
            stdin,
            stdout,
            log,
        };
        match w.answer(&WorkerCommand::Hello {
            protocol_version: PROTOCOL_VERSION,
        }) {
            WorkerResponse::HelloAck {
                protocol_version, ..
            } => assert_eq!(protocol_version, PROTOCOL_VERSION),
            other => panic!("{other:?}"),
        }
        w
    }

    fn log(&self) -> String {
        self.log.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn answer(&mut self, cmd: &WorkerCommand) -> WorkerResponse {
        self.answer_grinding(cmd, &mut |_, _, _| None)
    }

    /// [`Worker::answer`], answering a `GrindNeeded` with `grind`'s nonce (as the host relays a
    /// card's).
    fn answer_grinding(
        &mut self,
        cmd: &WorkerCommand,
        grind: &mut dyn FnMut([u8; 32], u32, u64) -> Option<u64>,
    ) -> WorkerResponse {
        write_message(&mut self.stdin, cmd).unwrap();
        loop {
            let r: WorkerResponse = read_message(&mut self.stdout)
                .unwrap_or_else(|e| panic!("{e}; log:\n{}", self.log()));
            match r {
                WorkerResponse::Progress { .. }
                | WorkerResponse::SetupProgress { .. }
                | WorkerResponse::ProveStage { .. } => {}
                WorkerResponse::GrindNeeded {
                    request_id,
                    state,
                    bits,
                    start,
                } => {
                    let nonce = grind(state, bits, start);
                    write_message(
                        &mut self.stdin,
                        &WorkerCommand::GrindNonce { request_id, nonce },
                    )
                    .unwrap();
                }
                other => return other,
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The host's `PqParamsResult` value, recomputed (zkminer-cli `pq::host_pq_params`).
fn host_pq_params() -> [u8; 32] {
    let params = SuccinctReceiptVerifierParameters::keccak_identity();
    zkminer_prover_protocol::pq_params_digest(&[
        b"keccak-256",
        params.digest().as_bytes(),
        params.control_root.as_bytes(),
        &(SEAL_BYTES as u32).to_be_bytes(),
    ])
}

fn inner_receipt_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("ZKMINER_PQ_INNER_RECEIPT") {
        return Some(PathBuf::from(p));
    }
    let src = std::env::var("ZKMINER_PQ_RISC0_SRC").ok()?;
    let p =
        PathBuf::from(src).join("risc0/zkvm/src/host/recursion/testdata/identity-keccak-inner.bin");
    p.is_file().then_some(p)
}

/// `Rewrap` `succinct` on the CPU unit and check the answer as the host does; `grind` answers its
/// proof-of-work request. Whether the unit used that nonce.
fn rewrap_and_check(
    unit: &mut Worker,
    request_id: u64,
    succinct: &[u8],
    grind: &mut dyn FnMut([u8; 32], u32, u64) -> Option<u64>,
) -> bool {
    let inner: SuccinctReceipt<ReceiptClaim> = bincode::deserialize(succinct).unwrap();
    let started = Instant::now();
    match unit.answer_grinding(
        &WorkerCommand::Rewrap {
            request_id,
            succinct: succinct.to_vec(),
            pow_start: 0,
        },
        grind,
    ) {
        WorkerResponse::RewrapResult {
            request_id: id,
            stark_receipt,
            stage_secs,
            grind_secs,
            grind_on_gpu,
        } => {
            assert_eq!(id, request_id);
            let r: SuccinctReceipt<ReceiptClaim> = bincode::deserialize(&stark_receipt).unwrap();
            assert_eq!(r.hashfn, "keccak-256");
            assert_eq!(r.seal.len() * 4, SEAL_BYTES);
            r.verify_integrity_with_context(&VerifierContext::keccak_identity())
                .expect("verifies under the Keccak verifier context");
            assert!(
                r.verify_integrity_with_context(&VerifierContext::default())
                    .is_err(),
                "the default context rejects a Keccak receipt"
            );
            assert_eq!(r.claim.digest(), inner.claim.digest(), "the same claim");
            eprintln!(
                "REWRAP {stage_secs:.1}s (grind {grind_secs:.1}s, {}), {:.1}s with the round \
                 trip, {} byte receipt",
                if grind_on_gpu {
                    "the relayed nonce"
                } else {
                    "the unit's CPU"
                },
                started.elapsed().as_secs_f64(),
                stark_receipt.len()
            );
            grind_on_gpu
        }
        other => panic!("{other:?}\n{}", unit.log()),
    }
}

#[test]
#[ignore = "CPU heavy: a 2^32 proof-of-work search on this host's cores"]
fn the_cpu_unit_rewraps_a_succinct_receipt() {
    let Some(path) = inner_receipt_path() else {
        eprintln!("no inner receipt (set ZKMINER_PQ_INNER_RECEIPT): skipped");
        return;
    };
    let succinct = std::fs::read(&path).unwrap();
    let home = tempfile::tempdir().unwrap();
    let mut unit = Worker::spawn(env!("CARGO_BIN_EXE_zkminer-prove-risc0-cpu"), home.path());
    match unit.answer(&WorkerCommand::PqParams { request_id: 1 }) {
        WorkerResponse::PqParamsResult {
            request_id,
            pq_params,
        } => {
            assert_eq!(request_id, 1);
            assert_eq!(
                pq_params,
                host_pq_params(),
                "the unit's parameters are the host's"
            );
        }
        other => panic!("{other:?}"),
    }
    // Not a receipt: refused as the input's fault, and the unit serves on.
    match unit.answer(&WorkerCommand::Rewrap {
        request_id: 2,
        succinct: vec![1, 2, 3],
        pow_start: 0,
    }) {
        WorkerResponse::Error { kind, message, .. } => {
            assert!(
                matches!(kind, ErrorKind::InvalidInput),
                "{kind:?}: {message}"
            )
        }
        other => panic!("{other:?}"),
    }
    // A receipt the default context accepts but identity.zkr cannot re-prove (its control
    // inclusion index past the 8-bit path identity.zkr reads): risc0 refuses it with
    // `UnusableInnerReceipt`, the input's fault, and the unit serves on.
    let mut unusable: SuccinctReceipt<ReceiptClaim> = bincode::deserialize(&succinct).unwrap();
    unusable.control_inclusion_proof.index += 1 << 8;
    unusable
        .verify_integrity_with_context(&VerifierContext::default())
        .expect("the default context accepts the altered index");
    match unit.answer(&WorkerCommand::Rewrap {
        request_id: 3,
        succinct: bincode::serialize(&unusable).unwrap(),
        pow_start: 0,
    }) {
        WorkerResponse::Error { kind, message, .. } => {
            assert!(
                matches!(kind, ErrorKind::InvalidInput),
                "{kind:?}: {message}"
            );
            assert!(message.contains("unusable inner receipt"), "{message}");
        }
        other => panic!("{other:?}"),
    }
    assert!(!rewrap_and_check(
        &mut unit,
        4,
        &succinct,
        &mut |_, _, _| None
    ));
    // A wrong nonce from the "host" is checked and not used: the unit grinds on its CPU.
    assert!(!rewrap_and_check(
        &mut unit,
        5,
        &succinct,
        &mut |_, _, _| Some(12345)
    ));
    // Confined at its first Rewrap, as a worker is at its first guest command.
    let log = unit.log();
    assert!(log.contains("onfine") || log.contains("Landlock"), "{log}");
}

#[test]
#[ignore = "needs a GPU worker (ZKMINER_GPU_WORKER) and its card, and a 2^32 CPU grind"]
fn a_gpu_worker_returns_the_succinct_receipt() {
    let worker_path = std::env::var("ZKMINER_GPU_WORKER").expect("ZKMINER_GPU_WORKER");
    let home = tempfile::tempdir().unwrap();
    let elf_path = home.path().join("fibonacci.elf");
    let out = Command::new(&worker_path)
        .args(["--export-guest", "fibonacci"])
        .arg(&elf_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hex = String::from_utf8(out.stdout).unwrap();
    let hex = hex.trim().trim_start_matches("0x");
    let image_id: [u8; 32] = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap();
    let elf = std::fs::read(&elf_path).unwrap();
    let mut gpu = Worker::spawn(&worker_path, home.path());
    match gpu.answer(&WorkerCommand::Warmup { request_id: 1 }) {
        WorkerResponse::WarmupDone { .. } => {}
        other => panic!("{other:?}\n{}", gpu.log()),
    }
    // A GPU build does not run the Keccak stage.
    match gpu.answer(&WorkerCommand::PqParams { request_id: 2 }) {
        WorkerResponse::Error { .. } => {}
        other => panic!("{other:?}"),
    }
    let input = 1000u32.to_le_bytes().to_vec();
    let mut succincts = Vec::new();
    for (id, output) in [(3u64, OutputKind::KeccakStark), (4, OutputKind::Hybrid)] {
        let started = Instant::now();
        match gpu.answer(&WorkerCommand::Prove {
            request_id: id,
            elf: elf.clone(),
            input_data: input.clone(),
            po2: Some(20),
            program_id: Some(image_id),
            witness: None,
            measured: None,
            output,
        }) {
            WorkerResponse::ProofResult {
                journal,
                seal,
                succinct,
                duration_secs,
                ..
            } => {
                let succinct = succinct.expect("the succinct receipt");
                let r: SuccinctReceipt<ReceiptClaim> = bincode::deserialize(&succinct).unwrap();
                r.verify_integrity_with_context(&VerifierContext::default())
                    .expect("a Poseidon2 succinct receipt of the default context");
                let want = ReceiptClaim::ok(risc0_zkvm::sha::Digest::from_bytes(image_id), journal);
                assert_eq!(r.claim.digest(), want.digest(), "the job's claim");
                match output {
                    OutputKind::KeccakStark => assert!(seal.is_empty(), "no Groth16 wrap"),
                    _ => assert_eq!(seal.len(), 256, "a Groth16 seal"),
                }
                eprintln!(
                    "PROOF {output:?} {duration_secs:.1}s ({:.1}s with the round trip): seal {} B, \
                     succinct {} B",
                    started.elapsed().as_secs_f64(),
                    seal.len(),
                    succinct.len()
                );
                succincts.push(succinct);
            }
            other => panic!("{other:?}\n{}", gpu.log()),
        }
    }
    match gpu.answer(&WorkerCommand::Rewrap {
        request_id: 5,
        succinct: succincts[0].clone(),
        pow_start: 0,
    }) {
        WorkerResponse::Error { message, .. } => {
            assert!(message.contains("GPU build"), "{message}")
        }
        other => panic!("{other:?}"),
    }
    let unit_home = tempfile::tempdir().unwrap();
    let mut unit = Worker::spawn(
        env!("CARGO_BIN_EXE_zkminer-prove-risc0-cpu"),
        unit_home.path(),
    );
    // On the unit's CPU.
    assert!(!rewrap_and_check(
        &mut unit,
        6,
        &succincts[0],
        &mut |_, _, _| None
    ));
    // With the GPU worker's kernel searching the proof of work, as the host relays it.
    let mut next = 100u64;
    let mut kernel = |state: [u8; 32], bits: u32, start: u64| -> Option<u64> {
        next += 1;
        match gpu.answer(&WorkerCommand::Grind {
            request_id: next,
            state,
            bits,
            start,
            max_nonces: 1 << 36,
        }) {
            WorkerResponse::GrindResult {
                nonce,
                attempts,
                secs,
                ..
            } => {
                eprintln!(
                    "GRIND {bits} bits: {nonce:?} after {attempts} nonces in {secs:.2}s ({:.2} GH/s)",
                    attempts as f64 / secs / 1e9
                );
                let n = nonce.expect("a nonce within 2^36");
                // The kernel's answer is the CPU grinder's: the smallest valid nonce from `start`.
                assert!(risc0_zkp::core::hash::keccak::pow_valid(&state, bits, n));
                nonce
            }
            other => panic!("{other:?}"),
        }
    };
    assert!(
        rewrap_and_check(&mut unit, 7, &succincts[1], &mut kernel),
        "the card's nonce was used"
    );
}

/// A GPU worker's proof-of-work kernel on its own: `Grind` answers checked against the CPU grinder,
/// with no proof. `ZKMINER_GRIND_MAX_BITS` (default 32) caps the widths, for a card that must stay
/// on short bursts.
#[test]
#[ignore = "needs a GPU worker (ZKMINER_GPU_WORKER) and its card"]
fn a_gpu_worker_grinds_the_proof_of_work() {
    let Ok(worker) = std::env::var("ZKMINER_GPU_WORKER") else {
        eprintln!("no GPU worker (set ZKMINER_GPU_WORKER): skipped");
        return;
    };
    let max_bits: u32 = std::env::var("ZKMINER_GRIND_MAX_BITS")
        .ok()
        .and_then(|b| b.parse().ok())
        .unwrap_or(32);
    const P: u64 = 2_013_265_921;
    let home = tempfile::tempdir().unwrap();
    let mut gpu = Worker::spawn(&worker, home.path());
    let mut next = 10u64;
    let mut grind = |state: [u8; 32], bits: u32, start: u64, max_nonces: u64| {
        next += 1;
        gpu.answer(&WorkerCommand::Grind {
            request_id: next,
            state,
            bits,
            start,
            max_nonces,
        })
    };
    // Random states, starts across the nonce space (one near the end of a high word, one in the
    // last high word, which wraps to 0), every width up to the cap: the CPU grinder's nonce, the
    // smallest valid one at or after the start.
    let mut checked = 0;
    for bits in (12..=max_bits).step_by(4) {
        for (k, start) in [
            (bits as u64 * 7919) << 32 | 12_345,
            (3 << 32) | (P - 5_000),
            ((P - 1) << 32) | (P - 200),
        ]
        .into_iter()
        .enumerate()
        {
            let state: [u8; 32] =
                risc0_zkp::core::hash::keccak::keccak256(&[bits as u8, k as u8, 0xa5]).into();
            match grind(state, bits, start, 1 << 36) {
                WorkerResponse::GrindResult {
                    nonce,
                    attempts,
                    secs,
                    ..
                } => {
                    let n = nonce.expect("a nonce within 2^36");
                    eprintln!(
                        "GRIND {bits} bits from {start:#x}: {n:#x} after {attempts} nonces in \
                         {secs:.3}s ({:.2} GH/s)",
                        attempts as f64 / secs.max(1e-9) / 1e9
                    );
                    assert!(risc0_zkp::core::hash::keccak::pow_valid(&state, bits, n));
                    // The CPU grinder takes ~45 s at 32 bits on 16 cores: compare up to 28.
                    if bits <= 28 {
                        let want = risc0_zkp::prove::pow::grind_cpu(&state, bits, start);
                        assert_eq!(n, want, "{bits} bits from {start:#x}");
                        checked += 1;
                    }
                }
                other => panic!("{other:?}"),
            }
        }
    }
    assert!(checked >= 3, "too few widths compared with the CPU grinder");
    // A budget too small at 40 bits: nothing, after exactly that many nonces.
    match grind([7; 32], 40, 0, 1 << 20) {
        WorkerResponse::GrindResult {
            nonce, attempts, ..
        } => {
            assert_eq!(nonce, None);
            assert_eq!(attempts, 1 << 20);
        }
        other => panic!("{other:?}"),
    }
    // Widths outside 1..=48 are refused, and the worker serves on.
    for bits in [0, 49] {
        match grind([7; 32], bits, 0, 1 << 20) {
            WorkerResponse::Error { .. } => {}
            other => panic!("{bits} bits: {other:?}"),
        }
    }
    match grind([9; 32], 8, 0, 1 << 20) {
        WorkerResponse::GrindResult { nonce, .. } => assert!(nonce.is_some()),
        other => panic!("{other:?}"),
    }
    let log = gpu.log();
    assert!(log.contains("self-test passed"), "{log}");
}
