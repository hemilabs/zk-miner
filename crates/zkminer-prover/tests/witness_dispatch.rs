//! A witness proof through the pool (`WorkerPool::prove_witness_min_vram`), against the mock worker:
//! the bundle reaches the worker in the frame, a proof comes back as a proof, and a run that did not
//! reproduce its bundle comes back as a typed `JournalDiverged`, not an error, with the slot healthy
//! (and its worker, which answered without a proof, replaced).
//!
//! Run with: `cargo test -p zkminer-prover --features testing --test witness_dispatch`
#![cfg(feature = "testing")]

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use zkminer_prover::dispatcher::{WitnessProveOutcome, WorkerPool};
use zkminer_prover_protocol::{WitnessProve, GUEST_EXIT_HALTED};

fn mock_worker_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mock-worker"))
}

fn pool(extra: &[(&str, &str)]) -> WorkerPool {
    let mut env: HashMap<String, String> = extra
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    env.insert("MOCK_BACKEND".to_string(), "mock".to_string());
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
        .expect("spawn the mock worker");
    pool
}

fn witness() -> WitnessProve {
    WitnessProve {
        input_path: "/retention/job/v1/w.bin".to_string(),
        prefix: vec![1; 64],
        input_sha256: [2; 32],
        w_len: 4096,
        expect_journal_sha256: [3; 32],
        segment_dir: "/segments/mock-0".to_string(),
        proof_nonce: None,
        max_cycles: None,
    }
}

fn prove(pool: &WorkerPool, used: &mut Option<String>) -> anyhow::Result<WitnessProveOutcome> {
    pool.prove_witness_min_vram(
        "mock",
        b"elf",
        &witness(),
        Some(19),
        Some(Duration::from_secs(10)),
        None,
        None,
        &[],
        &[],
        used,
        None,
        None,
        Some([4; 32]),
        zkminer_prover::dispatcher::JobCards::default(),
        0,
    )
}

#[test]
fn a_diverged_witness_run_is_a_typed_outcome_and_the_slot_stays_healthy() {
    let pool = pool(&[("MOCK_WITNESS_DIVERGE", "1")]);
    let mut used = None;
    match prove(&pool, &mut used).expect("a divergence is not an error") {
        WitnessProveOutcome::JournalDiverged(d) => {
            assert_eq!(d.slot_key, "mock:generic");
            // The mock commits the bundle's path and reports its length as cycles: the bundle arrived.
            assert_eq!(d.journal, witness().input_path.as_bytes());
            assert_eq!(d.journal_len as usize, witness().input_path.len());
            assert_eq!(d.journal_sha256, [!3u8; 32]);
            assert_eq!(
                (d.exit_kind, d.exit_code, d.cycles),
                (GUEST_EXIT_HALTED, 0, 4096)
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(used.as_deref(), Some("mock:generic"));
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
    // Not the slot's failure (above), but the worker that answered without a proof answers no
    // later job: the next one starts a fresh worker.
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));

    // The same pool still proves inline jobs.
    let out = pool
        .prove(
            "mock",
            b"elf",
            b"input",
            Some(20),
            Some(Duration::from_secs(10)),
            None,
        )
        .expect("an inline proof");
    assert_eq!(out.cycles, 1020);
}

#[test]
fn a_witness_proof_comes_back_as_a_proof() {
    let pool = pool(&[]);
    let mut used = None;
    match prove(&pool, &mut used).unwrap() {
        WitnessProveOutcome::Proved(p) => assert_eq!(p.cycles, 1019, "at the po2 asked for"),
        other => panic!("{other:?}"),
    }
}

/// A Keccak STARK witness proof (`OutputKindScope`, as the witness runtime enters it on the thread
/// that dispatches) reaches a risc0 worker with its `output`, and comes back with its succinct
/// receipt for the Keccak stage: no Groth16 seal for the single leg, both for the hybrid. Once the
/// scope ends, a witness proof ends in Groth16 again, with no succinct receipt.
#[test]
fn a_keccak_stark_witness_proof_comes_back_with_its_succinct_receipt() {
    use zkminer_prover::dispatcher::OutputKindScope;
    use zkminer_prover_protocol::OutputKind;
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    let env: HashMap<String, String> = [
        ("MOCK_BACKEND", "risc0"),
        ("MOCK_SEAL_HEX", "5a5a"),
        ("MOCK_SUCCINCT_HEX", "0x00c0ffee"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    pool.insert_test_worker("risc0:generic", "risc0", mock_worker_path(), env)
        .expect("spawn the mock worker");
    let prove = |pool: &WorkerPool| {
        let mut used = None;
        let out = pool.prove_witness_min_vram(
            "risc0",
            b"elf",
            &witness(),
            Some(19),
            Some(Duration::from_secs(10)),
            None,
            None,
            &[],
            &[],
            &mut used,
            None,
            None,
            Some([4; 32]),
            zkminer_prover::dispatcher::JobCards::default(),
            0,
        );
        match out.expect("a witness proof") {
            WitnessProveOutcome::Proved(p) => p,
            other => panic!("{other:?}"),
        }
    };
    {
        let _output = OutputKindScope::enter(OutputKind::KeccakStark);
        let p = prove(&pool);
        assert_eq!(p.succinct.as_deref(), Some(&[0x00, 0xc0, 0xff, 0xee][..]));
        assert!(p.seal.is_empty(), "the single leg has no Groth16 seal");
    }
    {
        let _output = OutputKindScope::enter(OutputKind::Hybrid);
        let p = prove(&pool);
        assert_eq!(p.succinct.as_deref(), Some(&[0x00, 0xc0, 0xff, 0xee][..]));
        assert_eq!(p.seal, [0x5a, 0x5a]);
    }
    let p = prove(&pool);
    assert_eq!(p.succinct, None, "out of the scope: Groth16 again");
    assert_eq!(p.seal, [0x5a, 0x5a]);
}

/// A witness bundle records the build of every worker that may prove it, read at simulation and at
/// the lock. It is published when a worker starts, outside the slot's mutex: a slot that is busy
/// proving still names its build (it once read as "none", and every revalidation flapped).
#[test]
fn a_busy_slot_still_names_its_build() {
    let pool = std::sync::Arc::new(pool(&[("MOCK_PROVE_DELAY_SECS", "3")]));
    let named = vec![(
        "mock:generic".to_string(),
        Some(("mock 0.1.0".to_string(), "0.1.0".to_string())),
    )];
    assert_eq!(pool.worker_builds("mock"), named);
    let busy = {
        let pool = pool.clone();
        std::thread::spawn(move || {
            let mut used = None;
            prove(&pool, &mut used)
        })
    };
    // While the proof holds the slot.
    std::thread::sleep(Duration::from_millis(800));
    assert!(
        pool.worker_info("mock").is_none(),
        "the slot is busy (its info needs the slot)"
    );
    assert_eq!(pool.worker_builds("mock"), named, "the build does not");
    busy.join().unwrap().expect("the proof");
    assert!(pool.worker_builds("other").is_empty());
}

/// An SP1 witness proof (protocol 22) is dispatched to an SP1 slot like an inline SP1 job (no segment
/// size, its measured execute peak charged): its proof nonce reaches the worker in the frame, and
/// the seal comes back with the nonce's word where an SP1 seal carries it (the mock writes it there,
/// as the SP1 worker's `with_proof_nonce` proof does). A job without the nonce marker sends none.
#[test]
fn an_sp1_witness_proof_carries_its_nonce_to_the_worker() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    let env: HashMap<String, String> = [
        ("MOCK_BACKEND".to_string(), "sp1".to_string()),
        ("MOCK_SEAL_HEX".to_string(), "11".repeat(356)),
        ("MOCK_JOURNAL_HEX".to_string(), "0102".to_string()),
    ]
    .into_iter()
    .collect();
    pool.insert_test_worker("sp1:generic", "sp1", mock_worker_path(), env)
        .expect("spawn the mock worker");
    pool.test_set_expected_host_peak("sp1", 64 << 20);
    // Handoff §8's vector: these limbs stand for 0x31a212f6a33a73d8f21a9d5966b4653.
    let limbs = [0x18d1097b, 0x28ce9cf6, 0x1e4353ab, 0x166b4653];
    let prove = |w: &WitnessProve| {
        let mut used = None;
        let out = pool.prove_witness_min_vram(
            zkminer_prover_protocol::BACKEND_SP1,
            b"elf",
            w,
            None,
            Some(Duration::from_secs(10)),
            None,
            None,
            &[],
            &[],
            &mut used,
            None,
            None,
            Some([4; 32]),
            zkminer_prover::dispatcher::JobCards::default(),
            1 << 20,
        );
        assert_eq!(used.as_deref(), Some("sp1:generic"));
        match out.unwrap() {
            WitnessProveOutcome::Proved(p) => p,
            other => panic!("{other:?}"),
        }
    };
    let nonce_job = WitnessProve {
        prefix: Vec::new(),
        proof_nonce: Some(limbs),
        ..witness()
    };
    let p = prove(&nonce_job);
    assert_eq!(p.journal, [1, 2]);
    assert_eq!(p.seal.len(), 356);
    let mut word = [0u8; 32];
    word[16..].copy_from_slice(&0x31a212f6a33a73d8f21a9d5966b4653u128.to_be_bytes());
    assert_eq!(&p.seal[68..100], &word);
    assert!(p.seal[..68]
        .iter()
        .chain(&p.seal[100..])
        .all(|b| *b == 0x11));
    // Without the nonce marker: the seal as the worker made it.
    let p = prove(&witness());
    assert!(p.seal.iter().all(|b| *b == 0x11));
}
