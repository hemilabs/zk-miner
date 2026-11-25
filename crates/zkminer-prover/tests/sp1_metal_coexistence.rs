//! SP1 Metal port ZS11: the dispatcher's side of RISC Zero and SP1 sharing the Apple GPU, with the
//! mock worker standing in for both workers (the real-worker run is in the item note,
//! `docs/metal-port-notes/SP1-ZS11.md`):
//!
//! - while a RISC Zero proof holds the Apple GPU, the busy marker the SP1 workers read is there,
//!   naming that proof, and it is gone when the proof has ended (also when it failed);
//! - an SP1 proof the worker refused because it paused for memory in the meantime (its record says
//!   so) waits for memory for free (`HostMemoryShortage`, nothing attempted), while the same error
//!   without a pause stays the worker's error;
//! - an idle SP1 measure worker holding memory (its CPU prover on a Mac) is something a proof may
//!   recycle for host RAM, and `make_host_room` does recycle it when that makes the proof fit.
//!
//! macOS only (the paths are macOS-gated). One process-wide state file directory per test binary:
//! run with `--test-threads=1`:
//!   cargo test -p zkminer-prover --features testing --test sp1_metal_coexistence -- --test-threads=1
#![cfg(all(feature = "testing", target_os = "macos"))]

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use zkminer_prover::dispatcher::WorkerPool;
use zkminer_prover::sp1_metal_adapt::{Level, Record};
use zkminer_prover::sp1_metal_coexist::{self as coexist, Kind};

const GIB: u64 = 1 << 30;

fn mock() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mock-worker"))
}

fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// A pool with a RISC Zero and an SP1 worker on the Apple GPU (slot keys and tags as discovery
/// gives them on a Mac).
fn metal_pool(risc0: &[(&str, &str)], sp1: &[(&str, &str)]) -> WorkerPool {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(30)));
    let mut r = env(&[("MOCK_BACKEND", "risc0")]);
    r.extend(env(risc0));
    pool.insert_test_worker("risc0:metal:0", "risc0", mock(), r)
        .expect("mock RISC Zero worker");
    pool.test_set_gpu_tag("risc0:metal:0", "metal");
    let mut s = env(&[("MOCK_BACKEND", "sp1")]);
    s.extend(env(sp1));
    pool.insert_test_worker("sp1:metal:0", "sp1", mock(), s)
        .expect("mock SP1 worker");
    pool.test_set_gpu_tag("sp1:metal:0", "metal");
    // The mocks hold a few MiB: reserve that, so this Mac's free memory does not decide the test.
    pool.test_set_expected_host_peak("risc0", 64 << 20);
    pool.test_set_expected_host_peak("sp1", 64 << 20);
    pool
}

fn busy_file() -> PathBuf {
    zkminer_prover::sp1_metal_state::busy_file(&std::env::temp_dir(), std::process::id(), "metal-0")
}

fn state_file() -> PathBuf {
    zkminer_prover::sp1_metal_state::state_file(
        &std::env::temp_dir(),
        std::process::id(),
        "metal-0",
    )
}

#[test]
fn the_busy_marker_lasts_as_long_as_the_risc0_proof() {
    let pool = metal_pool(&[("MOCK_PROVE_DELAY_SECS", "3")], &[]);
    let _ = std::fs::remove_file(busy_file());
    std::thread::scope(|s| {
        let proof =
            s.spawn(|| pool.prove("risc0", &[], &[], None, Some(Duration::from_secs(30)), None));
        // Seen while the proof runs: the dispatcher's own, naming the RISC Zero slot.
        let started = Instant::now();
        let mut seen = None;
        while started.elapsed() < Duration::from_secs(3) && seen.is_none() {
            seen = coexist::read(&busy_file(), Kind::Busy, coexist::now_unix());
            std::thread::sleep(Duration::from_millis(20));
        }
        let m = seen.expect("no busy marker while the RISC Zero proof ran");
        assert_eq!(m.pid, std::process::id());
        assert_eq!(m.what, "risc0:metal:0");
        assert_eq!(m.bytes, 64 << 20, "the proof's reservation");
        proof.join().unwrap().expect("the mock proof");
    });
    assert!(!busy_file().exists(), "the marker outlived the proof");

    // A failed proof removes it too.
    let pool = metal_pool(&[("MOCK_CRASH_ON", "prove")], &[]);
    assert!(pool
        .prove("risc0", &[], &[], None, Some(Duration::from_secs(10)), None)
        .is_err());
    assert!(!busy_file().exists(), "the marker outlived a failed proof");

    // An SP1 proof writes none: it is the one the marker would hold back.
    let pool = metal_pool(&[], &[("MOCK_PROVE_DELAY_SECS", "2")]);
    std::thread::scope(|s| {
        let proof =
            s.spawn(|| pool.prove("sp1", &[], &[], None, Some(Duration::from_secs(30)), None));
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(1500) {
            assert!(!busy_file().exists(), "an SP1 proof wrote the busy marker");
            std::thread::sleep(Duration::from_millis(20));
        }
        proof.join().unwrap().expect("the mock SP1 proof");
    });
}

#[test]
fn a_proof_refused_by_a_worker_that_paused_meanwhile_waits_for_free() {
    let _ = std::fs::remove_file(state_file());
    let fail = [
        ("MOCK_FAIL_ON", "prove"),
        ("MOCK_PROVE_DELAY_SECS", "2"),
        (
            "MOCK_FAIL_MESSAGE",
            "SP1 on Metal is paused for memory (test)",
        ),
    ];
    // Control: no record, so the worker's error is the job's (it costs an attempt).
    let pool = metal_pool(&[], &fail);
    let e = pool
        .prove("sp1", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect_err("the mock refuses");
    assert!(
        e.downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>()
            .is_none(),
        "{e:#}"
    );
    assert!(
        e.downcast_ref::<zkminer_prover_protocol::types::WorkerProofError>()
            .is_some(),
        "{e:#}"
    );

    // The worker's record turns paused while the proof is in flight (after the dispatch, which
    // checks it): the refusal is a free wait for memory.
    let pool = metal_pool(&[], &fail);
    let pid = pool.test_pid("sp1:metal:0").expect("pid");
    assert!(pid > 0);
    let now = coexist::now_unix().as_secs();
    let paused = Record {
        level: Level::Paused,
        pid,
        at: now,
        changed: now,
        dropped: now,
        risen: 0,
        backoff: 0,
        reason: "a server start was refused: test".into(),
    };
    let e = std::thread::scope(|s| {
        let proof =
            s.spawn(|| pool.prove("sp1", &[], &[], None, Some(Duration::from_secs(30)), None));
        std::thread::sleep(Duration::from_millis(700));
        std::fs::write(state_file(), paused.to_line()).unwrap();
        proof.join().unwrap().expect_err("the mock refuses")
    });
    let shortage = e
        .downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>()
        .unwrap_or_else(|| panic!("not a free wait: {e:#}"));
    assert!(!shortage.attempted);
    assert_eq!(shortage.slot_key, "sp1:metal:0");

    // A record whose writer is not the slot's live worker holds nothing: the error stays.
    let gone = Record { pid: 1, ..paused };
    std::fs::write(state_file(), gone.to_line()).unwrap();
    let pool = metal_pool(&[], &fail);
    let e = pool
        .prove("sp1", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect_err("the mock refuses");
    assert!(
        e.downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>()
            .is_none(),
        "{e:#}"
    );
    let _ = std::fs::remove_file(state_file());
}

#[test]
fn an_idle_measure_worker_holding_memory_is_recycled_for_a_proof() {
    const HOLD_MIB: u64 = 4096;
    let mut pool = metal_pool(&[], &[]);
    pool.insert_test_measure_worker(
        "sp1",
        0,
        mock(),
        env(&[("MOCK_BACKEND", "sp1"), ("MOCK_HOLD_MIB", "4096")]),
    )
    .expect("mock measure worker");
    // Its memory is touched at start: wait until its footprint shows it.
    let started = Instant::now();
    let held = loop {
        let held = pool
            .test_idle_host_holdings_except("risc0")
            .into_iter()
            .find(|(k, _)| k == "sp1:measure:0")
            .map(|(_, h)| h)
            .unwrap_or(0);
        if held >= (HOLD_MIB << 20) * 9 / 10 || started.elapsed() > Duration::from_secs(10) {
            break held;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(
        held >= (HOLD_MIB << 20) * 9 / 10,
        "the measure worker's {} MiB is not counted ({held} B)",
        HOLD_MIB
    );
    // Also for an SP1 proof: a measure worker is never a proof's warm sibling.
    assert!(pool
        .test_idle_host_holdings_except("sp1")
        .iter()
        .any(|(k, _)| k == "sp1:measure:0"));
    assert_eq!(
        pool.test_measure_slot_state("sp1", 0).map(|s| s.0),
        Some(true)
    );

    // A RISC Zero proof that fits only with the measure worker's memory back: 2 GiB more than is
    // free beyond the 3 GiB reserve (the mock's 4 GiB covers it with room for drift).
    let available = zkminer_prover::memory::mem_available_bytes().expect("readable");
    let want =
        (available + 2 * GIB).saturating_sub(zkminer_prover::memory::DEFAULT_HOST_RESERVE_BYTES);
    assert!(
        pool.test_make_host_room("risc0:metal:0", want),
        "no room made for {:.1} GiB with {:.1} GiB available",
        want as f64 / GIB as f64,
        available as f64 / GIB as f64
    );
    assert_eq!(
        pool.test_measure_slot_state("sp1", 0).map(|s| s.0),
        Some(false),
        "the measure worker was not recycled"
    );
}
