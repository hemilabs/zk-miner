//! The Keccak STARK CPU unit's `Rewrap` against the mock worker acting as the unit
//! (`MOCK_PQ_UNIT`): what a `Rewrap` waits for without spending its own time, when it gives up
//! without running, and what ends the unit.
//!
//! Run with: `cargo test -p zkminer-prover --features testing --test pq_unit`
#![cfg(feature = "testing")]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zkminer_prover::dispatcher::WorkerPool;
use zkminer_prover::pq_unit::{PqUnit, RewrapRefused, UnitBusy};
use zkminer_prover::slept::Deadline;

/// What the mock unit answers `PqParams` with (`mock_worker.rs`'s `MOCK_PQ_PARAMS`).
const PARAMS: [u8; 32] = [0x5a; 32];

fn mock_worker_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mock-worker"))
}

/// A risc0 worker of this host's risc0, so the unit's handshake takes it.
fn risc0_env() -> HashMap<String, String> {
    HashMap::from([
        ("MOCK_BACKEND".to_string(), "risc0".to_string()),
        (
            "MOCK_SDK_VERSION".to_string(),
            format!(
                "risc0-zkvm {}.0",
                zkminer_prover_protocol::RISC0_ZKVM_MAJOR_MINOR
            ),
        ),
    ])
}

/// The mock unit answering each `Rewrap` as `mode` after `ms` milliseconds, recording to `record`.
fn unit_env(mode: &str, ms: u64, record: Option<&std::path::Path>) -> HashMap<String, String> {
    let mut env = risc0_env();
    env.insert("MOCK_PQ_UNIT".to_string(), mode.to_string());
    env.insert("MOCK_REWRAP_MS".to_string(), ms.to_string());
    if let Some(r) = record {
        env.insert("MOCK_RECORD_TO".to_string(), r.display().to_string());
    }
    env
}

fn unit(mode: &str, ms: u64, record: Option<&std::path::Path>) -> Arc<PqUnit> {
    let unit = Arc::new(PqUnit::new(Some(mock_worker_path())));
    unit.set_test_env(unit_env(mode, ms, record));
    unit
}

fn no_card(_: [u8; 32], _: u32, _: u64, _: &Deadline) -> Option<(u64, String)> {
    None
}

/// A file the mock unit records to. On Windows it runs at Low integrity, as every worker does, so
/// its directory is labelled for it to write in.
fn record_file(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zkminer-pq-unit-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(windows)]
    zkminer_prover::windows_sandbox::label_low_writable_for_tests(&dir).unwrap();
    dir.join("record.txt")
}

fn remove_record(record: &std::path::Path) {
    if let Some(dir) = record.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// The pids the mock unit answered `Rewrap`s from, in order.
fn rewrap_pids(record: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(record)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix("rewrap pid=").map(str::to_string))
        .collect()
}

/// Two jobs' `Rewrap`s at once: the second waits for the first, and that wait is none of its own
/// time. Each takes 2 s on the unit and may take 3 s once the unit works on it; counted from when it
/// was asked, as before, the second had ~1 s left after its wait and was killed.
#[test]
fn a_rewrap_waiting_for_the_unit_spends_none_of_its_own_time() {
    let unit = unit("ok", 2_000, None);
    unit.ensure_ready(PARAMS).expect("the mock unit starts");
    let stage = Deadline::after(Duration::from_secs(120));
    let limit = Duration::from_secs(3);
    let runs: Vec<_> = (0..2)
        .map(|_| {
            let unit = unit.clone();
            std::thread::spawn(move || {
                unit.rewrap(
                    PARAMS,
                    b"succinct",
                    0,
                    stage,
                    Duration::ZERO,
                    limit,
                    |_, _| Ok(()),
                    &no_card,
                )
            })
        })
        .collect();
    for r in runs {
        let done = r.join().unwrap();
        let done = done.unwrap_or_else(|e| panic!("both Rewraps finish: {e:#}"));
        assert_eq!(done.stark_receipt, b"mock keccak receipt");
        assert!(
            done.wall_secs < 3.0,
            "its own time only: {}",
            done.wall_secs
        );
    }
}

/// A `Rewrap` that cannot have the unit before less than a minute is left of its stage's deadline
/// gives up without running and without taking its host charge (`UnitBusy`, not a try); one whose
/// charge is refused gives up without asking the unit, and the next in line still runs.
#[test]
fn a_rewrap_that_never_ran_says_so_and_holds_nothing() {
    let record = record_file("busy");
    let unit = unit("ok", 4_000, Some(&record));
    unit.ensure_ready(PARAMS).expect("the mock unit starts");
    let first = {
        let unit = unit.clone();
        std::thread::spawn(move || {
            unit.rewrap(
                PARAMS,
                b"succinct",
                0,
                Deadline::after(Duration::from_secs(120)),
                Duration::ZERO,
                Duration::from_secs(10),
                |_, _| Ok(()),
                &no_card,
            )
        })
    };
    // In line behind it, with 62 s of stage left: it may wait 2 s.
    std::thread::sleep(Duration::from_millis(500));
    let charged = AtomicBool::new(false);
    let asked = Instant::now();
    let e = unit
        .rewrap(
            PARAMS,
            b"succinct",
            0,
            Deadline::after(Duration::from_secs(62)),
            Duration::ZERO,
            Duration::from_secs(10),
            |_, _| {
                charged.store(true, Ordering::SeqCst);
                Ok(())
            },
            &no_card,
        )
        .expect_err("the unit stays busy past its wait");
    assert!(e.downcast_ref::<UnitBusy>().is_some(), "{e:#}");
    assert!(
        asked.elapsed() < Duration::from_secs(4),
        "{:?}",
        asked.elapsed()
    );
    assert!(!charged.load(Ordering::SeqCst), "no charge while in line");
    first.join().unwrap().expect("the first one runs");

    // A refused charge: the unit is not asked, and the turn is given back.
    let e = unit
        .rewrap(
            PARAMS,
            b"succinct",
            0,
            Deadline::after(Duration::from_secs(120)),
            Duration::ZERO,
            Duration::from_secs(10),
            |_, _| -> anyhow::Result<()> { anyhow::bail!("short of host memory") },
            &no_card,
        )
        .expect_err("refused");
    assert!(format!("{e:#}").contains("short of host memory"), "{e:#}");
    assert_eq!(
        rewrap_pids(&record).len(),
        1,
        "only the first reached the unit"
    );
    unit.rewrap(
        PARAMS,
        b"succinct",
        0,
        Deadline::after(Duration::from_secs(120)),
        Duration::ZERO,
        Duration::from_secs(10),
        |_, _| Ok(()),
        &no_card,
    )
    .expect("the next in line runs");
    remove_record(&record);
}

/// A card whose proof-of-work kernel hangs holds the Rewrap no longer than the Rewrap's own time:
/// the card's watchdog fires at the Rewrap's deadline at the latest, and no other card is tried
/// after it. With a fixed 90 s per card, two hung cards held the job's stage, and the release
/// behind it, three minutes past its time.
#[test]
fn a_hung_card_grind_ends_at_the_rewraps_deadline() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    for i in 0..2 {
        let mut env = risc0_env();
        env.insert("MOCK_HANG_ON".to_string(), "grind".to_string());
        pool.insert_test_worker(&format!("risc0:cuda:{i}"), "risc0", mock_worker_path(), env)
            .expect("a mock card worker starts");
    }
    pool.pq_unit().set_path(Some(mock_worker_path()));
    pool.pq_unit().set_test_env(unit_env("grind", 0, None));
    pool.pq_unit()
        .ensure_ready(PARAMS)
        .expect("the mock unit starts");
    let asked = Instant::now();
    let r = pool.rewrap_keccak(
        PARAMS,
        b"succinct",
        0,
        Deadline::after(Duration::from_secs(120)),
        Duration::ZERO,
        Duration::from_secs(15),
    );
    let took = asked.elapsed();
    assert!(took < Duration::from_secs(30), "{took:?}: {r:?}");
    assert!(r.is_err(), "the unit's own watchdog ended it: {r:?}");
}

/// A unit that refuses a receipt is not kept: the next Rewrap runs on a fresh one. The unit is the
/// one worker kept across every requester's job, and one that refuses every receipt (no longer the
/// miner's code) used to fail every Keccak STARK job until the miner restarted.
#[test]
fn a_unit_that_refuses_a_receipt_is_replaced() {
    let record = record_file("refuse");
    let refusing = unit("refuse", 0, Some(&record));
    for _ in 0..2 {
        let e = refusing
            .rewrap(
                PARAMS,
                b"succinct",
                0,
                Deadline::after(Duration::from_secs(120)),
                Duration::ZERO,
                Duration::from_secs(30),
                |_, _| Ok(()),
                &no_card,
            )
            .expect_err("refused");
        assert!(e.downcast_ref::<RewrapRefused>().is_some(), "{e:#}");
    }
    let pids = rewrap_pids(&record);
    assert_eq!(pids.len(), 2, "{pids:?}");
    assert_ne!(pids[0], pids[1], "a fresh unit for the second: {pids:?}");
    // And one the caller retires (its answer failed the caller's check) too.
    let record2 = record_file("retire");
    let ok = unit("ok", 0, Some(&record2));
    let run = || {
        ok.rewrap(
            PARAMS,
            b"succinct",
            0,
            Deadline::after(Duration::from_secs(120)),
            Duration::ZERO,
            Duration::from_secs(30),
            |_, _| Ok(()),
            &no_card,
        )
        .expect("answered")
    };
    run();
    run();
    ok.retire();
    run();
    let pids = rewrap_pids(&record2);
    assert_eq!(pids.len(), 3, "{pids:?}");
    assert_eq!(pids[0], pids[1], "kept while its answers pass: {pids:?}");
    assert_ne!(pids[1], pids[2], "a fresh unit once retired: {pids:?}");
    remove_record(&record);
    remove_record(&record2);
}
