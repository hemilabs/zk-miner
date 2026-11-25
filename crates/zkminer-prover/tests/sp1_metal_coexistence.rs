//! SP1 Metal port ZS11: the dispatcher's side of RISC Zero and SP1 sharing the Apple GPU, with the
//! mock worker standing in for both workers (the real-worker run is in the item note,
//! `docs/metal-port-notes/SP1-ZS11.md`):
//!
//! - while a RISC Zero proof holds the Apple GPU, the busy marker the SP1 workers read is there,
//!   naming that proof, and it is gone when the proof has ended (also when it failed);
//! - an SP1 proof the worker refused because it paused for memory in the meantime (its refused
//!   marker for that request says so) waits for memory for free (`HostMemoryShortage`, nothing
//!   attempted), while the same error without the marker stays the worker's error, also when the
//!   worker's record says paused (a pause written after a real failure, fix round 1);
//! - the busy marker is there from the start of a RISC Zero dispatch, also while its worker is
//!   respawned before the proof (fix round 1);
//! - a lasting SP1 pause that only an idle RISC Zero worker's memory keeps recycles that worker,
//!   once per rate-limit period (fix round 1);
//! - the early RISC Zero respawn after a proof holds the Apple GPU's guard and the busy marker, or
//!   is left to the next job while another proof holds the GPU (fix round 2);
//! - an idle SP1 measure worker holding memory (its CPU prover on a Mac) is something a proof may
//!   recycle for host RAM, and `make_host_room` does recycle it when that makes the proof fit.
//!
//! macOS only (the paths are macOS-gated). The tests share this process's state file, busy marker
//! and the paused-reclaim rate limit, so each takes [`serial`] first (fix round 1: a plain parallel
//! `cargo test` failed otherwise):
//!   cargo test -p zkminer-prover --features testing --test sp1_metal_coexistence
#![cfg(all(feature = "testing", target_os = "macos"))]

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use zkminer_prover::dispatcher::WorkerPool;
use zkminer_prover::sp1_metal_adapt::{Level, Record};
use zkminer_prover::sp1_metal_coexist::{self as coexist, Kind};

const GIB: u64 = 1 << 30;

/// One test at a time: they share this process's marker and state files.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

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
    let _serial = serial();
    let _ = std::fs::remove_file(state_file());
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

fn refused_file() -> PathBuf {
    coexist::refused_file(&state_file())
}

#[test]
fn a_proof_refused_by_a_worker_that_paused_meanwhile_waits_for_free() {
    let _serial = serial();
    let _ = std::fs::remove_file(state_file());
    let _ = std::fs::remove_file(refused_file());
    let refused = refused_file().to_string_lossy().into_owned();
    let fail = [
        ("MOCK_FAIL_ON", "prove"),
        ("MOCK_PROVE_DELAY_SECS", "2"),
        (
            "MOCK_FAIL_MESSAGE",
            "SP1 on Metal is paused for memory (test)",
        ),
    ];
    let not_free = |e: &anyhow::Error| {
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
    };
    // Control: no marker, so the worker's error is the job's (it costs an attempt).
    let pool = metal_pool(&[], &fail);
    let e = pool
        .prove("sp1", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect_err("the mock refuses");
    not_free(&e);

    // Fix round 1: the worker's record turns paused while the proof is in flight, but the worker
    // did not mark this refusal (a real failure, then a pause): the error stays the job's.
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
    not_free(&e);
    let _ = std::fs::remove_file(state_file());

    // The worker marks its refusal for this request before it sends it: a free wait for memory,
    // and the marker is consumed.
    let mut marked = fail.to_vec();
    marked.push(("MOCK_REFUSED_FILE", refused.as_str()));
    let pool = metal_pool(&[], &marked);
    let e = pool
        .prove("sp1", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect_err("the mock refuses");
    let shortage = e
        .downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>()
        .unwrap_or_else(|| panic!("not a free wait: {e:#}"));
    assert!(!shortage.attempted);
    assert_eq!(shortage.slot_key, "sp1:metal:0");
    assert!(!refused_file().exists(), "the marker was not consumed");

    // A marker for another request, or of another process, is not this refusal's.
    for (pid, what) in [(1, None), (0, Some("0"))] {
        let pool = metal_pool(&[], &fail);
        let worker = pool.test_pid("sp1:metal:0").expect("pid");
        let marker = coexist::Marker {
            kind: Kind::Refused,
            pid: if pid == 0 { worker } else { pid },
            at: coexist::now_unix().as_secs(),
            bytes: 0,
            what: what.unwrap_or("1").to_string(),
        };
        let e = std::thread::scope(|s| {
            let proof =
                s.spawn(|| pool.prove("sp1", &[], &[], None, Some(Duration::from_secs(30)), None));
            std::thread::sleep(Duration::from_millis(700));
            coexist::write(&refused_file(), &marker).unwrap();
            proof.join().unwrap().expect_err("the mock refuses")
        });
        not_free(&e);
        let _ = std::fs::remove_file(refused_file());
    }
}

/// Fix round 1 (review r1's race): the busy marker is written as the RISC Zero dispatch takes the
/// Apple GPU, before its host memory is reserved and before its worker is respawned (2 s here, a
/// slow-starting worker), so an SP1 background start in that window is deferred.
#[test]
fn the_busy_marker_is_there_while_the_admitted_risc0_worker_respawns() {
    use std::os::unix::fs::PermissionsExt;
    let _serial = serial();
    let _ = std::fs::remove_file(state_file());
    let dir = std::env::temp_dir().join(format!("zkminer-zs11-slow-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let slow = dir.join("slow-risc0");
    std::fs::write(
        &slow,
        format!("#!/bin/sh\nsleep 2\nexec '{}' \"$@\"\n", mock().display()),
    )
    .unwrap();
    std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(30)));
    pool.insert_test_worker(
        "risc0:metal:0",
        "risc0",
        slow,
        env(&[("MOCK_BACKEND", "risc0"), ("MOCK_PROVE_DELAY_SECS", "2")]),
    )
    .expect("slow mock RISC Zero worker");
    pool.test_set_gpu_tag("risc0:metal:0", "metal");
    pool.insert_test_worker(
        "sp1:metal:0",
        "sp1",
        mock(),
        env(&[("MOCK_BACKEND", "sp1")]),
    )
    .expect("mock SP1 worker");
    pool.test_set_gpu_tag("sp1:metal:0", "metal");
    pool.test_set_expected_host_peak("risc0", 64 << 20);
    pool.test_set_expected_host_peak("sp1", 64 << 20);
    // The RISC Zero worker was recycled (as for SP1), so the dispatch respawns it.
    let gone = pool.test_evict_idle_siblings("sp1:metal:0", &["risc0:metal:0".to_string()]);
    assert_eq!(gone, vec!["risc0:metal:0".to_string()]);
    assert_eq!(pool.test_has_handle("risc0:metal:0"), Some(false));
    let _ = std::fs::remove_file(busy_file());

    let mut reserved_without_marker = Duration::ZERO;
    let mut first_marker = None;
    std::thread::scope(|s| {
        let t0 = Instant::now();
        let proof =
            s.spawn(|| pool.prove("risc0", &[], &[], None, Some(Duration::from_secs(30)), None));
        let mut last = Instant::now();
        while t0.elapsed() < Duration::from_secs(5) {
            let marker = coexist::read(&busy_file(), Kind::Busy, coexist::now_unix()).is_some();
            let reserved = pool.reserved_host_memory() > 0;
            let dt = last.elapsed();
            last = Instant::now();
            if reserved && !marker {
                reserved_without_marker += dt;
            }
            if marker && first_marker.is_none() {
                first_marker = Some(t0.elapsed());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        proof.join().unwrap().expect("the mock proof");
    });
    eprintln!(
        "ZS11: reserved with no busy marker for {:.2} s; busy marker first seen {first_marker:?} \
         after prove()",
        reserved_without_marker.as_secs_f64()
    );
    // One poll interval of slack: the reservation and the marker are read at different instants.
    assert!(
        reserved_without_marker <= Duration::from_millis(100),
        "{:.2} s reserved with no busy marker",
        reserved_without_marker.as_secs_f64()
    );
    let first = first_marker.expect("no busy marker");
    assert!(
        first < Duration::from_millis(500),
        "first seen after {first:?}"
    );
    assert!(!busy_file().exists(), "the marker outlived the proof");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Fix round 2 (review r2): the early respawn of a RISC Zero Metal worker after its proof
/// (`respawn_early_in_background`, here its count-recycle branch; the growth net's respawn goes
/// through the same `respawn_metal_beside_sp1`) is left to the next job while another proof holds
/// the Apple GPU, and otherwise brings the new worker up holding the GPU's guard with the busy
/// marker there (a 2 s slow-starting RISC Zero mock, so the respawn can be watched).
#[test]
fn the_early_risc0_respawn_holds_the_apple_gpu() {
    use std::os::unix::fs::PermissionsExt;
    let _serial = serial();
    let _ = std::fs::remove_file(state_file());
    let dir = std::env::temp_dir().join(format!("zkminer-zs11-early-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let slow = dir.join("slow-risc0");
    std::fs::write(
        &slow,
        format!("#!/bin/sh\nsleep 2\nexec '{}' \"$@\"\n", mock().display()),
    )
    .unwrap();
    std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o755)).unwrap();
    let key = "risc0:metal:0";
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(30)));
    pool.insert_test_worker(key, "risc0", slow, env(&[("MOCK_BACKEND", "risc0")]))
        .expect("slow mock RISC Zero worker");
    pool.test_set_gpu_tag(key, "metal");
    pool.insert_test_worker(
        "sp1:metal:0",
        "sp1",
        mock(),
        env(&[("MOCK_BACKEND", "sp1")]),
    )
    .expect("mock SP1 worker");
    pool.test_set_gpu_tag("sp1:metal:0", "metal");
    pool.test_set_expected_host_peak("risc0", 64 << 20);
    pool.test_set_expected_host_peak("sp1", 64 << 20);
    // One proof with no count recycle, then a threshold of one: the respawn after it is due.
    pool.test_set_recycle_after(key, 0);
    pool.prove("risc0", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect("the mock proof");
    let pid = pool.test_pid(key).expect("pid");
    assert_ne!(pid, 0);
    // The proof recorded the RISC Zero group's high-water mark (fix round 2).
    assert!(pool.test_risc0_metal_high_water() > 0);
    pool.test_set_recycle_after(key, 1);
    let _ = std::fs::remove_file(busy_file());

    // Another proof holds the Apple GPU: left to the next job, the worker kept.
    let gpu = pool.test_gpu_lock(key).expect("the Apple GPU's guard");
    {
        let _held = gpu.lock().unwrap();
        let t0 = Instant::now();
        pool.test_respawn_early_in_background(key, pid, 1, None);
        let waited = t0.elapsed();
        assert!(
            waited >= Duration::from_millis(400) && waited < Duration::from_secs(2),
            "{waited:?}"
        );
        assert_eq!(
            pool.test_pid(key),
            Some(pid),
            "respawned beside another proof"
        );
        assert!(!busy_file().exists());
    }

    // The GPU is free: the respawn holds its guard and the busy marker while the worker starts.
    let mut marker_seen = None;
    let mut guard_free_while_respawning = false;
    std::thread::scope(|s| {
        let t0 = Instant::now();
        let respawn = s.spawn(|| pool.test_respawn_early_in_background(key, pid, 1, None));
        while !respawn.is_finished() && t0.elapsed() < Duration::from_secs(10) {
            if let Some(m) = coexist::read(&busy_file(), Kind::Busy, coexist::now_unix()) {
                marker_seen.get_or_insert((t0.elapsed(), m.what));
                if t0.elapsed() > Duration::from_millis(300) && gpu.try_lock().is_ok() {
                    guard_free_while_respawning = true;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        respawn.join().unwrap();
    });
    eprintln!("ZS11: early respawn's busy marker first seen {marker_seen:?}");
    let (first, what) = marker_seen.expect("no busy marker during the early respawn");
    assert!(
        first < Duration::from_millis(500),
        "first seen after {first:?}"
    );
    assert_eq!(what, key);
    assert!(
        !guard_free_while_respawning,
        "the respawn did not hold the GPU's guard"
    );
    let new_pid = pool.test_pid(key).expect("pid");
    assert!(new_pid != 0 && new_pid != pid, "not respawned: {new_pid}");
    assert!(!busy_file().exists(), "the marker outlived the respawn");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Fix round 1 (rule 6 with live workers, review r1's mock): an SP1 worker paused for 120 s with an
/// idle RISC Zero Metal worker whose memory is what keeps the pause is given that memory once; a
/// second call inside the 10 min rate limit does nothing. The RISC Zero mock holds what this Mac
/// has free beyond the 2^27 need plus 3 GiB, so the free figure falls below the need.
#[test]
fn a_lasting_pause_recycles_the_idle_risc0_worker_once() {
    use zkminer_prover::sp1_metal_adapt::Config;
    let _serial = serial();
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(30)));
    pool.insert_test_worker(
        "sp1:metal:0",
        "sp1",
        mock(),
        env(&[("MOCK_BACKEND", "sp1")]),
    )
    .expect("mock SP1 worker");
    pool.test_set_gpu_tag("sp1:metal:0", "metal");
    let sp1_pid = pool.test_pid("sp1:metal:0").expect("pid");
    let now = coexist::now_unix().as_secs();
    let record = |at| Record {
        level: Level::Paused,
        pid: sp1_pid,
        at,
        changed: now - 120,
        dropped: now - 120,
        risen: 0,
        backoff: 0,
        reason: "test".into(),
    };
    std::fs::write(state_file(), record(now).to_line()).unwrap();
    let need = pool.expected_host_peak("sp1")
        + zkminer_prover::sp1_metal_sizing::RESERVE_BYTES
        + Config::DEFAULT.margin;
    let available = zkminer_prover::memory::mem_available_bytes().expect("readable");
    assert!(
        available > need,
        "this Mac has {:.1} GiB available, the test needs more than {:.1} GiB",
        available as f64 / GIB as f64,
        need as f64 / GIB as f64
    );
    let hold_mib = ((available - need + 3 * GIB) >> 20).to_string();
    pool.insert_test_worker(
        "risc0:metal:0",
        "risc0",
        mock(),
        env(&[("MOCK_BACKEND", "risc0"), ("MOCK_HOLD_MIB", &hold_mib)]),
    )
    .expect("mock RISC Zero worker");
    pool.test_set_gpu_tag("risc0:metal:0", "metal");
    let t0 = Instant::now();
    while zkminer_prover::memory::mem_available_bytes().unwrap_or(0) >= need
        && t0.elapsed() < Duration::from_secs(15)
    {
        std::thread::sleep(Duration::from_millis(200));
    }
    std::fs::write(
        state_file(),
        record(coexist::now_unix().as_secs()).to_line(),
    )
    .unwrap();
    let done = pool.make_room_for_paused_sp1();
    eprintln!("ZS11: hold {hold_mib} MiB; first call: {done:?}");
    let alive = pool.test_has_handle("risc0:metal:0");
    let again = pool.make_room_for_paused_sp1();
    let _ = std::fs::remove_file(state_file());
    let done = done.expect("no recycle for a lasting pause");
    assert!(
        done.contains("recycled the idle risc0:metal:0") && done.contains("so it can resume"),
        "{done}"
    );
    assert_eq!(alive, Some(false), "the RISC Zero worker still runs");
    assert_eq!(again, None, "the rate limit did not hold");
}

#[test]
fn an_idle_measure_worker_holding_memory_is_recycled_for_a_proof() {
    let _serial = serial();
    let _ = std::fs::remove_file(state_file());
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
