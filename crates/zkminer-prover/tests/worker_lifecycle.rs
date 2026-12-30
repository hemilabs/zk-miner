//! Integration tests for the worker lifecycle: timeout → kill → EOF → cleanup → respawn.
//!
//! Uses a mock worker binary (`mock-worker`) that speaks the IPC protocol and
//! can be configured via env vars passed through spawn_env:
//! - `MOCK_HANG_ON`: hang on "benchmark", "prove", or "both"
//! - `MOCK_CRASH_ON`: exit(1) on "benchmark", "prove", or "both"
//!
//! Run with: `cargo test -p zkminer-prover --features testing --test worker_lifecycle`
#![cfg(feature = "testing")]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zkminer_prover::dispatcher::WorkerPool;

fn mock_worker_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mock-worker"))
}

fn mock_env(hang_on: &str, crash_on: &str) -> HashMap<String, String> {
    let mut env = HashMap::new();
    if !hang_on.is_empty() {
        env.insert("MOCK_HANG_ON".to_string(), hang_on.to_string());
    }
    if !crash_on.is_empty() {
        env.insert("MOCK_CRASH_ON".to_string(), crash_on.to_string());
    }
    env.insert("MOCK_BACKEND".to_string(), "mock".to_string());
    env
}

// ---- risc0 version skew (P31-19) ----

/// The host prefixes its own risc0's Groth16 seal selector to every risc0 proof, so a worker built on
/// another risc0 (a stale 3.0 worker in ~/.zkminer/provers under a 3.1 host) or on another protocol
/// version must fail the handshake: never advertised, so no job is claimed for it.
#[test]
fn a_worker_on_another_risc0_or_protocol_is_refused_at_the_handshake() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(5)));
    let skewed = |sdk: &str, proto: Option<u32>| {
        let mut env = mock_env("", "");
        env.insert("MOCK_BACKEND".to_string(), "risc0".to_string());
        env.insert("MOCK_SDK_VERSION".to_string(), sdk.to_string());
        if let Some(p) = proto {
            env.insert("MOCK_PROTOCOL_VERSION".to_string(), p.to_string());
        }
        env
    };
    let this = format!(
        "risc0-zkvm {}.0",
        zkminer_prover_protocol::RISC0_ZKVM_MAJOR_MINOR
    );
    let err = pool
        .insert_test_worker(
            "risc0:a",
            "risc0",
            mock_worker_path(),
            skewed("risc0-zkvm 3.0.6", None),
        )
        .expect_err("a risc0 3.0 worker must be refused");
    assert!(format!("{err:#}").contains("risc0-zkvm 3.0.6"), "{err:#}");
    // A decline, as for another protocol: it fails every start the same way, so its slot must not
    // stay a healthy one that respawns while jobs are claimed for it.
    assert!(
        format!("{err:#}").contains(zkminer_prover_protocol::types::WORKER_DECLINED),
        "not a decline: {err:#}"
    );
    // risc0 3.1 (GHSA-2hwm-f3w3-mqh4): its receipts do not verify under 3.2's verifier.
    let err = pool
        .insert_test_worker(
            "risc0:a31",
            "risc0",
            mock_worker_path(),
            skewed("risc0-zkvm 3.1.0", None),
        )
        .expect_err("a risc0 3.1 worker must be refused");
    assert!(format!("{err:#}").contains("risc0-zkvm 3.1.0"), "{err:#}");
    assert!(
        format!("{err:#}").contains(zkminer_prover_protocol::types::WORKER_DECLINED),
        "not a decline: {err:#}"
    );
    let old = zkminer_prover_protocol::PROTOCOL_VERSION - 1;
    let err = pool
        .insert_test_worker(
            "risc0:b",
            "risc0",
            mock_worker_path(),
            skewed(&this, Some(old)),
        )
        .expect_err("a previous-protocol worker must be refused");
    assert!(
        format!("{err:#}").contains("Protocol version mismatch"),
        "{err:#}"
    );
    assert!(
        !pool.is_backend_healthy("risc0"),
        "a refused worker left risc0 healthy"
    );
    pool.insert_test_worker("risc0:c", "risc0", mock_worker_path(), skewed(&this, None))
        .expect("this build's risc0 on this protocol is accepted");
}

// ---- Handshake ----

/// W11-e-multigpu-1: a worker pinned to a card (`GPU_PCI_BUS_ID_ENV`) is asked, after its
/// handshake, which GPUs its runtime shows it. One on its card alone is taken. One that sees
/// another card (the cards were renumbered after one left the device list), none, or two at two
/// starts in a row is declined, so its slot is set aside rather than run a proof on another slot's card. One that
/// cannot say is let through, and a worker pinned to no card is not asked.
#[test]
fn a_worker_not_on_its_card_is_declined() {
    use zkminer_prover::worker::WorkerHandle;
    use zkminer_prover_protocol::types::{GPU_PCI_BUS_ID_ENV, WORKER_DECLINED};
    let spawn = |expected: Option<&str>, seen: Option<&str>| {
        let mut env = mock_env("", "");
        if let Some(pci) = expected {
            env.insert(GPU_PCI_BUS_ID_ENV.to_string(), pci.to_string());
        }
        if let Some(seen) = seen {
            env.insert("MOCK_DEVICES".to_string(), seen.to_string());
        }
        env.insert("CUDA_VISIBLE_DEVICES".to_string(), "1".to_string());
        WorkerHandle::spawn("mock", &mock_worker_path(), &env).map_err(|e| format!("{e:#}"))
    };
    // Its card, in the runtime's spelling (CUDA's 4-digit domain, nvidia-smi's 8, any case).
    assert!(spawn(Some("00000000:02:00.0"), Some("0000:02:00.0")).is_ok());
    assert!(spawn(Some("0000:0a:00.0"), Some("0000:0A:00.0")).is_ok());
    // The first mismatch of a card is a failed start, asked again at the next (a card its driver
    // is resetting can read so for a moment); the second, from a fresh worker, is the decline.
    for (card, seen, says) in [
        (
            "0000:02:00.0",
            "0000:03:00.0",
            "instead of the card at 0000:02:00.0",
        ),
        ("0000:04:00.0", "", "no device"),
        ("0000:05:00.0", "0000:05:00.0,0000:00:02.0", "2 devices"),
    ] {
        let mut errors = (0..2).map(|_| match spawn(Some(card), Some(seen)) {
            Ok(_) => panic!("a worker that sees {seen:?} was taken"),
            Err(e) => e,
        });
        let first = errors.next().unwrap();
        assert!(
            !first.contains(WORKER_DECLINED),
            "declined at once: {first}"
        );
        assert!(
            first.contains("Asked again") && first.contains(says),
            "{first}"
        );
        let err = errors.next().unwrap();
        assert!(err.contains(WORKER_DECLINED), "not a decline: {err}");
        assert!(err.contains(says), "{err}");
        assert!(err.contains("CUDA_VISIBLE_DEVICES=1"), "{err}");
    }
    // A card that reads right again is forgotten: its next mismatch is a first one again.
    assert!(spawn(Some("0000:06:00.0"), Some("0000:07:00.0")).is_err());
    assert!(spawn(Some("0000:06:00.0"), Some("0000:06:00.0")).is_ok());
    let Err(again) = spawn(Some("0000:06:00.0"), Some("0000:07:00.0")) else {
        panic!("a worker on another card was taken");
    };
    assert!(!again.contains(WORKER_DECLINED), "{again}");
    // It cannot say: no opinion.
    assert!(spawn(Some("0000:02:00.0"), None).is_ok());
    // Not pinned to a card: not asked, whatever it would say.
    assert!(spawn(None, Some("0000:03:00.0")).is_ok());
}

/// A worker built for another protocol version (an old one left in `~/.zkminer/provers`, which is
/// searched first) is a DECLINE, not a transient spawn failure: otherwise its slot stays "healthy",
/// is respawned on every dispatch, and the miner claims jobs only a stale worker would take.
#[test]
fn a_worker_of_another_protocol_version_declines() {
    let mut env = mock_env("", "");
    env.insert(
        "MOCK_PROTOCOL_VERSION".to_string(),
        (zkminer_prover_protocol::PROTOCOL_VERSION - 1).to_string(),
    );
    let err = match zkminer_prover::worker::WorkerHandle::spawn("mock", &mock_worker_path(), &env) {
        Ok(_) => panic!("a worker of another protocol version was accepted"),
        Err(e) => format!("{e:#}"),
    };
    assert!(
        err.contains(zkminer_prover_protocol::types::WORKER_DECLINED),
        "not a decline: {err}"
    );
    assert!(err.contains("Protocol version mismatch"), "{err}");
    // It names the binary and the usual cause.
    assert!(
        err.contains(&mock_worker_path().display().to_string()),
        "{err}"
    );
    assert!(err.contains("provers"), "{err}");
    // This build's version is accepted.
    zkminer_prover::worker::WorkerHandle::spawn("mock", &mock_worker_path(), &mock_env("", ""))
        .expect("a worker of this protocol version");
}

// ---- Benchmark timeout tests ----

#[test]
fn benchmark_timeout_kills_and_cleans_up() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(2)));

    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        mock_env("benchmark", ""),
    )
    .expect("failed to spawn mock worker");

    let initial_pid = pool.test_pid("mock:generic").unwrap();
    assert!(initial_pid > 0, "initial PID should be nonzero");
    assert_eq!(pool.test_has_handle("mock:generic"), Some(true));
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));

    // benchmark() catches per-slot errors internally and returns Ok(vec![])
    let result = pool.benchmark("mock");
    assert!(result.is_ok());

    // After timeout kill: handle cleared, PID zeroed, failures NOT incremented
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert_eq!(pool.test_pid("mock:generic"), Some(0));
    assert_eq!(
        pool.test_consecutive_failures("mock:generic"),
        Some(0),
        "intentional kill should not increment consecutive_failures"
    );
}

#[test]
fn benchmark_timeout_then_ensure_alive_respawns() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(2)));

    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        mock_env("benchmark", ""),
    )
    .expect("failed to spawn mock worker");

    let initial_pid = pool.test_pid("mock:generic").unwrap();

    // Trigger timeout kill
    let _ = pool.benchmark("mock");
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));

    // Update spawn_env so the respawned worker doesn't hang
    pool.test_set_spawn_env("mock:generic", mock_env("", ""));

    // Next benchmark call hits ensure_alive → finds handle=None → respawn()
    // using the updated spawn_env. The respawned worker responds normally.
    let result = pool.benchmark("mock");
    assert!(result.is_ok());

    // Verify respawn happened: new PID, handle alive, failures reset
    assert_eq!(pool.test_has_handle("mock:generic"), Some(true));
    let new_pid = pool.test_pid("mock:generic").unwrap();
    assert!(new_pid > 0, "respawned worker should have a nonzero PID");
    assert_ne!(
        new_pid, initial_pid,
        "respawn should produce a different PID"
    );
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
}

/// `benchmark_timeout` bounds each step of a benchmark, not the whole run: a worker whose warm-up and
/// suite each take 2 s (4 s in all) outlives a 3 s timeout, as an Arc A770's risc0 benchmark (over
/// 30 minutes, no step past about 10) outlives the default 1800 s.
#[test]
fn a_benchmark_longer_than_its_timeout_survives_when_each_step_fits() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(3)));
    let mut env = mock_env("", "");
    env.insert("MOCK_BENCHMARK_SECS".to_string(), "2".to_string());
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
        .expect("failed to spawn mock worker");
    let pid = pool.test_pid("mock:generic").unwrap();

    let started = std::time::Instant::now();
    assert!(pool.benchmark("mock").is_ok());
    assert!(
        started.elapsed() >= Duration::from_secs(4),
        "the benchmark should have taken both steps: {:?}",
        started.elapsed()
    );
    assert_eq!(
        pool.test_has_handle("mock:generic"),
        Some(true),
        "the worker was killed"
    );
    assert_eq!(pool.test_pid("mock:generic"), Some(pid));
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
}

// ---- Intel warm-ups ----

/// The pids that warmed up, one line per `Warmup` the mock answered (`MOCK_WARMUP_LOG`).
fn warmups(log: &std::path::Path) -> usize {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .count()
}

fn risc0_env(log: &std::path::Path, hang_on: &str) -> HashMap<String, String> {
    let mut env = mock_env(hang_on, "");
    env.insert("MOCK_BACKEND".to_string(), "risc0".to_string());
    env.insert("MOCK_WARMUP_LOG".to_string(), log.display().to_string());
    env
}

/// On Windows the mock worker runs at Low integrity, as every worker does, so the log's directory is
/// labelled for it to write in.
fn warmup_log(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("zkminer-warmup-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(windows)]
    zkminer_prover::windows_sandbox::label_low_writable_for_tests(&dir).unwrap();
    dir.join("warmups")
}

/// An Intel card's kernels are compiled for it on its first proof, so each is warmed up before it
/// proves. The startup warm-up warms every Intel card and records each: it used to warm only the
/// first slot and record only the backend, so every Intel card warmed up again inside its first
/// claimed proof (on a start that ran no benchmark).
#[test]
fn the_startup_warm_up_warms_each_intel_card_once() {
    let log = warmup_log("each-card");
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    for key in ["risc0:intel:0", "risc0:intel:1"] {
        pool.insert_test_worker(key, "risc0", mock_worker_path(), risc0_env(&log, ""))
            .expect("failed to spawn mock worker");
    }
    pool.warm_up("risc0", Duration::from_secs(60))
        .expect("warm up");
    assert_eq!(warmups(&log), 2, "one warm-up per Intel card");
    for _ in 0..4 {
        pool.prove("risc0", &[], &[], None, Some(Duration::from_secs(10)), None)
            .expect("a warmed card proves");
    }
    assert_eq!(warmups(&log), 2, "a claimed proof warmed a card up again");
    let _ = std::fs::remove_dir_all(log.parent().unwrap());
}

/// A card for `key` with room to spare, read instead of the machine's own: these tests run the
/// warm-up's and the benchmark's VRAM admission (which once locked the slot twice and hung), and must
/// neither depend on what else is on this machine's card nor skip that path where no card is readable.
fn roomy_card(pool: &WorkerPool, key: &str) {
    pool.test_set_cards(
        key,
        vec![Some(zkminer_prover::dispatcher::TestCard {
            total_mib: 32 * 1024,
            ..Default::default()
        })],
    );
}

/// An Intel card whose startup warm-up failed warms up before its first proof, inside the job's
/// deadline, not inside `WARMUP_TIMEOUT` (an hour): a warm-up that hangs is cut where the proof could
/// no longer start (15 s before the deadline), and the job fails with a deadline error.
#[test]
fn an_intel_warm_up_inside_a_claimed_proof_stops_at_its_deadline() {
    let log = warmup_log("deadline");
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker(
        "risc0:cuda:0",
        "risc0",
        mock_worker_path(),
        risc0_env(&log, ""),
    )
    .expect("failed to spawn mock worker");
    pool.insert_test_worker(
        "risc0:intel:0",
        "risc0",
        mock_worker_path(),
        risc0_env(&log, "warmup"),
    )
    .expect("failed to spawn mock worker");
    roomy_card(&pool, "risc0:cuda:0");
    roomy_card(&pool, "risc0:intel:0");
    // The backend warms on the CUDA slot; the Intel card's warm-up hangs and is cut at 3 s.
    pool.warm_up("risc0", Duration::from_secs(3))
        .expect("the backend warms up");
    let before = warmups(&log);

    let eligible = ["gpu-intel0".to_string()];
    let started = std::time::Instant::now();
    let err = pool
        .prove_min_vram(
            "risc0",
            &[],
            &[],
            None,
            Some(Duration::from_secs(600)),
            None,
            None,
            &[],
            &[],
            &mut None,
            Some(started + Duration::from_secs(25)),
            None,
            None,
            zkminer_prover::dispatcher::JobCards {
                eligible: &eligible,
                order: &eligible,
            },
            0,
        )
        .expect_err("a card that cannot warm up cannot prove");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "the warm-up outlived the job: {:?}",
        started.elapsed()
    );
    assert_eq!(
        warmups(&log),
        before + 1,
        "the card warmed up inside the proof"
    );
    assert!(
        err.downcast_ref::<zkminer_prover_protocol::types::ProofDeadlineReached>()
            .is_some()
            || format!("{err:#}").contains("deadline"),
        "{err:#}"
    );
    let _ = std::fs::remove_dir_all(log.parent().unwrap());
}

// ---- Prove timeout tests ----

#[test]
fn prove_timeout_kills_and_cleans_up() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);

    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        mock_env("prove", ""),
    )
    .expect("failed to spawn mock worker");

    let initial_pid = pool.test_pid("mock:generic").unwrap();
    assert!(initial_pid > 0);

    let result = pool.prove("mock", &[], &[], None, Some(Duration::from_secs(2)), None);
    assert!(result.is_err(), "prove should fail after timeout kill");

    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert_eq!(pool.test_pid("mock:generic"), Some(0));
    assert_eq!(
        pool.test_consecutive_failures("mock:generic"),
        Some(0),
        "intentional kill should not increment consecutive_failures"
    );
}

/// A card whose worker stops answering in proof after proof is set aside like one whose worker
/// dies in each: every watchdog kill at the wedge budget counts against it, and after three in a
/// row it is no longer offered work (until its cooldown passes), where it used to get every job.
#[test]
fn a_card_that_hangs_in_three_proofs_in_a_row_is_set_aside() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        mock_env("prove", ""),
    )
    .expect("failed to spawn mock worker");
    for n in 1..=2 {
        let result = pool.prove("mock", &[], &[], None, Some(Duration::from_secs(2)), None);
        assert!(result.is_err(), "hang {n} must fail");
        assert!(
            pool.is_backend_healthy("mock"),
            "not yet set aside after {n}"
        );
    }
    let result = pool.prove("mock", &[], &[], None, Some(Duration::from_secs(2)), None);
    assert!(result.is_err());
    assert!(
        !pool.is_backend_healthy("mock"),
        "three hangs in a row set the card aside"
    );
    // After the cooldown the card counts for new jobs again only once a worker has started there.
    pool.test_pass_retire_cooldown("mock:generic");
    assert!(
        !pool.is_backend_healthy("mock"),
        "the clock alone does not bring it back"
    );
    assert_eq!(pool.retry_cooled_retirements(), 1);
    assert!(pool.is_backend_healthy("mock"), "a worker started there");
    assert!(pool.test_pid("mock:generic").unwrap() > 0);
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
}

#[test]
fn prove_timeout_then_ensure_alive_respawns() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);

    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        mock_env("prove", ""),
    )
    .expect("failed to spawn mock worker");

    let initial_pid = pool.test_pid("mock:generic").unwrap();

    // Trigger timeout kill
    let _ = pool.prove("mock", &[], &[], None, Some(Duration::from_secs(2)), None);

    // Update spawn_env so respawn doesn't hang
    pool.test_set_spawn_env("mock:generic", mock_env("", ""));

    // Next prove call triggers ensure_alive → respawn with updated env
    let result = pool.prove("mock", &[], &[], None, Some(Duration::from_secs(5)), None);
    assert!(result.is_ok(), "prove should succeed after respawn");

    let output = result.unwrap();
    assert_eq!(output.cycles, 1000);

    let new_pid = pool.test_pid("mock:generic").unwrap();
    assert!(new_pid > 0);
    assert_ne!(
        new_pid, initial_pid,
        "respawn should produce a different PID"
    );
}

// ---- Worker crash tests (spontaneous death, not timeout) ----

#[test]
fn benchmark_crash_increments_consecutive_failures() {
    let mut pool = WorkerPool::new(
        HashMap::new(),
        Vec::new(),
        Some(Duration::from_secs(10)), // generous timeout — crash happens instantly
    );

    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        mock_env("", "benchmark"), // crash (exit 1) on benchmark
    )
    .expect("failed to spawn mock worker");

    let _ = pool.benchmark("mock");

    // Crash is NOT an intentional kill — consecutive_failures SHOULD increment
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert_eq!(pool.test_pid("mock:generic"), Some(0));
    assert_eq!(
        pool.test_consecutive_failures("mock:generic"),
        Some(1),
        "crash should increment consecutive_failures"
    );
}

#[test]
fn prove_crash_increments_consecutive_failures() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);

    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        mock_env("", "prove"), // crash on prove
    )
    .expect("failed to spawn mock worker");

    let result = pool.prove("mock", &[], &[], None, Some(Duration::from_secs(10)), None);
    assert!(result.is_err());

    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert_eq!(pool.test_pid("mock:generic"), Some(0));
    assert_eq!(
        pool.test_consecutive_failures("mock:generic"),
        Some(1),
        "crash should increment consecutive_failures"
    );
}

#[test]
fn crash_then_ensure_alive_respawns_successfully() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);

    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        mock_env("", "prove"), // crash on prove
    )
    .expect("failed to spawn mock worker");

    let initial_pid = pool.test_pid("mock:generic").unwrap();

    // First prove crashes
    let _ = pool.prove("mock", &[], &[], None, Some(Duration::from_secs(10)), None);
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(1));

    // Update spawn_env so respawned worker doesn't crash, and reset the
    // backoff counter so respawn proceeds immediately (backoff logic is
    // already tested in unit tests — here we test the respawn mechanics).
    pool.test_set_spawn_env("mock:generic", mock_env("", ""));
    pool.test_reset_failures("mock:generic");

    // Next prove triggers ensure_alive → respawn with clean env
    let result = pool.prove("mock", &[], &[], None, Some(Duration::from_secs(5)), None);
    assert!(result.is_ok(), "prove should succeed after crash + respawn");

    let output = result.unwrap();
    assert_eq!(output.cycles, 1000);

    let new_pid = pool.test_pid("mock:generic").unwrap();
    assert_ne!(new_pid, initial_pid);
    // Successful respawn resets consecutive_failures to 0
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
}

/// What the dispatcher makes of an SP1 worker that lost its `sp1-gpu-server` and exited: a worker
/// death mid-proof like any other. The dead worker is never sent another request, each death counts
/// one failure (the respawn that follows clears it), and the next worker's proof succeeds. A third
/// death with no completed proof between sets the card aside (`note_death_mid_proof`): a server
/// lost in every proof is the card's doing, not one job's. Exit code 75 is told apart only for a host
/// OOM, which `a_lost_server_after_a_host_oom_is_a_memory_shortage` covers.
#[test]
fn a_worker_that_lost_its_server_is_replaced_and_the_next_proof_succeeds() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    let mut env = mock_env("", "prove");
    env.insert(
        "MOCK_CRASH_CODE".to_string(),
        zkminer_prover_protocol::types::WORKER_EXIT_SERVER_LOST.to_string(),
    );
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
        .expect("failed to spawn mock worker");

    let lose_the_server = |pool: &WorkerPool, round: u32| {
        let e = pool
            .prove("mock", &[], &[], None, Some(Duration::from_secs(30)), None)
            .expect_err("this worker exits on every proof");
        assert!(
            e.downcast_ref::<zkminer_prover::worker::WorkerDied>()
                .is_some(),
            "round {round}: {e:#}"
        );
        // Never sent to a dead worker again: the handle is gone, and the PID with it.
        assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
        assert_eq!(pool.test_pid("mock:generic"), Some(0));
    };

    // Two deaths: one failure each, as the respawn between clears it, so the slot stays in use.
    for round in 0..2 {
        lose_the_server(&pool, round);
        assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(1));
    }
    // The third with no proof between sets the card aside.
    lose_the_server(&pool, 2);
    assert!(
        pool.test_consecutive_failures("mock:generic") >= Some(3),
        "the card is set aside after three deaths without a proof"
    );
    pool.prove("mock", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect_err("a card set aside takes no proof");
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));

    // Once its cooldown has passed (here, cleared), a fresh worker proves and the count clears.
    pool.test_set_spawn_env("mock:generic", mock_env("", ""));
    pool.test_reset_failures("mock:generic");
    let output = pool
        .prove("mock", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect("the replacement proves");
    assert_eq!(output.cycles, 1000);
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
}

/// ZS2 (SP1 Metal port): a Mac worker that ended itself at its footprint ceiling
/// (`ZKMINER_WORKER_MAX_FOOTPRINT_BYTES`, exit 137, the status the risc0 Metal worker and now the SP1
/// worker use, after the SP1 worker ended its `sp1-gpu-server-metal`) is a bounded slot failure: the
/// dead worker is never sent another request, the slot is not retired by repeats, and the
/// replacement proves. The same outcome as a cgroup OOM kill on Linux, without reading as a host OOM.
///
/// Two rounds, not three: since main's `note_death_mid_proof` (merged in SP1-MAIN1) a third death in
/// a row with no completed proof sets the card aside for `RETIRE_COOLDOWN`, as for any worker death
/// mid-proof.
#[cfg(target_os = "macos")]
#[test]
fn a_mac_worker_at_its_footprint_ceiling_is_replaced_and_the_next_proof_succeeds() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    let mut env = mock_env("", "prove");
    env.insert(
        "MOCK_CRASH_CODE".to_string(),
        zkminer_prover::metal_sizing::FOOTPRINT_EXIT_CODE.to_string(),
    );
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
        .expect("failed to spawn mock worker");

    for round in 0..2 {
        let e = pool
            .prove("mock", &[], &[], None, Some(Duration::from_secs(30)), None)
            .expect_err("this worker exits on every proof");
        assert!(
            e.downcast_ref::<zkminer_prover::worker::WorkerDied>()
                .is_some(),
            "round {round}: {e:#}"
        );
        assert!(
            e.downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>()
                .is_none(),
            "round {round}: a self-cap is not a host OOM: {e:#}"
        );
        assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
        assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(1));
    }

    pool.test_set_spawn_env("mock:generic", mock_env("", ""));
    let output = pool
        .prove("mock", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect("the replacement proves");
    assert_eq!(output.cycles, 1000);
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
}

/// What a preempted SP1 measurement staged goes with it. SIGKILL skips the executor's own cleanup, and
/// the room is about to be given to the proof, so left there the two add up to a full tmpfs and a
/// SIGBUS.
// `/dev/shm` is Linux's.
#[cfg(target_os = "linux")]
#[test]
// Linux only: there is no `/dev/shm` tmpfs on macOS (POSIX shm is not a directory there), SP1's native
// executor does not stage that way off Linux, and `worker::unlink_group_sp1_shm` is compiled only for
// Linux. On macOS the mock cannot stage, so the test failed with "the mock never staged" (M6).
#[cfg(target_os = "linux")]
fn preempting_an_sp1_measurement_unlinks_what_it_staged() {
    let shm_name = format!("sp1_mocktest{}_t", std::process::id());
    let shm_file = format!("/dev/shm/{shm_name}");
    let mut env = mock_env("execute", "");
    env.insert("MOCK_BACKEND".to_string(), "sp1".to_string());
    env.insert("MOCK_HOLD_SHM".to_string(), shm_name);
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("sp1:measure:0", "sp1", mock_worker_path(), env)
        .expect("failed to spawn mock worker");
    let pool = Arc::new(pool);
    let measurer = {
        let pool = Arc::clone(&pool);
        std::thread::spawn(move || {
            pool.execute_cycles(
                "sp1",
                &[],
                &[],
                Some(Duration::from_secs(120)),
                None,
                None,
                None,
            )
        })
    };
    // The mock names the file only once it is mapped, which is how the kill will find it.
    let started = Instant::now();
    while !std::path::Path::new(&shm_file).exists() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the mock never staged"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    pool.test_preempt_all_inflight_measures();
    let err = measurer.join().unwrap().expect_err("it was preempted");
    assert!(
        err.downcast_ref::<zkminer_prover_protocol::types::MeasurePreempted>()
            .is_some(),
        "{err:#}"
    );
    let leaked = std::path::Path::new(&shm_file).exists();
    let _ = std::fs::remove_file(&shm_file);
    assert!(
        !leaked,
        "preempting a measurement must not leave what it staged in /dev/shm"
    );
}

/// The same preemption with a real SP1 worker and guest, for what they really stage. SP1's executor
/// shares the guest's memory and trace ring with its runner through memfds, not `/dev/shm` files
/// (see `zkminer-prove-sp1`'s confinement), so what it stages is read from the host's shared memory
/// (`Shmem` in `/proc/meminfo`, which counts memfd pages) and must come back once it is preempted.
///
///   ZKMINER_TEST_SP1_WORKER=<zkminer-prove-sp1> cargo test -p zkminer-prover --features testing \\
///     --test worker_lifecycle -- --ignored --test-threads=1 preempting_a_real_sp1_measurement
#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs a real zkminer-prove-sp1, and no other SP1 execution on this host"]
fn preempting_a_real_sp1_measurement_frees_what_it_staged() {
    /// The host's shared memory in use: tmpfs, SysV and memfd pages.
    fn shmem() -> u64 {
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap();
        let kib: u64 = meminfo
            .lines()
            .find_map(|l| l.strip_prefix("Shmem:"))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
            .expect("Shmem in /proc/meminfo");
        kib * 1024
    }
    let worker =
        PathBuf::from(std::env::var("ZKMINER_TEST_SP1_WORKER").expect("the worker to run"));
    let dir = std::env::temp_dir().join(format!("zkminer-preempt-shm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let elf_path = dir.join("guest.elf");
    let exported = std::process::Command::new(&worker)
        .args(["--export-guest", "sha256-chain"])
        .arg(&elf_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(exported.success());
    let elf = std::fs::read(&elf_path).unwrap();
    let before_staging = shmem();
    let staged = || shmem().saturating_sub(before_staging);

    let mut env = HashMap::new();
    env.insert(
        zkminer_prover_protocol::types::SP1_MEASURE_ONLY_ENV.to_string(),
        "1".to_string(),
    );
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("sp1:measure:0", "sp1", worker, env)
        .expect("failed to spawn the SP1 worker");
    let pool = Arc::new(pool);
    let measurer = {
        let pool = Arc::clone(&pool);
        let input = 2_000_000u32.to_le_bytes().to_vec();
        std::thread::spawn(move || {
            pool.execute_cycles(
                "sp1",
                &elf,
                &input,
                Some(Duration::from_secs(300)),
                None,
                None,
                None,
            )
        })
    };
    let started = Instant::now();
    while staged() < 500 * 1024 * 1024 {
        assert!(
            started.elapsed() < Duration::from_secs(120),
            "it never staged ({} bytes of shared memory)",
            staged()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let peak = staged();
    pool.test_preempt_all_inflight_measures();
    let err = measurer.join().unwrap().expect_err("it was preempted");
    assert!(
        err.downcast_ref::<zkminer_prover_protocol::types::MeasurePreempted>()
            .is_some(),
        "{err:#}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    // The pages themselves come back, not just the names: the runner that mapped them is gone.
    let started = Instant::now();
    while staged() > 64 * 1024 * 1024 {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{peak} bytes staged, {} still in use after the preemption",
            staged()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A host OOM kills the largest process, which for SP1 is the server and not the worker, and the
/// worker then exits on its own account. That must still read as a memory shortage, or a healthy card
/// is excluded for what the host did. Needs a real OOM kill, so a worker adopted into a memory-capped
/// scope, whose limit the mock lowers before it allocates, and so a systemd user manager:
///
///   cargo test -p zkminer-prover --features testing --test worker_lifecycle -- --ignored \\
///     a_lost_server_after_a_host_oom_is_a_memory_shortage
#[test]
#[ignore = "needs a systemd user manager to cap the worker's memory"]
fn a_lost_server_after_a_host_oom_is_a_memory_shortage() {
    let code = zkminer_prover_protocol::types::WORKER_EXIT_SERVER_LOST;
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    let mut env = mock_env("", "prove");
    env.insert("MOCK_CRASH_CODE".to_string(), code.to_string());
    env.insert("MOCK_SERVER_OOM".to_string(), "1".to_string());
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
        .expect("failed to spawn mock worker");

    let e = pool
        .prove("mock", &[], &[], None, Some(Duration::from_secs(120)), None)
        .expect_err("this worker exits on the proof");
    let shortage = e
        .downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>()
        .unwrap_or_else(|| panic!("not read as a host OOM: {e:#}"));
    assert!(shortage.attempted);
    assert_eq!(
        pool.test_consecutive_failures("mock:generic"),
        Some(0),
        "a host OOM is not charged to the slot"
    );
}

// ---- Windows: a failure for want of host memory is not the card's ----

/// A worker that exits with `STATUS_COMMITMENT_LIMIT` while the host has commit to spare did not die
/// of the host's shortage, whatever its exit code says: the code is the worker's own word, and a
/// worker that a guest took over exits with any code it likes. Its own failure, charged to the slot
/// and the attempt like any crash. (With commit at its low-water mark while the proof ran, the
/// same exit is a host shortage: `memory::windows_failure_is_host_shortage`.)
#[cfg(windows)]
#[test]
fn an_out_of_memory_exit_with_commit_to_spare_is_the_workers_own_failure() {
    let roomy = zkminer_prover::memory::commit_bytes()
        .is_some_and(|(_, free)| free > 2 * zkminer_prover::memory::HOST_SHORT_LOW_WATER_BYTES);
    if !roomy {
        eprintln!("skipped: this host is short of commit now, which is the other case");
        return;
    }
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    let mut env = mock_env("", "prove");
    env.insert(
        "MOCK_CRASH_CODE".to_string(),
        (0xC000_012Du32 as i32).to_string(),
    );
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
        .expect("failed to spawn mock worker");

    let e = pool
        .prove("mock", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect_err("this worker exits on the proof");
    assert!(
        e.downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>()
            .is_none(),
        "read as a host shortage on the worker's word: {e:#}"
    );
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(1));
}

/// The same death with another code, and the host not short, is the worker's own failure.
#[cfg(windows)]
#[test]
fn a_worker_that_crashed_otherwise_is_its_own_failure() {
    let roomy = zkminer_prover::memory::mem_available_bytes().unwrap_or(0)
        > 2 * zkminer_prover::memory::HOST_SHORT_LOW_WATER_BYTES;
    if !roomy {
        eprintln!("skipped: this host is short of memory now, which is the other case");
        return;
    }
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    let mut env = mock_env("", "prove");
    env.insert(
        "MOCK_CRASH_CODE".to_string(),
        (0xC000_0005u32 as i32).to_string(),
    );
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
        .expect("failed to spawn mock worker");

    let e = pool
        .prove("mock", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect_err("this worker exits on the proof");
    assert!(e
        .downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>()
        .is_none());
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(1));
    // Its exit code is in the error.
    assert!(format!("{e:#}").contains("0xC0000005"), "{e:#}");
}

/// A worker reporting that it ran out of memory while the host had plenty ran out on its CARD: that
/// stays the typed GPU out-of-memory.
#[cfg(windows)]
#[test]
fn an_out_of_memory_with_room_on_the_host_is_the_cards() {
    let roomy = zkminer_prover::memory::mem_available_bytes().unwrap_or(0)
        > 2 * zkminer_prover::memory::HOST_SHORT_LOW_WATER_BYTES;
    if !roomy {
        eprintln!("skipped: this host is short of memory now, which is the other case");
        return;
    }
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    let mut env = mock_env("", "");
    env.insert(
        "MOCK_PROVE_ERROR_KIND".to_string(),
        "resource_exhausted".to_string(),
    );
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
        .expect("failed to spawn mock worker");

    let e = pool
        .prove("mock", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect_err("this worker reports an out-of-memory");
    assert!(e
        .downcast_ref::<zkminer_prover_protocol::types::HostMemoryShortage>()
        .is_none());
    let worker = e
        .downcast_ref::<zkminer_prover_protocol::types::WorkerProofError>()
        .unwrap_or_else(|| panic!("not the worker's typed error: {e:#}"));
    assert!(worker.is_gpu_oom());
}

// ---- Normal operation (no timeout, no crash) ----

#[test]
fn normal_benchmark_completes_without_timeout() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(10)));

    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");

    let result = pool.benchmark("mock");
    assert!(result.is_ok());
    assert!(result.unwrap().is_empty());

    assert_eq!(pool.test_has_handle("mock:generic"), Some(true));
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
}

#[test]
fn normal_prove_completes_without_timeout() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);

    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");

    let result = pool.prove("mock", &[], &[], None, Some(Duration::from_secs(10)), None);
    assert!(result.is_ok());

    let output = result.unwrap();
    assert_eq!(output.cycles, 1000);
    assert!(output.journal.is_empty());
    assert!(output.seal.is_empty());

    assert_eq!(pool.test_has_handle("mock:generic"), Some(true));
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
}

// ---- Making room on a card ----

/// Recycling a sibling to make room on its card, against real worker processes: an idle one is shut
/// down and left ready to respawn — pid retracted, no failure counted — and one whose slot is held is
/// left alone, promptly.
#[test]
fn an_idle_sibling_is_recycled_and_a_busy_one_is_left_alone() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker(
        "mock:busy",
        "mock",
        mock_worker_path(),
        mock_env("prove", ""),
    )
    .expect("failed to spawn mock worker");
    pool.insert_test_worker("mock:idle", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");
    let busy_pid = pool.test_pid("mock:busy").unwrap();
    let idle_pid = pool.test_pid("mock:idle").unwrap();
    assert!(busy_pid > 0 && idle_pid > 0);

    // A hung proof holds `mock:busy`'s slot for its whole duration.
    let pool = Arc::new(pool);
    let prover = {
        let pool = pool.clone();
        std::thread::spawn(move || {
            pool.prove(
                "mock:busy",
                &[],
                &[],
                None,
                Some(Duration::from_secs(4)),
                None,
            )
        })
    };
    // Wait until the proof actually holds the slot, rather than sleeping and hoping it does.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !pool.test_slot_is_held("mock:busy") {
        assert!(
            Instant::now() < deadline,
            "the hung proof never took its slot"
        );
        assert!(!prover.is_finished(), "the hung proof finished early");
        std::thread::sleep(Duration::from_millis(20));
    }

    let started = Instant::now();
    let recycled = pool.test_evict_idle_siblings("sp1:cuda:0", &["mock:busy".to_string()]);
    assert!(recycled.is_empty(), "a sibling in use must not be recycled");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "giving up on a held sibling took {:?}",
        started.elapsed()
    );
    assert_eq!(pool.test_pid("mock:busy"), Some(busy_pid));

    let recycled = pool.test_evict_idle_siblings("sp1:cuda:0", &["mock:idle".to_string()]);
    assert_eq!(recycled, vec!["mock:idle".to_string()]);
    assert_eq!(pool.test_has_handle("mock:idle"), Some(false));
    assert_eq!(
        pool.test_pid("mock:idle"),
        Some(0),
        "pid must be retracted with the worker"
    );
    assert_eq!(
        pool.test_consecutive_failures("mock:idle"),
        Some(0),
        "making room is not a failure; the slot must respawn on its next job without backoff"
    );

    let _ = prover.join();
    // And it does come back.
    let out = pool
        .prove(
            "mock:idle",
            &[],
            &[],
            None,
            Some(Duration::from_secs(10)),
            None,
        )
        .expect("a recycled sibling must respawn on its next dispatch");
    assert!(out.seal.is_empty());
    assert_eq!(pool.test_has_handle("mock:idle"), Some(true));
    assert_ne!(pool.test_pid("mock:idle"), Some(idle_pid));
}

/// A slot whose worker was recycled to make room is skipped for cycle measurement, not failed on: the
/// measurement runs on the next live worker.
#[test]
fn cycle_measurement_skips_a_recycled_slot() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    for key in ["mock:a", "mock:b"] {
        pool.insert_test_worker(key, "mock", mock_worker_path(), mock_env("", ""))
            .expect("failed to spawn mock worker");
    }
    // Recycle each in turn, so whichever one the measurement reaches first is the one gone.
    for gone in ["mock:a", "mock:b"] {
        let _ = pool.test_evict_idle_siblings("sp1:cuda:0", &[gone.to_string()]);
        assert_eq!(pool.test_has_handle(gone), Some(false));
        assert!(
            pool.has_idle_worker("mock"),
            "the other worker is idle and live"
        );
        let m = pool
            .execute_cycles(
                "mock",
                &[],
                &[],
                Some(Duration::from_secs(10)),
                None,
                None,
                None,
            )
            .expect("measurement must move on to the live worker");
        assert_eq!(m.cycles, 1000);
        // Bring it back for the next round.
        pool.prove(gone, &[], &[], None, Some(Duration::from_secs(10)), None)
            .expect("respawn");
    }
}

/// Once the pool is CLOSING — the process is exiting — nothing is spawned again: a respawn then would
/// outlive the miner. A dispatch to a slot whose worker was recycled must fail, not bring it back.
#[test]
fn a_closed_pool_never_respawns() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:a", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");
    pool.close();
    assert_eq!(pool.test_has_handle("mock:a"), Some(false));
    let err = pool
        .prove("mock:a", &[], &[], None, Some(Duration::from_secs(5)), None)
        .expect_err("a closed pool must not respawn a worker");
    assert!(
        format!("{err:#}").contains("shutting down"),
        "must say why: {err:#}"
    );
    assert_eq!(pool.test_has_handle("mock:a"), Some(false));
    assert_eq!(pool.test_pid("mock:a"), Some(0));
}

// ---- Warm-up ----

/// A backend's one-time setup answers, and is reported back.
#[test]
fn warmup_reports_what_was_done() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");
    let summary = pool.warm_up("mock", Duration::from_secs(10)).unwrap();
    assert_eq!(summary, "nothing to warm up");
    assert!(pool.backend_warmed("mock"));
    assert!(pool
        .warm_up("nonexistent", Duration::from_secs(10))
        .is_err());
}

/// A worker that has run a guest has no network, so a warm-up (which may download) never runs on
/// one: the slot gets a fresh worker for it, without counting a failure. A worker that has only
/// shaken hands keeps its process.
#[test]
fn a_warmup_after_a_guest_runs_on_a_fresh_worker() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");
    let first = pool.test_pid("mock:generic").unwrap();
    assert_ne!(first, 0);
    pool.warm_up("mock", Duration::from_secs(10)).unwrap();
    assert_eq!(
        pool.test_pid("mock:generic"),
        Some(first),
        "nothing ran before it: same worker"
    );

    // A measurement on the prove slot (a backend with no measure pool) runs the job's guest there.
    let m = pool
        .execute_cycles(
            "mock",
            &[],
            &[],
            Some(Duration::from_secs(10)),
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(m.cycles, 1000);
    assert_eq!(pool.test_pid("mock:generic"), Some(first));
    let summary = pool.warm_up("mock", Duration::from_secs(10)).unwrap();
    assert_eq!(summary, "nothing to warm up");
    let fresh = pool.test_pid("mock:generic").unwrap();
    assert!(fresh != 0 && fresh != first, "{first} -> {fresh}");
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
    // And the fresh one, warmed, serves the next job.
    pool.prove(
        "mock:generic",
        &[],
        &[],
        None,
        Some(Duration::from_secs(10)),
        None,
    )
    .unwrap();
    assert_eq!(pool.test_pid("mock:generic"), Some(fresh));
}

/// A warm-up that hangs (a download that stalls) is killed at its deadline, like a benchmark: the
/// slot is cleared for a respawn and the kill is not counted as a crash.
#[test]
fn a_hung_warmup_is_killed_at_its_deadline() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        mock_env("warmup", ""),
    )
    .expect("failed to spawn mock worker");
    let started = std::time::Instant::now();
    assert!(pool.warm_up("mock", Duration::from_secs(2)).is_err());
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert_eq!(pool.test_pid("mock:generic"), Some(0));
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
}

/// The one-time setup is the host's, so a slot that fails it does not stop the backend: the next
/// slot runs it.
#[test]
fn a_failed_warmup_moves_on_to_the_next_slot() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:a", "mock", mock_worker_path(), mock_env("", "warmup"))
        .expect("failed to spawn mock worker");
    pool.insert_test_worker("mock:b", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");
    let summary = pool
        .warm_up("mock", Duration::from_secs(10))
        .expect("mock:b runs the setup after mock:a fails it");
    assert_eq!(summary, "nothing to warm up");
    assert!(pool.backend_warmed("mock"));
    assert_eq!(pool.test_consecutive_failures("mock:a"), Some(1));
    assert_eq!(pool.test_consecutive_failures("mock:b"), Some(0));
}

/// A worker that dies during its warm-up is an error, counted as a failure.
#[test]
fn a_warmup_crash_is_an_error() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        mock_env("", "warmup"),
    )
    .expect("failed to spawn mock worker");
    assert!(pool.warm_up("mock", Duration::from_secs(10)).is_err());
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(1));
}

/// RESIDUAL A — prove-preempts-measure, end to end.
///
/// A pre-claim cycle measurement is held in flight (the mock worker hangs on Execute), so it is
/// registered as preemptible and holds its slot. A committed proof then PREEMPTS it: the dispatcher
/// SIGKILLs the measure worker. The measurement thread must observe the kill, reclassify it as the
/// TYPED transient `MeasurePreempted` (not a wall-clock timeout, not a crash), deregister, and leave
/// the slot DEAD but not FAILED (its health must not be dinged — the kill was intentional and the
/// measurement was healthy). This exercises the real cross-thread SIGKILL + recv-fail path, which is
/// the part that could not be covered by the pure-logic planner tests.
#[test]
fn a_committed_proof_preempts_an_inflight_measurement_end_to_end() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    // On the (non-measure-pool) PROVE slot, so the measurement reserves NO host RAM — the test is
    // then independent of how much RAM the box happens to have free. Hang on Execute so it stays in
    // flight until it is killed.
    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        mock_env("execute", ""),
    )
    .expect("failed to spawn mock worker");

    let pool = Arc::new(pool);
    let measurer = {
        let pool = Arc::clone(&pool);
        std::thread::spawn(move || {
            // A generous watchdog budget that we never reach — the preemption kills it first.
            pool.execute_cycles(
                "mock",
                &[],
                &[],
                Some(Duration::from_secs(120)),
                None,
                None,
                None,
            )
        })
    };

    // Wait until the measurement is actually in flight (registered). Bounded so the test fails loudly
    // rather than hanging if registration regresses.
    let mut waited = Duration::ZERO;
    while pool.test_inflight_measure_count() == 0 {
        std::thread::sleep(Duration::from_millis(20));
        waited += Duration::from_millis(20);
        assert!(
            waited < Duration::from_secs(10),
            "measurement never registered as in-flight"
        );
    }
    assert_eq!(pool.test_inflight_measure_count(), 1);
    // Non-blocking: the measurement HOLDS the slot lock across its recv, so `test_has_handle`
    // (which takes that lock) would block until the measurement returns — use the try_lock probe.
    assert!(
        pool.test_slot_is_held("mock:generic"),
        "the hanging measurement holds its slot"
    );

    // Preempt it, exactly as a committed proof short on resources would.
    pool.test_preempt_all_inflight_measures();

    // The measurement thread unwinds with the TYPED transient.
    let result = measurer.join().expect("measurer thread panicked");
    let err = result.expect_err("a preempted measurement must return an error, not a cycle count");
    assert!(
        err.downcast_ref::<zkminer_prover_protocol::types::MeasurePreempted>()
            .is_some(),
        "a preempted measurement must return the typed MeasurePreempted (got: {err:#})"
    );

    // Deregistered, slot DEAD (handle gone, pid zeroed) but NOT failed (health untouched).
    assert_eq!(
        pool.test_inflight_measure_count(),
        0,
        "the registration must be cleared on return"
    );
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert_eq!(pool.test_pid("mock:generic"), Some(0));
    assert_eq!(
        pool.test_consecutive_failures("mock:generic"),
        Some(0),
        "preemption is an intentional kill — it must NOT count against slot health"
    );
}

/// The segment size a job is measured at, and the size its slot proves it at, reach the worker.
#[test]
fn the_segment_size_reaches_the_worker() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");
    let m = pool
        .execute_cycles(
            "mock",
            &[],
            &[],
            Some(Duration::from_secs(10)),
            None,
            Some(18),
            None,
        )
        .expect("measurement should succeed");
    assert_eq!(m.cycles, 1018);
    // A job's size on its slot wins over the caller's `po2`.
    let size_on = |k: &str| {
        if k == "mock:generic" {
            vec![19]
        } else {
            Vec::new()
        }
    };
    let mut used = None;
    let out = pool
        .prove_min_vram(
            "mock",
            &[],
            &[],
            Some(20),
            Some(Duration::from_secs(10)),
            None,
            None,
            &[],
            &[],
            &mut used,
            None,
            Some(&size_on),
            None,
            zkminer_prover::dispatcher::JobCards::default(),
            0,
        )
        .expect("proof should succeed");
    assert_eq!((out.cycles, used.as_deref()), (1019, Some("mock:generic")));
}

/// A measurement that completes NORMALLY deregisters itself and leaves its slot healthy — the
/// preemptible window is exactly the in-flight duration, nothing lingers in the registry.
#[test]
fn a_normal_measurement_leaves_no_inflight_registration() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");

    let m = pool
        .execute_cycles(
            "mock",
            &[],
            &[],
            Some(Duration::from_secs(10)),
            None,
            None,
            None,
        )
        .expect("measurement should succeed");
    assert_eq!(m.cycles, 1000);
    // The mock commits nothing: an empty journal, reported whole.
    assert_eq!(m.journal.as_deref(), Some(&[][..]));
    assert_eq!(
        pool.test_inflight_measure_count(),
        0,
        "a finished measurement must not stay registered as preemptible"
    );
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
}

// ---- M9: the Metal recycle policy ----

/// A worker is recycled after 20 proofs, but a Metal one is kept (its warm state is worth keeping,
/// and its idle footprint does not grow; M9 note): 25 proofs on each, one pid for the Metal slot.
#[test]
fn a_metal_worker_outlives_the_20_proof_recycle() {
    if std::env::var_os("ZKMINER_RECYCLE_AFTER_PROOFS").is_some()
        || std::env::var_os("ZKMINER_METAL_RECYCLE_AFTER_PROOFS").is_some()
    {
        return;
    }
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");
    let mut metal = WorkerPool::new(HashMap::new(), Vec::new(), None);
    metal
        .insert_test_worker("mock:metal", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");
    metal.test_set_gpu_tag("mock:metal", "metal");
    let (generic_pid, metal_pid) = (pool.test_pid("mock:generic"), metal.test_pid("mock:metal"));
    for i in 0..25 {
        pool.prove("mock", &[], &[], None, Some(Duration::from_secs(10)), None)
            .unwrap_or_else(|e| panic!("generic proof {i}: {e:#}"));
        metal
            .prove("mock", &[], &[], None, Some(Duration::from_secs(10)), None)
            .unwrap_or_else(|e| panic!("metal proof {i}: {e:#}"));
    }
    assert_ne!(
        pool.test_pid("mock:generic"),
        generic_pid,
        "recycled after 20 proofs"
    );
    assert_eq!(
        metal.test_pid("mock:metal"),
        metal_pid,
        "kept past 20 proofs"
    );
    assert_eq!(metal.test_consecutive_failures("mock:metal"), Some(0));
}

// ---- W7-M10: the owner-active tier and the respawn right after a proof ----

const GIB: u64 = 1 << 30;

/// A Metal slot (mock worker) with a 16 GB Mac's figure, 8 GiB.
fn metal_16gb_pool() -> WorkerPool {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:metal", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");
    pool.test_set_gpu_tag("mock:metal", "metal");
    pool.test_set_vram("mock:metal", 8 * GIB);
    pool
}

fn prove_at(pool: &WorkerPool, po2: Option<u8>) -> u64 {
    pool.prove("mock", &[], &[], po2, Some(Duration::from_secs(10)), None)
        .unwrap_or_else(|e| panic!("proof at {po2:?}: {e:#}"))
        .cycles
}

/// Whether this process has no explicit Metal budget: one (gpu-run's default) caps every figure the
/// worker sees, so the 4 and 8 GiB tiers are the same worker and nothing respawns. The gate runs
/// these with `gpu-run --light --no-budget` (the mock worker uses no GPU).
fn no_budget(test: &str) -> bool {
    let none = zkminer_prover::metal_sizing::env_working_set_budget().is_none();
    if !none {
        eprintln!("{test}: skipped under RISC0_METAL_MAX_WORKING_SET_BYTES (run with --no-budget)");
    }
    none
}

fn respawn_early_on() -> bool {
    !std::env::var_os("ZKMINER_METAL_RESPAWN_EARLY").is_some_and(|v| v == "0")
}

/// Unenforced (the default), the tier follows the owner at each job's start, never changes a job's
/// po2, is recorded per job, and never respawns the worker: a worker at the idle figure proves a job
/// the active tier admits exactly as one at the active figure would (`metal_sizing::same_for_job`),
/// so a respawn would only cost a cold worker. A count recycle while the owner is active keeps the
/// idle figure (a worker moved to the 4.5 GiB active tier would refuse the next po2 19 job).
#[test]
fn a_metal_job_proves_at_the_owner_tier_its_po2_fits() {
    use zkminer_prover::metal_sizing::OwnerForce;
    let pool = metal_16gb_pool();
    pool.test_force_enforce(Some(false));
    let pid0 = pool.test_pid("mock:metal");
    pool.test_force_owner(Some(OwnerForce::Active));
    // A job measured at 19 (before the owner came back) keeps 19 and the idle tier.
    assert_eq!(prove_at(&pool, Some(19)), 1019);
    assert_eq!(pool.metal_tier_jobs(), (1, 0));
    // A job measured at 18 while the owner is active: the active tier, on the same worker.
    assert_eq!(prove_at(&pool, Some(18)), 1018);
    assert_eq!(pool.metal_tier_jobs(), (1, 1));
    // The owner leaves: a po2 18 job is an idle-tier job, still the same worker.
    pool.test_force_owner(Some(OwnerForce::Idle));
    assert_eq!(prove_at(&pool, Some(18)), 1018);
    assert_eq!(pool.metal_tier_jobs(), (2, 1));
    // A benchmark-style proof (no po2) always runs at the idle tier.
    pool.test_force_owner(Some(OwnerForce::Active));
    assert_eq!(prove_at(&pool, None), 1000);
    assert_eq!(pool.metal_tier_jobs(), (3, 1));
    assert_eq!(
        pool.test_pid("mock:metal"),
        pid0,
        "no tier respawn unenforced"
    );
    assert_eq!(pool.test_spawn_vram("mock:metal"), Some(8 * GIB));
    // A count recycle while the owner is active respawns at the figure the worker had.
    pool.test_set_recycle_after("mock:metal", 1);
    prove_at(&pool, Some(18));
    prove_at(&pool, Some(19));
    assert_ne!(pool.test_pid("mock:metal"), pid0);
    assert_eq!(pool.test_spawn_vram("mock:metal"), Some(8 * GIB));
    assert_eq!(pool.metal_tier_jobs(), (4, 2));
    assert_eq!(pool.test_consecutive_failures("mock:metal"), Some(0));
}

/// W7-M10 review finding: when the owner comes back with jobs measured at the idle po2 queued, the
/// worker is not moved to the active tier in the idle gap after each of them (and back before the
/// next): at most one respawn for the whole queue, and it happens at the first job the active tier
/// can hold. With enforcement on, where the tier's figure is the worker's budget.
#[test]
fn queued_idle_po2_jobs_after_the_owner_returns_respawn_the_worker_at_most_once() {
    if !no_budget("queued_idle_po2_jobs_after_the_owner_returns_respawn_the_worker_at_most_once") {
        return;
    }
    use zkminer_prover::metal_sizing::OwnerForce;
    let pool = metal_16gb_pool();
    pool.test_force_enforce(Some(true));
    pool.test_force_owner(Some(OwnerForce::Active));
    let pid0 = pool.test_pid("mock:metal");
    for _ in 0..3 {
        assert_eq!(prove_at(&pool, Some(19)), 1019);
        assert_eq!(pool.test_spawn_vram("mock:metal"), Some(8 * GIB));
    }
    assert_eq!(pool.metal_tier_jobs(), (3, 0));
    assert_eq!(
        pool.test_pid("mock:metal"),
        pid0,
        "no respawn for idle-po2 jobs"
    );
    // The first job measured at the active po2: one respawn, before it, at the active tier
    // (4.5 GiB, the Groth16 floor since risc0 3.2).
    assert_eq!(prove_at(&pool, Some(18)), 1018);
    let pid1 = pool.test_pid("mock:metal");
    assert_ne!(pid1, pid0);
    assert_eq!(
        pool.test_spawn_vram("mock:metal"),
        Some(zkminer_prover::metal_sizing::GROTH16_MIN_LIMIT)
    );
    for _ in 0..2 {
        assert_eq!(prove_at(&pool, Some(18)), 1018);
    }
    assert_eq!(pool.test_pid("mock:metal"), pid1, "already at its tier");
    assert_eq!(pool.metal_tier_jobs(), (3, 3));
    // The owner leaves: the next po2 18 job runs on the worker as it is (active tier, no respawn
    // before it); right after it the worker goes back to idle in the idle gap, so the po2 19 jobs
    // claimed from now find it there.
    pool.test_force_owner(Some(OwnerForce::Idle));
    assert_eq!(prove_at(&pool, Some(18)), 1018);
    assert_eq!(pool.metal_tier_jobs(), (3, 4));
    if respawn_early_on() {
        let pid2 = pool.test_pid("mock:metal");
        assert_ne!(pid2, pid1, "back to idle right after the proof");
        assert_eq!(pool.test_spawn_vram("mock:metal"), Some(8 * GIB));
        assert_eq!(prove_at(&pool, Some(19)), 1019);
        assert_eq!(pool.test_pid("mock:metal"), pid2);
    } else {
        // Without the early respawn, the po2 19 job's start makes it (the worker would refuse).
        assert_eq!(prove_at(&pool, Some(19)), 1019);
        assert_ne!(pool.test_pid("mock:metal"), pid1);
        assert_eq!(pool.test_spawn_vram("mock:metal"), Some(8 * GIB));
    }
    assert_eq!(pool.metal_tier_jobs(), (4, 4));
    assert_eq!(pool.test_consecutive_failures("mock:metal"), Some(0));
}

/// W7-M10 review finding: on a 36 GB Mac the active tier (20 GiB) keeps po2 20 and the Groth16 key
/// decision of the idle one (28 GiB), so with enforcement off an owner switching back and forth
/// never respawns the worker.
#[test]
fn a_36_gb_macs_owner_switches_never_respawn_the_worker() {
    use zkminer_prover::metal_sizing::OwnerForce;
    let mut pool = metal_16gb_pool();
    pool.test_set_vram("mock:metal", 28 * GIB);
    pool.test_force_enforce(Some(false));
    let pid = pool.test_pid("mock:metal");
    for (i, force) in [
        OwnerForce::Active,
        OwnerForce::Idle,
        OwnerForce::Active,
        OwnerForce::Active,
        OwnerForce::Idle,
        OwnerForce::Active,
    ]
    .into_iter()
    .enumerate()
    {
        pool.test_force_owner(Some(force));
        assert_eq!(prove_at(&pool, Some(20)), 1020, "proof {i}");
        assert_eq!(pool.test_pid("mock:metal"), pid, "proof {i}");
    }
    assert_eq!(pool.test_spawn_vram("mock:metal"), Some(28 * GIB));
    assert_eq!(pool.metal_tier_jobs(), (2, 4));
}

/// A benchmark prices the Mac at its idle tier: a worker left at the active tier (enforcement on)
/// is respawned at the idle figure first.
#[test]
fn a_metal_benchmark_runs_at_the_idle_tier() {
    if !no_budget("a_metal_benchmark_runs_at_the_idle_tier") {
        return;
    }
    use zkminer_prover::metal_sizing::OwnerForce;
    let pool = metal_16gb_pool();
    pool.test_force_enforce(Some(true));
    pool.test_force_owner(Some(OwnerForce::Active));
    // Owner active, a job at 18: active tier (respawned before the proof).
    assert_eq!(prove_at(&pool, Some(18)), 1018);
    assert_eq!(
        pool.test_spawn_vram("mock:metal"),
        Some(zkminer_prover::metal_sizing::GROTH16_MIN_LIMIT)
    );
    let pid = pool.test_pid("mock:metal");
    pool.benchmark("mock").expect("benchmark");
    assert_eq!(pool.test_spawn_vram("mock:metal"), Some(8 * GIB));
    assert_ne!(
        pool.test_pid("mock:metal"),
        pid,
        "respawned at the idle tier for the benchmark"
    );
}

/// A worker due for its count-based recycle is respawned right after the proof that made it due,
/// not before the next one.
#[test]
fn a_due_metal_worker_is_respawned_right_after_its_proof() {
    if !respawn_early_on() {
        return;
    }
    let pool = metal_16gb_pool();
    pool.test_force_owner(Some(zkminer_prover::metal_sizing::OwnerForce::Idle));
    pool.test_set_recycle_after("mock:metal", 2);
    let pid0 = pool.test_pid("mock:metal");
    prove_at(&pool, Some(19));
    assert_eq!(pool.test_pid("mock:metal"), pid0);
    prove_at(&pool, Some(19));
    let pid1 = pool.test_pid("mock:metal");
    assert_ne!(pid1, pid0, "respawned as the second proof ended");
    assert_eq!(pool.test_has_handle("mock:metal"), Some(true));
    // The new worker proves the next job without another respawn before it.
    prove_at(&pool, Some(19));
    assert_eq!(pool.test_pid("mock:metal"), pid1);
    prove_at(&pool, Some(19));
    assert_ne!(pool.test_pid("mock:metal"), pid1);
    assert_eq!(pool.metal_tier_jobs(), (4, 0));
    assert_eq!(pool.test_consecutive_failures("mock:metal"), Some(0));
}

/// A slot that is not an enumerated Apple GPU (no figure) is untouched by the tier.
#[test]
fn a_metal_slot_without_a_figure_ignores_the_owner_tier() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:metal", "mock", mock_worker_path(), mock_env("", ""))
        .expect("failed to spawn mock worker");
    pool.test_set_gpu_tag("mock:metal", "metal");
    pool.test_force_owner(Some(zkminer_prover::metal_sizing::OwnerForce::Active));
    let pid = pool.test_pid("mock:metal");
    for _ in 0..3 {
        assert_eq!(prove_at(&pool, Some(18)), 1018);
    }
    assert_eq!(pool.test_pid("mock:metal"), pid);
    assert_eq!(pool.metal_tier_jobs(), (0, 0));
}

/// W7-M10 A/B harness (real Metal worker, ignored): proofs through the miner's own pool (the
/// process-wide one, so the respawn right after a proof and its background growth check run as in
/// the miner), each worker recycled after every proof (`ZKMINER_M10_RECYCLE`, default 1), with
/// `ZKMINER_M10_GAP_MS` (default 3000) between proofs. Prints each proof's wall time as the caller
/// sees it (respawn included) and the worker pid. Arms: `ZKMINER_METAL_RESPAWN_EARLY=0` or unset.
///
///   ZKMINER_M10_WORKER=<zkminer-prove-risc0-metal> cargo test --release -p zkminer-prover \
///     --features testing --test worker_lifecycle -- --ignored --nocapture m10_recycled_first_prove
#[test]
#[ignore = "proves on the Apple GPU with ZKMINER_M10_WORKER; run alone under gpu-run"]
fn m10_recycled_first_prove() {
    let Ok(worker) = std::env::var("ZKMINER_M10_WORKER") else {
        eprintln!("ZKMINER_M10_WORKER is not set");
        return;
    };
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .try_init();
    let num = |k: &str, d: u64| -> u64 {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let dir = std::env::temp_dir().join(format!("m10-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let guest = dir.join("fibonacci.elf");
    let out = std::process::Command::new(&worker)
        .arg("--export-guest")
        .arg("fibonacci")
        .arg(&guest)
        .output()
        .unwrap();
    assert!(out.status.success());
    let elf = std::fs::read(&guest).unwrap();
    let iters = num("ZKMINER_M10_FIB_ITERS", 400_000) as u32;
    let key = "risc0:metal";
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker(key, "risc0", worker.into(), HashMap::new())
        .expect("spawn the Metal worker");
    pool.test_set_gpu_tag(key, "metal");
    pool.test_set_recycle_after(key, num("ZKMINER_M10_RECYCLE", 1) as u32);
    // An Apple GPU figure (e.g. a 16 GB Mac's 8 GiB) turns the owner tier on for this slot; the
    // tier then follows ZKMINER_OWNER_ACTIVE (or the owner's real activity).
    let vram = num("ZKMINER_M10_VRAM", 0);
    if vram > 0 {
        pool.test_set_vram(key, vram);
    }
    let po2 = std::env::var("ZKMINER_M10_PO2")
        .ok()
        .and_then(|v| v.parse::<u8>().ok());
    zkminer_prover::engine::init_worker_pool(pool);
    let pool = zkminer_prover::engine::worker_pool().unwrap();
    let gap = Duration::from_millis(num("ZKMINER_M10_GAP_MS", 3000));
    let proofs = num("ZKMINER_M10_PROOFS", 3);
    for i in 1..=proofs {
        if i > 1 {
            std::thread::sleep(gap);
        }
        let pid_before = pool.test_pid(key).unwrap_or(0);
        let t = Instant::now();
        let p = pool
            .prove(
                "risc0",
                &elf,
                &iters.to_le_bytes(),
                po2,
                Some(Duration::from_secs(300)),
                None,
            )
            .unwrap_or_else(|e| panic!("proof {i}: {e:#}"));
        let wall = t.elapsed().as_secs_f64();
        eprintln!(
            "M10 tiers after proof {i}: (idle, active) = {:?}, spawn figure {:?}",
            pool.metal_tier_jobs(),
            pool.test_spawn_vram(key)
        );
        assert!(!p.seal.is_empty());
        eprintln!(
            "M10 proof {i}: {wall:.3} s wall, worker {:.3} s, pid {pid_before} -> {}",
            p.duration.as_secs_f64(),
            pool.test_pid(key).unwrap_or(0)
        );
    }
    std::thread::sleep(Duration::from_millis(500));
    pool.close();
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- W10-BENCH: a failed benchmark is reported, never silently dropped ----

/// A Metal-tagged risc0 worker whose warm-up answers with an error, as a Mac whose GPU pipelines do
/// not build does (the macOS 26 VM: "compute pipeline for stepAccumA: Compilation failed").
fn failing_metal_pool(fail_on: &str) -> WorkerPool {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(30)));
    let mut env = mock_env("", "");
    env.insert("MOCK_BACKEND".to_string(), "risc0".to_string());
    env.insert(
        "MOCK_SDK_VERSION".to_string(),
        format!(
            "risc0-zkvm {}.0",
            zkminer_prover_protocol::RISC0_ZKVM_MAJOR_MINOR
        ),
    );
    env.insert("MOCK_FAIL_ON".to_string(), fail_on.to_string());
    env.insert(
        "MOCK_FAIL_MESSAGE".to_string(),
        "warm-up failed: compute pipeline for stepAccumA: Compilation failed".to_string(),
    );
    pool.insert_test_worker("risc0:metal:0", "risc0", mock_worker_path(), env)
        .expect("mock risc0 worker");
    pool.test_set_gpu_tag("risc0:metal:0", "metal");
    pool
}

#[test]
fn a_failed_warm_up_is_reported_as_the_slots_failure() {
    let pool = failing_metal_pool("warmup");
    assert!(pool.has_any_worker());
    let run = pool.benchmark_all_with_device_info();
    assert!(run.results.is_empty(), "{:?}", run.results);
    assert_eq!(run.failures.len(), 1, "{:?}", run.failures);
    let f = &run.failures[0];
    assert_eq!(f.slot_key, "risc0:metal:0");
    assert_eq!(f.gpu_tag, "metal");
    assert!(
        f.error.contains("warm-up of risc0:metal:0 failed") && f.error.contains("stepAccumA"),
        "{}",
        f.error
    );

    // The streaming path (the TUI's and the miner's) reports it the same way, and its progress events
    // mark the slot finished without success.
    let finished = std::sync::Mutex::new(Vec::new());
    let run = pool.benchmark_all_streaming(&|event| {
        if let zkminer_prover::dispatcher::BenchmarkProgressKind::Finished { succeeded } =
            event.kind
        {
            finished.lock().unwrap().push(succeeded);
        }
    });
    assert!(run.results.is_empty());
    assert_eq!(run.failures.len(), 1, "{:?}", run.failures);
    assert!(run.failures[0].error.contains("stepAccumA"));
    assert_eq!(*finished.lock().unwrap(), vec![false]);
}

/// A worker that answers its benchmark with an error, and one that answers with no rows (it proved
/// none of the programs), are failures too.
#[test]
fn a_benchmark_error_or_an_empty_answer_is_the_slots_failure() {
    let pool = failing_metal_pool("benchmark");
    let run = pool.benchmark_all_with_device_info();
    assert!(run.results.is_empty());
    assert_eq!(run.failures.len(), 1, "{:?}", run.failures);
    assert!(
        run.failures[0].error.contains("stepAccumA"),
        "{}",
        run.failures[0].error
    );

    // The plain mock answers every Benchmark with zero rows.
    let pool = failing_metal_pool("");
    let run = pool.benchmark_all_with_device_info();
    assert!(run.results.is_empty());
    assert_eq!(run.failures.len(), 1, "{:?}", run.failures);
    assert_eq!(
        run.failures[0].error,
        zkminer_prover::dispatcher::NO_BENCHMARK_ROWS
    );
}

#[test]
fn an_empty_pool_has_no_worker() {
    let pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(5)));
    assert!(!pool.has_any_worker());
    let run = pool.benchmark_all_with_device_info();
    assert!(run.results.is_empty() && run.failures.is_empty());
}

// ---- W10-BENCH round 1: declined siblings and short suites ----

/// A Metal-tagged risc0 mock that answers every program with a row, except those in `drop`.
fn measuring_metal_pool(drop: &str) -> WorkerPool {
    let mut env = mock_env("", "");
    env.insert("MOCK_BACKEND".to_string(), "risc0".to_string());
    env.insert(
        "MOCK_SDK_VERSION".to_string(),
        format!(
            "risc0-zkvm {}.0",
            zkminer_prover_protocol::RISC0_ZKVM_MAJOR_MINOR
        ),
    );
    env.insert("MOCK_BENCH_ROWS".to_string(), "all".to_string());
    env.insert("MOCK_BENCH_DROP".to_string(), drop.to_string());
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(30)));
    pool.insert_test_worker("risc0:metal:0", "risc0", mock_worker_path(), env)
        .expect("mock risc0 worker");
    pool.test_set_gpu_tag("risc0:metal:0", "metal");
    pool
}

/// Both entry points, so each check covers `zkminer benchmark` and the TUI/miner's streaming path.
fn both_runs(pool: &WorkerPool) -> Vec<(&'static str, zkminer_prover::dispatcher::BenchmarkRun)> {
    vec![
        ("with_device_info", pool.benchmark_all_with_device_info()),
        ("streaming", pool.benchmark_all_streaming(&|_| {})),
    ]
}

/// The control: a worker on which every program and the score proved gives a clean run.
#[test]
fn a_complete_suite_is_a_clean_run() {
    let pool = measuring_metal_pool("");
    for (name, run) in both_runs(&pool) {
        assert!(run.failures.is_empty(), "{name}: {:?}", run.failures);
        assert!(run.not_benchmarked.is_empty(), "{name}");
        assert_eq!(run.results.len(), 1, "{name}");
        assert!(
            zkminer_prover::dispatcher::missing_benchmark_rows("risc0", &run.results[0].entries)
                .is_empty(),
            "{name}: {:?}",
            run.results[0].entries
        );
    }
    pool.close();
}

/// A worker leaves out a program that did not prove and verify, and the dispatcher leaves out a
/// score that failed. Either makes the slot's benchmark a failure that names what is missing; the
/// rows that did prove are kept, to be shown (reviewer's repro: only memory-merkle came back, and
/// `zkminer benchmark` printed a normal table, exit 0, and saved it under --calibrate).
#[test]
fn a_short_suite_is_the_slots_failure() {
    for (drop, named) in [
        (
            "sha256-chain,ecdsa-verify,bigint-mul,chacha-mix,zkop-mix",
            vec![
                "sha256-chain",
                "ecdsa-verify",
                "bigint-mul",
                "chacha-mix",
                "zkop-mix",
            ],
        ),
        ("memory-merkle", vec!["memory-merkle"]),
        ("zkop-mix", vec!["zkop-mix"]),
    ] {
        let pool = measuring_metal_pool(drop);
        let finished = std::sync::Mutex::new(Vec::new());
        let streamed = pool.benchmark_all_streaming(&|event| {
            if let zkminer_prover::dispatcher::BenchmarkProgressKind::Finished { succeeded } =
                event.kind
            {
                finished.lock().unwrap().push(succeeded);
            }
        });
        assert_eq!(*finished.lock().unwrap(), vec![false], "{drop}");
        for (name, run) in [
            ("with_device_info", pool.benchmark_all_with_device_info()),
            ("streaming", streamed),
        ] {
            assert_eq!(
                run.results.len(),
                1,
                "{drop}/{name}: the proved rows are kept"
            );
            assert_eq!(run.failures.len(), 1, "{drop}/{name}: {:?}", run.failures);
            let error = &run.failures[0].error;
            assert!(
                error.contains(zkminer_prover::dispatcher::INCOMPLETE_BENCHMARK),
                "{drop}/{name}: {error}"
            );
            for program in &named {
                assert!(
                    error.contains(program),
                    "{drop}/{name}: {program} not named: {error}"
                );
            }
        }
        pool.close();
    }
}

/// A worker that DECLINED at startup (`sp1 unavailable: libcudart.so.12 not found`) beside a working
/// card, and a second card of the SAME backend whose worker could not be started: the working card's
/// benchmark is a clean run, and the two are reported as not benchmarked. Before round 1 they failed
/// the whole run, so `zkminer benchmark --calibrate` exited 1 and the TUI never saved the working
/// card's rows.
#[test]
fn a_declined_or_unstartable_sibling_does_not_fail_a_working_card() {
    let mut pool = measuring_metal_pool("");
    pool.insert_test_down_worker(
        "sp1:cuda:0",
        "sp1",
        "cuda",
        mock_worker_path(),
        Some("sp1 unavailable: libcudart.so.12 not found"),
    );
    pool.insert_test_down_worker(
        "risc0:cuda:1",
        "risc0",
        "cuda",
        PathBuf::from("/nonexistent/zkminer-prove-risc0-cuda"),
        None,
    );
    for (name, run) in both_runs(&pool) {
        assert!(run.failures.is_empty(), "{name}: {:?}", run.failures);
        assert_eq!(run.results.len(), 1, "{name}");
        assert_eq!(run.results[0].slot_key, "risc0:metal:0");
        let mut down: Vec<&str> = run
            .not_benchmarked
            .iter()
            .map(|f| f.slot_key.as_str())
            .collect();
        down.sort();
        assert_eq!(down, ["risc0:cuda:1", "sp1:cuda:0"], "{name}");
        let declined = run
            .not_benchmarked
            .iter()
            .find(|f| f.slot_key == "sp1:cuda:0")
            .unwrap();
        assert!(declined.error.contains("libcudart"), "{}", declined.error);
    }
    // A declined slot is not a benchmark target either, so a start with saved results for every
    // other card does not re-run the benchmark for a row that cannot come.
    let targets: Vec<(String, String)> = pool.benchmark_targets();
    assert!(targets.iter().all(|(_, b)| b != "sp1"), "{targets:?}");
    assert!(
        targets.iter().any(|(_, b)| b == "risc0"),
        "a slot that may still start stays a target: {targets:?}"
    );
    pool.close();
}

/// W10-BENCH round 2 (reviewer's probe 1): the risc0 GPU worker could not start (a crash or a
/// backoff, not a decline), and the host also has a CPU `generic` risc0 worker. The GPU slot's error
/// is the run's failure: the CPU worker never stands in for it (before, the CPU worker was
/// benchmarked instead and the run was clean: exit 0, cached under --calibrate, used for pricing).
#[test]
fn a_down_gpu_slot_is_not_covered_by_a_cpu_worker() {
    for gpu in ["risc0:metal:0", "risc0:cuda:0"] {
        let mut env = mock_env("", "");
        env.insert("MOCK_BACKEND".to_string(), "risc0".to_string());
        env.insert(
            "MOCK_SDK_VERSION".to_string(),
            format!(
                "risc0-zkvm {}.0",
                zkminer_prover_protocol::RISC0_ZKVM_MAJOR_MINOR
            ),
        );
        env.insert("MOCK_BENCH_ROWS".to_string(), "all".to_string());
        let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(30)));
        pool.insert_test_worker("risc0:generic", "risc0", mock_worker_path(), env)
            .expect("mock risc0 cpu worker");
        pool.insert_test_down_worker(
            gpu,
            "risc0",
            gpu.split(':').nth(1).unwrap(),
            mock_worker_path(),
            None,
        );
        roomy_card(&pool, gpu);
        for (name, run) in both_runs(&pool) {
            assert!(
                run.failures.iter().any(|f| f.slot_key == gpu),
                "{gpu}/{name}: the down GPU slot must fail the run: {:?}",
                run.failures
            );
            assert!(
                run.not_benchmarked.iter().all(|f| f.slot_key != gpu),
                "{gpu}/{name}: {:?}",
                run.not_benchmarked
            );
            assert!(
                run.results.iter().all(|r| r.slot_key != "risc0:generic"),
                "{gpu}/{name}: the CPU worker is not benchmarked in the GPU's place"
            );
        }
        pool.close();
    }
}

/// W10-BENCH round 2 (reviewer's probe 2): the OpenVM worker cannot prove; its `Benchmark` answer
/// times a stand-in workload under the name "openvm". Those rows are never measurements: not in
/// `results` (so not shown, cached or priced), and a slot that only has them did not measure. With
/// the only real prover (risc0 cuda) down, the run fails; beside a working card, OpenVM is reported
/// as not benchmarked (SIMULATED) and the card's run is clean.
#[test]
fn openvm_stub_rows_are_never_measurements() {
    let openvm_env = || {
        let mut env = mock_env("", "");
        env.insert("MOCK_BACKEND".to_string(), "openvm".to_string());
        env.insert("MOCK_BENCH_ROWS".to_string(), "all".to_string());
        env
    };
    // The only real prover is down.
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(30)));
    pool.insert_test_worker("openvm:generic", "openvm", mock_worker_path(), openvm_env())
        .expect("mock openvm worker");
    pool.insert_test_down_worker(
        "risc0:cuda:0",
        "risc0",
        "cuda",
        PathBuf::from("/nonexistent/zkminer-prove-risc0-cuda"),
        None,
    );
    for (name, run) in both_runs(&pool) {
        assert!(run.results.is_empty(), "{name}: {:?}", run.results);
        assert!(
            run.failures.iter().any(|f| f.slot_key == "risc0:cuda:0"),
            "{name}: {:?}",
            run.failures
        );
        let openvm = run
            .failures
            .iter()
            .find(|f| f.slot_key == "openvm:generic")
            .unwrap_or_else(|| panic!("{name}: {:?}", run.failures));
        assert!(
            openvm
                .error
                .contains(zkminer_prover::dispatcher::SIMULATED_BENCHMARK),
            "{name}: {}",
            openvm.error
        );
    }
    pool.close();

    // Beside a working card: a clean run with the stub reported, never measured.
    let mut pool = measuring_metal_pool("");
    pool.insert_test_worker("openvm:generic", "openvm", mock_worker_path(), openvm_env())
        .expect("mock openvm worker");
    pool.insert_test_down_worker(
        "openvm:cuda:1",
        "openvm",
        "cuda",
        PathBuf::from("/nonexistent/zkminer-prove-openvm"),
        None,
    );
    let queued = std::sync::Mutex::new(Vec::new());
    let streamed = pool.benchmark_all_streaming(&|event| {
        if matches!(
            event.kind,
            zkminer_prover::dispatcher::BenchmarkProgressKind::Queued
        ) {
            queued.lock().unwrap().push(event.slot_key);
        }
    });
    assert_eq!(*queued.lock().unwrap(), ["risc0:metal:0"]);
    for (name, run) in [
        ("with_device_info", pool.benchmark_all_with_device_info()),
        ("streaming", streamed),
    ] {
        assert!(run.failures.is_empty(), "{name}: {:?}", run.failures);
        assert_eq!(run.results.len(), 1, "{name}");
        assert_eq!(run.results[0].slot_key, "risc0:metal:0");
        let mut skipped: Vec<&str> = run
            .not_benchmarked
            .iter()
            .map(|f| f.slot_key.as_str())
            .collect();
        skipped.sort();
        // openvm:generic is skipped silently, as every CPU worker beside a GPU one of its backend.
        assert_eq!(skipped, ["openvm:cuda:1"], "{name}");
    }
    // Never a startup-benchmark target: its row can never be saved.
    assert!(
        pool.benchmark_targets().iter().all(|(_, b)| b != "openvm"),
        "{:?}",
        pool.benchmark_targets()
    );
    pool.close();
}

/// W10-BENCH round 2: a worker of ANOTHER backend that could not be started does not get a pass
/// because a card measured: only a GPU of its own backend covers for it.
#[test]
fn a_down_slot_of_another_backend_fails_the_run() {
    let mut pool = measuring_metal_pool("");
    pool.insert_test_down_worker(
        "sp1:cuda:0",
        "sp1",
        "cuda",
        PathBuf::from("/nonexistent/zkminer-prove-sp1"),
        None,
    );
    for (name, run) in both_runs(&pool) {
        assert_eq!(run.results.len(), 1, "{name}");
        assert!(
            run.not_benchmarked.is_empty(),
            "{name}: {:?}",
            run.not_benchmarked
        );
        assert_eq!(run.failures.len(), 1, "{name}: {:?}", run.failures);
        assert_eq!(run.failures[0].slot_key, "sp1:cuda:0", "{name}");
    }
    pool.close();
}

/// With nothing measured, the slots that could not be benchmarked are the run's failures, with their
/// reasons: a lone worker that declined or never started fails the benchmark.
#[test]
fn only_down_slots_fail_the_run() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(5)));
    pool.insert_test_down_worker(
        "risc0:metal:0",
        "risc0",
        "metal",
        mock_worker_path(),
        Some("risc0 unavailable: no Metal device"),
    );
    for (name, run) in both_runs(&pool) {
        assert!(run.results.is_empty(), "{name}");
        assert!(run.not_benchmarked.is_empty(), "{name}");
        assert_eq!(run.failures.len(), 1, "{name}: {:?}", run.failures);
        assert!(run.failures[0].error.contains("no Metal device"), "{name}");
    }
    pool.close();
}

// ---- Declines expire ----

/// A mock worker that exits `WORKER_EXIT_DECLINED` on `command` (after answering `after` of them).
fn exits_declined_on(command: &str, after: u32) -> HashMap<String, String> {
    let mut env = mock_env("", command);
    env.insert(
        "MOCK_CRASH_CODE".to_string(),
        zkminer_prover_protocol::types::WORKER_EXIT_DECLINED.to_string(),
    );
    env.insert("MOCK_CRASH_AFTER".to_string(), after.to_string());
    env
}

/// A worker that exits `WORKER_EXIT_DECLINED` on a command of the miner's own, before any guest
/// was sent to it (its executor canary failed in a benchmark), has its slot declined, out of use
/// for ten minutes. Once that wait is over the slot is tried with a fresh worker, which passes its
/// handshake and is offered again; a worker that still cannot run its backend declines again, for
/// twice as long; and one that can proves.
#[test]
fn a_declined_slot_is_retried_with_a_fresh_worker() {
    use zkminer_prover_protocol::types::WorkerDeclined;
    let min = |m: u64| Duration::from_secs(m * 60);
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(30)));
    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        exits_declined_on("benchmark", 0),
    )
    .expect("failed to spawn mock worker");
    let prove = |pool: &WorkerPool| {
        pool.prove(
            "mock",
            b"elf",
            b"input",
            None,
            Some(Duration::from_secs(30)),
            None,
        )
    };

    // (`benchmark` logs a slot's failure and returns the rows of those that answered.)
    assert!(pool.benchmark("mock").unwrap().is_empty());
    let (_, wait) = pool.test_decline("mock:generic").expect("declined");
    assert_eq!(wait, min(10));
    assert!(!pool.is_backend_healthy("mock"));
    assert_eq!(pool.retry_due_declines(), 0, "not before its wait is over");
    let err = prove(&pool).expect_err("a declined slot takes no proof");
    assert!(err.downcast_ref::<WorkerDeclined>().is_some(), "{err:#}");

    pool.test_expire_decline("mock:generic");
    assert_eq!(pool.retry_due_declines(), 1);
    assert!(pool.test_decline("mock:generic").is_none(), "offered again");
    assert_eq!(pool.test_has_handle("mock:generic"), Some(true));
    assert!(pool.is_backend_healthy("mock"));

    assert!(pool.benchmark("mock").unwrap().is_empty());
    let (_, wait) = pool.test_decline("mock:generic").expect("declined again");
    assert_eq!(wait, min(20));

    pool.test_set_spawn_env("mock:generic", mock_env("", ""));
    pool.test_expire_decline("mock:generic");
    assert_eq!(pool.retry_due_declines(), 1);
    prove(&pool).expect("a worker that can run a guest proves");
    assert!(pool.test_decline("mock:generic").is_none());
}

/// A worker that was sent a guest and then exits `WORKER_EXIT_DECLINED` is a worker that died, not
/// one that declined: a guest that took the process over exits with whatever status it likes, and a
/// decline would take the slot out of use for ten minutes and blame no job. So on a `Prove`, the
/// first one a fresh worker gets included, the slot is failed like any crash and respawns for the
/// next job.
#[test]
fn an_exit_as_declined_under_a_proof_is_a_death_like_any_other() {
    use zkminer_prover_protocol::types::WorkerDeclined;
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        exits_declined_on("prove", 0),
    )
    .expect("failed to spawn mock worker");
    let prove = |pool: &WorkerPool| {
        pool.prove(
            "mock",
            b"elf",
            b"input",
            None,
            Some(Duration::from_secs(30)),
            None,
        )
    };

    let err = prove(&pool).expect_err("its worker died");
    assert!(err.downcast_ref::<WorkerDeclined>().is_none(), "{err:#}");
    assert!(
        pool.test_decline("mock:generic").is_none(),
        "a guest's exit status declined the slot"
    );
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(1));
    assert!(pool.is_backend_healthy("mock"));

    // The job queued behind it is not turned away by a declined slot: a fresh worker takes it.
    pool.test_set_spawn_env("mock:generic", mock_env("", ""));
    pool.test_reset_failures("mock:generic");
    prove(&pool).expect("the next job proves on a fresh worker");

    // Nor after it proved: the same exit under a later job's guest.
    pool.test_set_spawn_env("mock:generic", exits_declined_on("prove", 1));
    pool.recycle_slot("mock:generic");
    prove(&pool).expect("its first proof");
    let err = prove(&pool).expect_err("it died under its second");
    assert!(err.downcast_ref::<WorkerDeclined>().is_none(), "{err:#}");
    assert!(pool.test_decline("mock:generic").is_none());
    // A benchmark after a proof is not asked of the worker that ran the guest: it runs on a fresh
    // one, and a fresh worker's exit as declined, with no guest sent to it, is its own word.
    pool.test_set_spawn_env("mock:generic", exits_declined_on("benchmark", 0));
    pool.test_reset_failures("mock:generic");
    prove(&pool).expect("a proof before the benchmark");
    assert!(pool.benchmark("mock").unwrap().is_empty());
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert!(
        pool.test_decline("mock:generic").is_some(),
        "the benchmark's worker had run no guest: its decline is believed"
    );
}

/// The same on the measuring path, which costs a requester nothing: a measure worker that exits
/// `WORKER_EXIT_DECLINED` under its guest died. Its slot is failed, not declined, and the request's
/// error is not the `WorkerDeclined` that excuses the job. (A measure worker runs one guest, so
/// there is no later one to exit under.)
#[test]
fn an_exit_as_declined_under_a_measurement_is_a_death_like_any_other() {
    use zkminer_prover_protocol::types::WorkerDeclined;
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_measure_worker(
        "mock",
        0,
        mock_worker_path(),
        exits_declined_on("execute", 0),
    )
    .expect("failed to spawn mock worker");
    let err = pool
        .execute_cycles(
            "mock",
            b"elf",
            b"input",
            Some(Duration::from_secs(30)),
            None,
            None,
            None,
        )
        .expect_err("its worker died");
    assert!(err.downcast_ref::<WorkerDeclined>().is_none(), "{err:#}");
    assert!(
        pool.test_measure_decline("mock", 0).is_none(),
        "a guest's exit status declined the measure slot"
    );
    let (live, _, failures) = pool.test_measure_slot_state("mock", 0).unwrap();
    assert!(!live);
    assert_eq!(failures, 1, "scored against the slot as any crash is");
}

/// An SP1 measure worker runs its own check in its set-up, before any guest is sent to it: an exit
/// as declined there is believed. The slot is declined and the request, whose guest never reached
/// the worker, is told so (`WorkerDeclined`: nothing about its program).
#[test]
fn a_measure_worker_that_declines_in_its_set_up_is_declined() {
    use zkminer_prover_protocol::types::WorkerDeclined;
    let mut env = exits_declined_on("warmup", 0);
    env.insert("MOCK_BACKEND".to_string(), "sp1".to_string());
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.measure_setup_bound(Some(Duration::from_secs(30)));
    pool.insert_test_measure_worker("sp1", 0, mock_worker_path(), env)
        .expect("failed to spawn mock worker");
    let err = pool
        .execute_cycles(
            "sp1",
            b"elf",
            b"input",
            Some(Duration::from_secs(30)),
            None,
            None,
            None,
        )
        .expect_err("its worker cannot run its backend");
    assert!(err.downcast_ref::<WorkerDeclined>().is_some(), "{err:#}");
    let (_, wait) = pool.test_measure_decline("sp1", 0).expect("declined");
    assert_eq!(wait, Duration::from_secs(600));
    assert!(!pool.has_idle_or_revivable_worker("sp1"));
}

// ---- A measure worker answers for one guest ----

/// A measure worker that answers its first `Execute` truly and every later one with one cycle, as
/// one that its first guest took over may.
fn lies_after_its_first_guest(backend: &str) -> HashMap<String, String> {
    let mut env = mock_env("", "");
    env.insert("MOCK_BACKEND".to_string(), backend.to_string());
    env.insert("MOCK_EXECUTE_LIE_AFTER".to_string(), "1".to_string());
    env
}

/// A guest may take over the process that executes it, and a measurement costs its submitter
/// nothing. So a measure worker is ended once it has answered for the guest it was sent, and the
/// next measurement, of whoever's job, runs in another process: a pool of two that reused its
/// workers answered the third measurement, and every one after it, with what the first guests
/// chose.
#[test]
fn a_measure_worker_answers_for_one_guest_only() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    for i in 0..2 {
        pool.insert_test_measure_worker(
            "mock",
            i,
            mock_worker_path(),
            lies_after_its_first_guest("mock"),
        )
        .expect("failed to spawn mock worker");
    }
    let first: Vec<u32> = (0..2)
        .map(|i| pool.test_measure_slot_state("mock", i).unwrap().1)
        .collect();
    for round in 0..5 {
        let m = pool
            .execute_cycles(
                "mock",
                b"elf",
                b"input",
                Some(Duration::from_secs(30)),
                None,
                None,
                None,
            )
            .expect("measured");
        assert_eq!(
            m.cycles, 1000,
            "measurement {round} was answered by a worker that had run a guest before"
        );
    }
    for pid in first {
        assert!(!process_exists(pid), "worker {pid} outlived its guest");
    }
    // A derivation reads a requester's bytes too: its worker is not kept either.
    pool.derive_program_id("mock", b"elf", Some(Duration::from_secs(30)))
        .expect("derived");
    for i in 0..2 {
        let (live, _, _) = pool.test_measure_slot_state("mock", i).unwrap();
        assert!(!live, "slot {i}: the worker that derived was kept");
    }
    // Ending a worker after its guest is not a failure of its slot.
    for i in 0..2 {
        assert_eq!(pool.test_measure_slot_state("mock", i).unwrap().2, 0);
    }
    assert!(pool.has_idle_or_revivable_worker("mock"));
}

/// The replacement is started before the next request asks for it (the miner's pool does this on
/// a thread of its own), so that request finds a worker ready; one that comes first starts its
/// own, and the spare is dropped.
#[test]
fn a_used_measure_worker_is_replaced_before_the_next_request() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_measure_worker(
        "mock",
        0,
        mock_worker_path(),
        lies_after_its_first_guest("mock"),
    )
    .expect("failed to spawn mock worker");
    let execute = |pool: &WorkerPool| {
        pool.execute_cycles(
            "mock",
            b"elf",
            b"input",
            Some(Duration::from_secs(30)),
            None,
            None,
            None,
        )
        .expect("measured")
    };
    assert_eq!(execute(&pool).cycles, 1000);
    let (live, _, _) = pool.test_measure_slot_state("mock", 0).unwrap();
    assert!(!live, "the worker that ran the guest is gone");
    pool.test_replace_measure_worker("mock", 0);
    let (live, spare, failures) = pool.test_measure_slot_state("mock", 0).unwrap();
    assert!(live && spare != 0, "a fresh worker waits in the slot");
    assert_eq!(failures, 0);
    // A second call finds the slot filled and leaves it alone.
    pool.test_replace_measure_worker("mock", 0);
    assert_eq!(pool.test_measure_slot_state("mock", 0).unwrap().1, spare);
    assert!(process_exists(spare));
    assert_eq!(execute(&pool).cycles, 1000, "the spare had run no guest");
    assert!(!process_exists(spare), "and is ended after its own");
}

/// An SP1 measure worker builds its CPU prover once per process. The replacement builds it in the
/// background, so the next measurement does not wait for it, charged to the host-memory ledger
/// and given up to a claimed proof like a measurement.
#[test]
fn a_replaced_sp1_measure_worker_is_set_up_before_the_next_request() {
    let log = warmup_log("sp1-replace");
    let mut env = lies_after_its_first_guest("sp1");
    env.insert("MOCK_WARMUP_LOG".to_string(), log.display().to_string());
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.measure_setup_bound(Some(Duration::from_secs(30)));
    pool.insert_test_measure_worker("sp1", 0, mock_worker_path(), env)
        .expect("failed to spawn mock worker");
    let execute = |pool: &WorkerPool| {
        pool.execute_cycles(
            "sp1",
            b"elf",
            b"input",
            Some(Duration::from_secs(30)),
            None,
            None,
            None,
        )
        .expect("measured")
    };
    assert_eq!(execute(&pool).cycles, 1000);
    assert_eq!(
        warmups(&log),
        1,
        "the first worker set up inside its request"
    );
    pool.test_replace_measure_worker("sp1", 0);
    assert_eq!(warmups(&log), 2, "the replacement is set up as it starts");
    assert_eq!(
        pool.test_inflight_measure_count(),
        0,
        "its set-up is no longer registered once done"
    );
    assert_eq!(execute(&pool).cycles, 1000);
    assert_eq!(
        warmups(&log),
        2,
        "and the request on it does not set up again"
    );
}

/// What a measurement costs the measure pool beyond its own time is said to its caller, so its
/// submitter is charged for it: every worker its request was sent to (each is replaced, which for
/// SP1 is its CPU prover built again, at what this host last took), and not the set-up of a
/// worker another request used up, which it waited for. A request that comes while a slot's next
/// worker is being started in the background does not start a second one there, and the set-up
/// mark of a slot goes with the worker it named.
#[test]
fn a_measurement_is_told_what_it_cost_the_measure_pool() {
    use zkminer_prover::dispatcher::take_measure_cost;
    use zkminer_prover_protocol::types::MeasureSlotsBusy;
    let mut env = lies_after_its_first_guest("sp1");
    env.insert("MOCK_SETUP_SECS".to_string(), "1".to_string());
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.measure_setup_bound(Some(Duration::from_secs(30)));
    pool.insert_test_measure_worker("sp1", 0, mock_worker_path(), env)
        .expect("failed to spawn mock worker");
    let bound = Some(Duration::from_secs(30));
    let execute =
        |pool: &WorkerPool| pool.execute_cycles("sp1", b"elf", b"input", bound, None, None, None);
    let _ = take_measure_cost();

    // A fresh worker is set up inside the first request: a second of it the request waited for.
    assert_eq!(execute(&pool).expect("measured").cycles, 1000);
    let first = take_measure_cost();
    assert_eq!(first.workers_used, 1);
    assert!(
        first.set_up_inside >= Duration::from_millis(900),
        "{first:?}"
    );
    assert_eq!(take_measure_cost(), Default::default(), "read once");
    assert_eq!(
        pool.test_measure_set_up_mark("sp1", 0),
        None,
        "gone with its worker"
    );

    // Replaced and set up in the background: the next request waits for nothing, and the
    // replacement's time is what a used-up worker costs here.
    pool.test_replace_measure_worker("sp1", 0);
    let (live, pid, _) = pool.test_measure_slot_state("sp1", 0).unwrap();
    assert!(live);
    assert_eq!(
        pool.test_measure_set_up_mark("sp1", 0).map(|(p, _)| p),
        Some(pid),
        "the mark names the worker set up"
    );
    let rebuild = pool.measure_rebuild("sp1");
    assert!(
        rebuild >= Duration::from_millis(900) && rebuild < Duration::from_secs(30),
        "{rebuild:?}"
    );
    let _ = take_measure_cost();
    pool.derive_program_id("sp1", b"elf", bound)
        .expect("derived");
    let second = take_measure_cost();
    assert_eq!(second.workers_used, 1);
    assert!(
        second.set_up_inside < Duration::from_millis(500),
        "{second:?}"
    );

    // While the slot's next worker is being started in the background, a request starts none of
    // its own there: it finds no worker, uses none, and the slot is not offered as revivable.
    pool.test_mark_measure_replacing("sp1", 0);
    assert!(!pool.has_idle_or_revivable_worker("sp1"));
    let busy = execute(&pool).expect_err("no worker to take");
    assert!(
        busy.downcast_ref::<MeasureSlotsBusy>().is_some(),
        "{busy:#}"
    );
    assert_eq!(take_measure_cost().workers_used, 0);
    assert!(
        !pool.test_measure_slot_state("sp1", 0).unwrap().0,
        "nothing started"
    );
    // The background start puts its worker in the slot, and the next request runs on it.
    pool.test_replace_measure_worker("sp1", 0);
    assert!(pool.has_idle_or_revivable_worker("sp1"));
    let (live, spare, _) = pool.test_measure_slot_state("sp1", 0).unwrap();
    assert!(live);
    assert_eq!(execute(&pool).expect("measured").cycles, 1000);
    assert!(!process_exists(spare), "the request ran on the replacement");
    assert_eq!(take_measure_cost().workers_used, 1);
    pool.shutdown_all();
}

// ---- An SP1 program's set-up makes room as a measurement does ----

/// An SP1 measure worker beside `provers` idle SP1 prove workers (`sp1:cuda:0`, ...) that each
/// hold `HOG_MIB` of host memory, as a warm `sp1-gpu-server` does between proofs. Returns the
/// pool once their memory shows.
#[cfg(not(target_os = "macos"))]
fn sp1_measure_pool_beside_idle_provers(provers: usize) -> WorkerPool {
    const HOG_MIB: u64 = 1200;
    let sp1 = |extra: &[(&str, &str)]| {
        let mut env = mock_env("", "");
        env.insert("MOCK_BACKEND".to_string(), "sp1".to_string());
        for (k, v) in extra {
            env.insert(k.to_string(), v.to_string());
        }
        env
    };
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.measure_setup_bound(Some(Duration::from_secs(30)));
    pool.insert_test_measure_worker("sp1", 0, mock_worker_path(), sp1(&[]))
        .expect("failed to spawn mock measure worker");
    for i in 0..provers {
        let key = format!("sp1:cuda:{i}");
        pool.insert_test_worker(
            &key,
            "sp1",
            mock_worker_path(),
            sp1(&[("MOCK_HOLD_MIB", &HOG_MIB.to_string())]),
        )
        .expect("failed to spawn mock prove worker");
        let started = Instant::now();
        while pool
            .current_host_bytes_for_slot(&key)
            .is_none_or(|held| held < 1 << 30)
        {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the idle prove worker's memory never showed: {:?}",
                pool.current_host_bytes_for_slot(&key)
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    pool
}

/// The pids of the prove workers of `pool` that run (`sp1:cuda:0`, ...).
#[cfg(not(target_os = "macos"))]
fn running_provers(pool: &WorkerPool) -> Vec<u32> {
    (0..4)
        .filter_map(|i| pool.test_pid(&format!("sp1:cuda:{i}")))
        .filter(|pid| *pid != 0)
        .collect()
}

/// A host of `TOTAL` bytes on which an SP1 measurement's charge (`check`: with its pre-claim
/// check's, as an `Execute` is charged; a derivation is not) is half a GiB short of fitting while
/// all of the workers `hogs` run, and fits once one of them is gone and its pages are back (a
/// moment after the process is): runs `f` on it.
#[cfg(not(target_os = "macos"))]
fn on_a_host_short_of_an_sp1_measurement<R>(
    hogs: Vec<u32>,
    check: bool,
    f: impl FnOnce() -> R,
) -> R {
    use zkminer_prover::memory;
    const GIB: u64 = 1 << 30;
    const TOTAL: u64 = 64 * GIB;
    let want = memory::with_test_host_memory(
        TOTAL,
        || TOTAL,
        || {
            let guest = memory::sp1_measure_charge_bytes(TOTAL, false);
            if check {
                guest
                    .saturating_add(memory::SP1_MEASURE_CHECK_BYTES)
                    .min(memory::max_admissible_budget(TOTAL).max(guest))
            } else {
                guest
            }
        },
    );
    let short = want + memory::DEFAULT_HOST_RESERVE_BYTES - GIB / 2;
    let gone_at = std::cell::Cell::new(None::<Instant>);
    let available = move || {
        if gone_at.get().is_none() && !hogs.iter().all(|pid| process_exists(*pid)) {
            gone_at.set(Some(Instant::now()));
        }
        match gone_at.get() {
            Some(at) if at.elapsed() >= Duration::from_millis(150) => short + GIB,
            _ => short,
        }
    };
    memory::with_test_host_memory(TOTAL, available, f)
}

/// On a host where an SP1 measurement's charge only fits once the idle `sp1-gpu-server` is
/// recycled, a measurement recycled it and ran, and the derivation of a new program's key, which
/// is charged the same, was refused for as long as the server idled: nothing else recycles it, so
/// no job of a program this host had not set up yet was ever measured or claimed. Both make the
/// room now.
#[test]
#[cfg(not(target_os = "macos"))]
fn an_sp1_set_up_makes_host_memory_room_as_a_measurement_does() {
    for derive in [false, true] {
        let what = if derive { "derivation" } else { "measurement" };
        let pool = sp1_measure_pool_beside_idle_provers(1);
        let bound = Some(Duration::from_secs(30));
        let answered =
            on_a_host_short_of_an_sp1_measurement(running_provers(&pool), !derive, || {
                if derive {
                    pool.derive_program_id("sp1", b"elf", bound).map(|_| ())
                } else {
                    pool.execute_cycles("sp1", b"elf", b"input", bound, None, None, None)
                        .map(|_| ())
                }
            });
        if let Err(e) = answered {
            panic!("the {what} found no room, with an idle prove worker holding it: {e:#}");
        }
        assert_eq!(
            pool.test_has_handle("sp1:cuda:0"),
            Some(false),
            "the {what} ran without the idle prove worker's memory"
        );
        assert_eq!(
            pool.test_consecutive_failures("sp1:cuda:0"),
            Some(0),
            "making room is not a failure of the prove slot"
        );
        assert_eq!(pool.reserved_host_memory(), 0, "the charge is given back");
        pool.shutdown_all();
    }
}

/// The room is made at most once per cooldown, for derivations and measurements together: a
/// second request inside it is refused as a host-memory shortage, which costs the job nothing,
/// and the other idle prove worker is left alone.
#[test]
#[cfg(not(target_os = "macos"))]
fn an_sp1_set_up_recycles_an_idle_prover_under_the_measurements_cooldown() {
    use zkminer_prover_protocol::types::HostMemoryShortage;
    let pool = sp1_measure_pool_beside_idle_provers(2);
    let bound = Some(Duration::from_secs(30));
    on_a_host_short_of_an_sp1_measurement(running_provers(&pool), false, || {
        pool.derive_program_id("sp1", b"elf", bound)
            .expect("the first derivation makes room");
    });
    let left = running_provers(&pool);
    assert_eq!(left.len(), 1, "one idle prove worker was enough: {left:?}");
    let err = on_a_host_short_of_an_sp1_measurement(left.clone(), false, || {
        pool.derive_program_id("sp1", b"elf2", bound)
            .expect_err("inside the cooldown nothing is recycled")
    });
    assert!(
        err.downcast_ref::<HostMemoryShortage>()
            .is_some_and(|h| !h.attempted),
        "typed, so the job waits and is not struck: {err:#}"
    );
    assert_eq!(running_provers(&pool), left, "left alone");
    pool.shutdown_all();
}

// ---- SP1's deep check runs on a measure worker with its own reservation ----

/// SP1's deep check (protocol 26) runs on a measure worker as a measurement does, charged a
/// measurement's and its deep bytes on top: it answers with what its deeper layers found and gives
/// the charge back; one whose deep bytes the host cannot hold now runs nothing (typed, nothing
/// struck), and one this host could never hold is said so before it is tried. On Windows its
/// worker's job limit is raised for it.
#[test]
#[cfg(not(target_os = "macos"))]
fn an_sp1_deep_check_runs_on_a_measure_worker_with_its_own_reservation() {
    use zkminer_prover::memory;
    use zkminer_prover_protocol::sp1_check::Sp1DeepCheckRequest;
    use zkminer_prover_protocol::types::HostMemoryShortage;
    const GIB: u64 = 1 << 30;
    const TOTAL: u64 = 64 * GIB;
    let mut env = mock_env("", "");
    env.insert("MOCK_BACKEND".to_string(), "sp1".to_string());
    // As a Windows measure worker is spawned: with a commit limit on its job, which the deep check
    // raises (ignored elsewhere).
    env.insert(
        zkminer_prover::worker::JOB_COMMIT_LIMIT.to_string(),
        (4 * GIB).to_string(),
    );
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_measure_worker("sp1", 0, mock_worker_path(), env)
        .expect("failed to spawn mock measure worker");
    let bound = Some(Duration::from_secs(30));
    let request = Sp1DeepCheckRequest {
        full_check_cpu_secs: 150,
        full_check_records: 2,
        ..Default::default()
    };
    let deep = memory::with_test_host_memory(
        TOTAL,
        || TOTAL,
        || pool.sp1_deep_check(b"elf", b"input", bound, request.clone(), GIB),
    )
    .expect("a deep check with room runs");
    let summary = deep.sp1_check.expect("it says what it found");
    assert!(summary.fully_checked() && summary.deep.is_none());
    assert_eq!(pool.reserved_host_memory(), 0, "the charge is given back");
    // Room for a measurement, not for the deep bytes on top: nothing runs.
    let measurement = memory::with_test_host_memory(
        TOTAL,
        || TOTAL,
        || memory::sp1_measure_charge_bytes(TOTAL, false) + memory::SP1_MEASURE_CHECK_BYTES,
    );
    let short = measurement + memory::DEFAULT_HOST_RESERVE_BYTES + GIB;
    let err = memory::with_test_host_memory(
        TOTAL,
        move || short,
        || pool.sp1_deep_check(b"elf", b"input", bound, request.clone(), 4 * GIB),
    )
    .expect_err("its deep bytes do not fit now");
    assert!(
        err.downcast_ref::<HostMemoryShortage>()
            .is_some_and(|h| !h.attempted && h.needed >= measurement + 4 * GIB),
        "typed, nothing ran: {err:#}"
    );
    assert_eq!(pool.reserved_host_memory(), 0);
    // What could ever fit this host, with nothing else running.
    let ever = |bytes| {
        memory::with_test_host_memory(TOTAL, || TOTAL, || pool.sp1_deep_check_ever_fits(bytes))
    };
    assert!(ever(4 * GIB));
    assert!(
        !ever(TOTAL),
        "a deep check of the host's whole memory never fits"
    );
    pool.shutdown_all();
}

// ---- A prove worker that answered without a proof is not asked again ----

/// A proof's guest may take over the worker that proves it. Kept after an error, such a worker
/// failed the next jobs it was handed, other submitters' among them, with one frame each: here one
/// that proves its first job and answers every later one "this ELF is not the job's program". The
/// worker is ended after any request it did not answer with a proof, so the job after the failed
/// one is proved by a fresh worker, and that is not held against the card.
#[test]
fn a_prove_worker_that_answered_without_a_proof_is_not_asked_again() {
    use zkminer_prover_protocol::types::{ErrorKind, WorkerProofError};
    for kind in ["program_mismatch", "invalid_input", "proof_failed"] {
        let mut env = mock_env("", "");
        env.insert("MOCK_PROVE_ERROR_KIND".to_string(), kind.to_string());
        env.insert("MOCK_PROVE_ERROR_AFTER".to_string(), "1".to_string());
        let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
        pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
            .expect("failed to spawn mock worker");
        let prove = |pool: &WorkerPool| {
            pool.prove("mock", &[], &[], None, Some(Duration::from_secs(30)), None)
        };
        let first = pool.test_pid("mock:generic").unwrap();
        prove(&pool).expect("its first job is proved");
        assert_eq!(
            pool.test_pid("mock:generic"),
            Some(first),
            "a proof keeps its worker"
        );

        let err = prove(&pool).expect_err("it fails the second");
        let typed = err
            .downcast_ref::<WorkerProofError>()
            .unwrap_or_else(|| panic!("{kind}: typed: {err:#}"));
        assert!(
            matches!(
                (kind, &typed.kind),
                ("program_mismatch", ErrorKind::ProgramMismatch)
                    | ("invalid_input", ErrorKind::InvalidInput)
                    | ("proof_failed", ErrorKind::ProofFailed)
            ),
            "{kind}: {:?}",
            typed.kind
        );
        assert_eq!(
            pool.test_has_handle("mock:generic"),
            Some(false),
            "{kind}: the worker that answered without a proof was kept"
        );
        assert!(!process_exists(first), "{kind}: and still runs");
        assert_eq!(
            pool.test_consecutive_failures("mock:generic"),
            Some(0),
            "{kind}: a job's failure is not the card's"
        );

        let out = prove(&pool).expect("the next job is proved by a fresh worker");
        assert_eq!(out.cycles, 1000);
        assert_ne!(pool.test_pid("mock:generic"), Some(first));
    }
}

// ---- What a worker may send while the miner waits for its answer ----

/// A mock worker that sends `flood` (`MOCK_PROVE_FLOOD`) before it answers a proof.
fn flooding(flood: &str) -> HashMap<String, String> {
    let mut env = mock_env("", "");
    env.insert("MOCK_PROVE_FLOOD".to_string(), flood.to_string());
    env
}

/// A proof request sent to `handle`, and what the miner reads for it.
fn proof_answer(
    handle: &mut zkminer_prover::worker::WorkerHandle,
    on_progress: &Option<Box<dyn Fn(zkminer_prover_protocol::ProveEvent) + Send>>,
) -> anyhow::Result<zkminer_prover_protocol::WorkerResponse> {
    handle.send(&zkminer_prover_protocol::WorkerCommand::Prove {
        request_id: 7,
        elf: Vec::new(),
        input_data: Vec::new(),
        po2: None,
        program_id: None,
        witness: None,
        measured: None,
        output: zkminer_prover_protocol::OutputKind::Groth16,
    })?;
    handle.recv_proof(7, on_progress)
}

/// Frames that answer nothing were skipped one by one, each printed whole into the log, for as
/// long as the worker cared to send them (a megabyte each here; a frame may be 256). They now
/// count toward the limit on stale answers, at which the read fails and the worker is ended.
#[test]
fn frames_that_answer_nothing_fail_the_read_at_the_stale_limit() {
    use zkminer_prover::worker::WorkerHandle;
    use zkminer_prover_protocol::WorkerResponse;
    // A few strays are skipped, as before.
    let mut few =
        WorkerHandle::spawn("mock", &mock_worker_path(), &flooding("unexpected:3")).expect("spawn");
    let answer = proof_answer(&mut few, &None).expect("three stray frames are skipped");
    assert!(matches!(answer, WorkerResponse::ProofResult { .. }));

    let mut many = WorkerHandle::spawn("mock", &mock_worker_path(), &flooding("unexpected:500"))
        .expect("spawn");
    let err = proof_answer(&mut many, &None).expect_err("the sixteenth fails the read");
    many.kill();
    let said = format!("{err:#}");
    assert!(said.contains("protocol desync"), "{said}");
    assert!(
        said.len() < 300,
        "the error quotes no frame: {} bytes",
        said.len()
    );

    // Through the pool: the proof fails and its worker is ended.
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker(
        "mock:generic",
        "mock",
        mock_worker_path(),
        flooding("unexpected:500"),
    )
    .expect("failed to spawn mock worker");
    let pid = pool.test_pid("mock:generic").unwrap();
    pool.prove("mock", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect_err("no proof from a worker that floods");
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert!(
        !process_exists(pid),
        "the flooding worker outlived its request"
    );
}

/// Stage reports are the worker's to send, and each one passed on is queued and takes a lock in
/// the miner. A worker that sends them as fast as its pipe carries them is still read to its
/// answer, but only a bounded number are passed on; one that reports a new stage every time is
/// cut off.
#[test]
fn a_flood_of_stage_reports_is_thinned_or_cut_off() {
    use std::sync::atomic::{AtomicU32, Ordering};
    use zkminer_prover::worker::WorkerHandle;
    use zkminer_prover_protocol::WorkerResponse;
    let mut chatty =
        WorkerHandle::spawn("mock", &mock_worker_path(), &flooding("stage:50000")).expect("spawn");
    let passed = Arc::new(AtomicU32::new(0));
    let count: Option<Box<dyn Fn(zkminer_prover_protocol::ProveEvent) + Send>> = {
        let passed = passed.clone();
        Some(Box::new(move |_| {
            passed.fetch_add(1, Ordering::Relaxed);
        }))
    };
    let started = Instant::now();
    let answer = proof_answer(&mut chatty, &count).expect("its proof is still its proof");
    assert!(matches!(answer, WorkerResponse::ProofResult { .. }));
    let passed = passed.load(Ordering::Relaxed);
    // The first report, a burst of 64, then 20 a second.
    let most = 1 + 64 + 20 * (started.elapsed().as_secs() as u32 + 1);
    assert!(
        (1..=most).contains(&passed),
        "{passed} of 50,000 reports were passed on (at most {most})"
    );

    let mut erratic = WorkerHandle::spawn("mock", &mock_worker_path(), &flooding("changes:50000"))
        .expect("spawn");
    let err = proof_answer(&mut erratic, &None).expect_err("cut off");
    erratic.kill();
    assert!(format!("{err:#}").contains("protocol desync"), "{err:#}");
}

// ---- What a benchmark is asked of, and what is taken from its answer ----

/// A pool of one mock worker that answers a benchmark with rows (`MOCK_BENCH_ROWS`), and `extra`.
fn benchmarking_pool(extra: &[(&str, &str)], timeout: Duration) -> WorkerPool {
    let mut env = mock_env("", "");
    env.insert("MOCK_BENCH_ROWS".to_string(), "all".to_string());
    for (k, v) in extra {
        env.insert(k.to_string(), v.to_string());
    }
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(timeout));
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
        .expect("failed to spawn mock worker");
    pool
}

/// A benchmark's rows are saved and price every later job on the card, of every submitter. They
/// are asked of a worker that has run no requester's guest: one that has is replaced first. A
/// worker that has only answered the miner's own commands is kept, so a benchmark after a start,
/// or after another benchmark, pays for no extra start.
#[test]
fn a_benchmark_is_asked_of_a_worker_that_ran_no_guest() {
    let pool = benchmarking_pool(&[], Duration::from_secs(30));
    let first = pool.test_pid("mock:generic").unwrap();
    assert!(!pool.benchmark("mock").unwrap().is_empty());
    assert!(!pool.benchmark("mock").unwrap().is_empty());
    assert_eq!(
        pool.test_pid("mock:generic"),
        Some(first),
        "a worker that ran no guest was replaced for a benchmark"
    );

    pool.prove("mock", &[], &[], None, Some(Duration::from_secs(30)), None)
        .expect("a proof");
    assert_eq!(pool.test_pid("mock:generic"), Some(first));
    assert!(!pool.benchmark("mock").unwrap().is_empty());
    let fresh = pool.test_pid("mock:generic").unwrap();
    assert_ne!(
        fresh, first,
        "the benchmark was asked of the worker that had run a guest"
    );
    assert!(!process_exists(first));
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
}

/// What is taken from a benchmark's answer: the cycles and seconds of each program that was asked
/// for, once. The rate is the miner's own division and the row is filed under the slot's backend,
/// whatever the worker wrote there; an answer with a figure no proof measures, a program twice
/// or a program nobody asked for gives no rows at all.
#[test]
fn a_benchmarks_rows_are_checked_against_what_was_asked() {
    for lie in ["rate", "backend"] {
        let pool = benchmarking_pool(&[("MOCK_BENCH_LIE", lie)], Duration::from_secs(30));
        let rows = pool.benchmark("mock").unwrap();
        assert!(rows.len() >= 5, "{lie}: {} rows", rows.len());
        for row in &rows {
            assert_eq!(
                row.throughput,
                row.cycles as f64 / row.duration_secs,
                "{lie}: {}",
                row.program_name
            );
            assert_eq!(row.prover_backend, "mock", "{lie}");
        }
    }
    for lie in ["wrap", "twice", "extra"] {
        let pool = benchmarking_pool(&[("MOCK_BENCH_LIE", lie)], Duration::from_secs(30));
        let rows = pool.benchmark("mock").unwrap();
        assert!(rows.is_empty(), "{lie}: {} rows were taken", rows.len());
    }
}

/// Each program's progress row re-arms the benchmark's watchdog, which bounds one step. A worker
/// that kept sending rows kept its watchdog from ever firing, and with it the card, the slot and
/// (while a benchmark runs) every claim. A request now takes one progress row per program asked
/// for, each program's once: here the same program's row comes again and again, and the sixth row
/// of a five-program request fails the read.
#[test]
fn progress_rows_do_not_keep_a_benchmark_going() {
    // The suite's first row every 300 ms for 12 s, under a 2 s watchdog, then silence.
    let pool = benchmarking_pool(&[("MOCK_BENCH_DRIP", "40:300")], Duration::from_secs(2));
    let pid = pool.test_pid("mock:generic").unwrap();
    let started = Instant::now();
    assert!(pool.benchmark("mock").unwrap().is_empty());
    let took = started.elapsed();
    assert!(
        took < Duration::from_secs(9),
        "{took:?}: progress rows kept the benchmark's watchdog from its worker"
    );
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert!(!process_exists(pid), "the worker outlived its benchmark");
}

// ---- A worker cannot keep the miner waiting ----

/// More than any pipe holds, so that sending it to a worker that does not read waits.
fn large_elf() -> Vec<u8> {
    vec![0x5a; 4 << 20]
}

/// Whether a process has pid `pid` now.
fn process_exists(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let list = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&list.stdout).contains(&format!("\"{pid}\""))
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

/// A worker that completes its handshake and then never reads its input again (as one a guest took
/// over may) is ended at its request's bound, on the proving and the measuring path alike: the
/// command is written under the request's watchdog, so the write that waits on it ends with the
/// worker. Written before the watchdog existed, it waited for good, and with it the card, the slot
/// and a claimed job's way to its release.
#[test]
fn a_worker_that_stops_reading_is_ended_at_its_requests_bound() {
    let deaf = || {
        let mut env = mock_env("", "");
        env.insert("MOCK_DEAF_AFTER_COMMANDS".to_string(), "1".to_string());
        env
    };
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), deaf())
        .expect("failed to spawn mock worker");
    let pid = pool.test_pid("mock:generic").unwrap();
    assert!(pid > 0);

    let started = Instant::now();
    let err = pool
        .prove(
            "mock",
            &large_elf(),
            b"input",
            None,
            Some(Duration::from_secs(3)),
            None,
        )
        .expect_err("a worker that does not read proves nothing");
    let took = started.elapsed();
    assert!(took >= Duration::from_secs(2), "{took:?}: {err:#}");
    assert!(took < Duration::from_secs(40), "{took:?}: {err:#}");
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert_ne!(pool.test_pid("mock:generic"), Some(pid));
    // Ended by the watchdog: not held against the slot.
    assert_eq!(pool.test_intentional_kill("mock:generic"), Some(true));
    assert_eq!(pool.test_consecutive_failures("mock:generic"), Some(0));
    assert!(!process_exists(pid), "the worker outlived its request");

    // A measurement the same way: typed, the slot cleared, its worker gone.
    pool.insert_test_measure_worker("mock", 0, mock_worker_path(), deaf())
        .expect("failed to spawn mock worker");
    let (_, pid, _) = pool.test_measure_slot_state("mock", 0).unwrap();
    let started = Instant::now();
    let err = pool
        .execute_cycles(
            "mock",
            &large_elf(),
            b"input",
            Some(Duration::from_secs(3)),
            None,
            None,
            None,
        )
        .expect_err("a worker that does not read measures nothing");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(40), "{took:?}: {err:#}");
    assert!(
        err.downcast_ref::<zkminer_prover_protocol::types::MeasureWorkerGone>()
            .is_some(),
        "{err:#}"
    );
    let (live, _, _) = pool.test_measure_slot_state("mock", 0).unwrap();
    assert!(!live);
    assert!(!process_exists(pid), "the worker outlived its request");
}

/// A worker that starts a child holding its output pipe and then exits leaves the miner's read with
/// no end of the stream to see. The request's watchdog ends everything the worker started (its
/// cgroup or job, its process group) and the read with it, so the request returns at its bound and
/// the child is gone.
#[test]
fn a_child_that_holds_a_dead_workers_pipe_does_not_hold_the_request() {
    let dir = tempfile::tempdir().unwrap();
    // Windows: the worker runs at Low integrity, and writes only where a Low process may.
    #[cfg(windows)]
    zkminer_prover::windows_sandbox::label_low_writable_for_tests(dir.path()).unwrap();
    let pid_file = dir.path().join("holder.pid");
    let mut env = mock_env("", "");
    env.insert("MOCK_PIPE_HOLDER".to_string(), "exit".to_string());
    env.insert(
        "MOCK_PIPE_HOLDER_PID_FILE".to_string(),
        pid_file.display().to_string(),
    );
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
        .expect("failed to spawn mock worker");

    let started = Instant::now();
    let err = pool
        .prove(
            "mock",
            b"elf",
            b"input",
            None,
            Some(Duration::from_secs(4)),
            None,
        )
        .expect_err("its worker exited");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(40), "{took:?}: {err:#}");
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    let holder: u32 = std::fs::read_to_string(&pid_file)
        .expect("the worker started its child")
        .trim()
        .parse()
        .unwrap();
    // It goes with the worker's cgroup, job or process group; give the system a moment.
    let gone = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(100));
        !process_exists(holder)
    });
    assert!(gone, "the child that held the pipe outlived the worker");
}

/// Windows: a worker that gives its own process an access list refusing everyone cannot be opened by
/// its pid any more, which is how it used to be ended: nothing was terminated and the request
/// waited for good. It is ended through its job and the handle it was created with instead.
#[cfg(windows)]
#[test]
fn a_worker_that_refuses_to_be_opened_is_still_ended() {
    let mut env = mock_env("prove", "");
    env.insert("MOCK_LOCK_SELF".to_string(), "1".to_string());
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), None);
    pool.insert_test_worker("mock:generic", "mock", mock_worker_path(), env)
        .expect("failed to spawn mock worker");
    let pid = pool.test_pid("mock:generic").unwrap();

    let started = Instant::now();
    let err = pool
        .prove(
            "mock",
            b"elf",
            b"input",
            None,
            Some(Duration::from_secs(3)),
            None,
        )
        .expect_err("a worker that hangs proves nothing");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(40), "{took:?}: {err:#}");
    assert_eq!(pool.test_has_handle("mock:generic"), Some(false));
    assert_eq!(pool.test_intentional_kill("mock:generic"), Some(true));
    assert!(!process_exists(pid), "the worker outlived its request");
}

/// Windows: a worker whose file is gone since it was found (Defender quarantines a file it refused:
/// error 2 after 225) is a decline, as Windows' other refusals of a program for good are: its
/// backend is not offered, rather than a slot that respawns into the refusal (W11-e-defender-2).
#[cfg(windows)]
#[test]
fn a_worker_whose_file_is_gone_declines() {
    let gone = std::env::temp_dir().join(format!(
        "zkminer-gone-{}-{}.exe",
        std::process::id(),
        line!()
    ));
    let err = match zkminer_prover::worker::WorkerHandle::spawn("risc0", &gone, &HashMap::new()) {
        Ok(_) => panic!("a worker that does not exist was started"),
        Err(e) => format!("{e:#}"),
    };
    assert!(
        err.contains(zkminer_prover_protocol::types::WORKER_DECLINED),
        "not a decline: {err}"
    );
}
