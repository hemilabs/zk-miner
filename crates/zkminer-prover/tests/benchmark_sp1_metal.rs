//! SP1 Metal port ZS4: the suite-level benchmark entry points with an SP1 worker on the Apple GPU
//! whose suite comes back without its zkOP/s score (a scoring proof that failed in the worker, as a
//! failed Metal compress does): a failed, uncached suite with SP1's own advice, never a simulated one
//! (the RISC Zero worker's W10-BENCH rule, which applies to SP1 on Metal unchanged). One test per
//! binary: the process-wide worker pool (`engine::init_worker_pool`) can be set once per process.
//!
//! Run with: `cargo test -p zkminer-prover --features testing --test benchmark_sp1_metal`
#![cfg(feature = "testing")]

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use zkminer_prover::benchmark;
use zkminer_prover::dispatcher::WorkerPool;

#[test]
fn a_short_sp1_metal_suite_is_a_failed_uncached_suite_with_sp1_advice() {
    let mut pool = WorkerPool::new(HashMap::new(), Vec::new(), Some(Duration::from_secs(30)));
    let env: HashMap<String, String> = [
        ("MOCK_BACKEND", "sp1".to_string()),
        ("MOCK_SDK_VERSION", "sp1-sdk v6.1.0".to_string()),
        ("MOCK_BENCH_ROWS", "all".to_string()),
        ("MOCK_BENCH_DROP", "zkop-mix".to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    pool.insert_test_worker(
        "sp1:metal:0",
        "sp1",
        PathBuf::from(env!("CARGO_BIN_EXE_mock-worker")),
        env,
    )
    .expect("mock SP1 worker");
    pool.test_set_gpu_tag("sp1:metal:0", "metal");
    zkminer_prover::engine::init_worker_pool(pool);

    let dir = std::env::temp_dir().join(format!("zs4-bench-sp1-metal-{}", std::process::id()));
    let cache = dir.join("benchmarks.json");

    for (name, suite) in [
        ("run_benchmark", benchmark::run_benchmark()),
        (
            "run_benchmark_gpu_only",
            benchmark::run_benchmark_gpu_only(),
        ),
        (
            "run_benchmark_gpu_only_streaming",
            benchmark::run_benchmark_gpu_only_streaming(&|_| {}),
        ),
    ] {
        assert!(
            suite.failed(),
            "{name}: a suite with no score was not a failure"
        );
        assert!(
            !suite.is_simulated(),
            "{name}: fell back to simulated results"
        );
        assert!(
            suite.results.iter().all(|r| r.prover_backend == "sp1"),
            "{name}: {:?}",
            suite.results
        );
        assert_eq!(suite.failures.len(), 1, "{name}: {:?}", suite.failures);
        assert_eq!(suite.failures[0].slot_key, "sp1:metal:0");
        assert_eq!(suite.failures[0].gpu_tag, "metal");
        // The benchmark takes a host-memory reservation like a proof (18 GiB for SP1: the floor of
        // `memory::budget_from_measurement`, measured or not), so on a busy Mac the slot fails that
        // way instead: still a failure with the same advice, never a simulated suite.
        let error = &suite.failures[0].error;
        if error.starts_with("host RAM is short") {
            eprintln!("{name}: refused for host memory on this busy Mac: {error}");
        } else {
            assert!(error.contains("zkop-mix"), "{name}: {error}");
            assert!(
                suite
                    .results
                    .iter()
                    .any(|r| r.program_name == "memory-merkle"),
                "{name}: the rows that proved are kept to be shown: {:?}",
                suite.results
            );
            eprintln!("{name}: the short suite, as intended");
        }
        let lines = benchmark::describe_failures(&suite.failures);
        assert!(
            lines.iter().any(|l| l.contains("macos-smoke.sh --sp1")),
            "{name}: no SP1 advice: {lines:?}"
        );
        assert!(suite.not_cacheable().is_some(), "{name}");
        let err = benchmark::save_benchmark_to_for_test(&cache, &suite).unwrap_err();
        assert!(err.contains("failed on sp1:metal:0"), "{name}: {err}");
        assert!(!cache.exists(), "{name}: a failed suite was written");
    }
    let _ = std::fs::remove_dir_all(&dir);
    if let Some(pool) = zkminer_prover::engine::worker_pool() {
        pool.close();
    }
}
