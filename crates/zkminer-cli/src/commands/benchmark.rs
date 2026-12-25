use anyhow::Result;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use zkminer_config::ZkMinerConfig;
use zkminer_prover::benchmark;
use zkminer_prover::dispatcher::WorkerPool;
use zkminer_prover::engine::{init_worker_pool, worker_pool};

pub async fn run(config_path: Option<&Path>, json: bool, calibrate: bool) -> Result<()> {
    // Not beside a miner from this home: both would drive every GPU, and a live miner's proofs
    // would run out of memory under the benchmark's (and the miner can't start during one).
    super::run::hold_instance_lock("benchmark")?;
    // Spawn the prover workers BEFORE benchmarking. `benchmark::run_benchmark`
    // sources every per-device (GPU) result from `engine::worker_pool()`; when the
    // pool is uninitialized it silently degrades to simulated CPU numbers with an
    // empty "Device Benchmarks" section — no GPU is ever enumerated. The pool was
    // previously initialized only by `run`/`mock`, so `zkminer benchmark` could
    // never measure a GPU regardless of which workers were installed.
    //
    // Benchmarking deliberately needs NO wallet and NO chain access, so unlike
    // `status`/`run` this must not call `validate_for_chain()` / `load_signer()`:
    // benchmarking has to keep working on a box that has no wallet key at all.
    // `ZkMinerConfig::load` returns defaults when the file is absent, so a missing
    // config degrades to the default worker search paths rather than failing.
    let config = ZkMinerConfig::load(config_path)?;
    // No copy of the key in what the workers inherit; no key is read here, so none is kept.
    super::run::take_key_env(&config);
    zkminer_config::wallet::forget_taken_key();
    // SP1 on Metal's kill switch from the config (SP1 Metal port KS1), before any worker is found.
    zkminer_prover::discovery::set_sp1_metal_config(config.prover.sp1_metal);
    let benchmark_timeout = config.prover.benchmark_timeout();
    // Windows, with Low-integrity workers: the key file, `.env` and the journal unreadable to them.
    #[cfg(windows)]
    super::run::protect_secrets(&config);
    let mut pool = WorkerPool::new(
        config
            .prover
            .worker_binaries
            .iter()
            .map(|(k, v)| (k.clone(), PathBuf::from(v)))
            .collect::<HashMap<_, _>>(),
        config
            .prover
            .worker_search_paths
            .iter()
            .map(PathBuf::from)
            .collect(),
        benchmark_timeout,
    );
    // `[prover] devices`, `exclude_devices`, `backends`: what `run` would start is what is measured.
    pool.select_devices(zkminer_prover::discovery::DeviceSelection::from_config(
        &config.prover,
    ));
    // Each card's SP1 shard-size cap, recorded when a job that ran out of GPU memory there proved
    // at a smaller size, so a
    // benchmark measures the size jobs run at.
    pool.use_sp1_shard_caps(zkminer_prover::sp1_shard_caps::default_path());
    let connected = pool.discover_and_spawn();
    // Found but not started (died at startup, declined): named in the header, never "none" (W10-BFIX).
    let not_started = pool.not_started().to_vec();
    init_worker_pool(pool);

    if !json {
        println!("zkminer benchmark");
        println!("══════════════════════════════════════════════════════════════════════════");

        let cpu_info = benchmark::get_cpu_info();
        let cores = benchmark::get_cpu_cores();
        println!("CPU:    {}", cpu_info);
        println!("Cores:  {}", cores);
        println!("Workers: {}", workers_header(&connected, &not_started));
        // On a Mac, why SP1 on Metal is on or off (KS1A/KS1B: the M5 Max and RAM default, the
        // config or the environment).
        if let Some(why) = zkminer_prover::discovery::sp1_metal_status() {
            println!("SP1:    {why}");
        }
        println!();

        println!("Running benchmarks...");
        println!("──────────────────────────────────────────────────────────────────────────");
    }

    // Run on a blocking thread to avoid nested tokio runtime conflicts
    // (SP1's blocking prover internally uses block_on).
    //
    // Race it against SIGINT/SIGTERM. This is NOT optional hygiene: now that this
    // command spawns real workers, an interrupt would otherwise leave SP1's
    // `sp1-gpu-server` GRANDCHILD orphaned holding VRAM. The worker itself dies
    // with the CLI (PR_SET_PDEATHSIG), but that signal targets only the worker —
    // its forked GPU server survives and keeps allocating (measured: 11.5 GB still
    // held after the parent exited). `shutdown_all` fixes this because its Phase 3
    // SIGKILLs the whole process group (`kill(-pid)`), and the worker calls
    // `setpgid(0,0)` at spawn, so the whole group goes with it.
    let bench = tokio::task::spawn_blocking(benchmark::run_benchmark);
    tokio::pin!(bench);

    let interrupted;
    #[cfg(unix)]
    let results = {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            r = &mut bench => { interrupted = false; Some(r) }
            _ = tokio::signal::ctrl_c() => { interrupted = true; None }
            _ = sigterm.recv() => { interrupted = true; None }
        }
    };
    #[cfg(not(unix))]
    let results = {
        tokio::select! {
            r = &mut bench => { interrupted = false; Some(r) }
            _ = tokio::signal::ctrl_c() => { interrupted = true; None }
        }
    };

    // Optional po2 calibration. MUST run before the workers are torn down, since it
    // issues real proofs over the same IPC. Skipped when interrupted.
    //
    // Not raced against signals: each step is bounded by `benchmark_timeout_secs`, and
    // an interrupt during a step simply waits for that step before tearing down. A card's
    // fastest size is taken only from a sweep that exercised segmentation (see
    // `benchmark::calibration_is_usable`); otherwise its ceiling is.
    let mut results = results;
    // Never calibrate on a failed or simulated run: it is not saved (W10-BENCH).
    let calibrable = matches!(&results, Some(Ok(suite)) if suite.not_cacheable().is_none());
    if !interrupted && calibrate && calibrable {
        match results.take() {
            Some(Ok(suite)) => {
                let out = tokio::task::spawn_blocking(move || {
                    let mut suite = suite;
                    if let Some(pool) = worker_pool() {
                        benchmark::calibrate_po2_for_suite(&mut suite, pool);
                    }
                    suite
                })
                .await;
                results = Some(out);
            }
            other => results = other,
        }
    }

    // Tear the workers down before returning — on the interrupt and error paths
    // too. The pool lives in a `OnceLock` static, whose `Drop` never runs at
    // process exit, so without this the workers survive as orphans after the
    // command finishes. `shutdown_all` sleeps ~2.2s across its SIGTERM/SIGKILL
    // phases, so keep it off the async runtime. It is idempotent (it zeroes each
    // PID), so the normal path calling it once is safe.
    if let Err(e) = tokio::task::spawn_blocking(|| {
        if let Some(pool) = worker_pool() {
            pool.close();
        }
    })
    .await
    {
        // Never mask the benchmark's own result with a teardown failure.
        tracing::warn!("Worker shutdown task failed: {e}");
    }

    if interrupted {
        // The blocking benchmark task cannot be cancelled; it is abandoned here and
        // dies with the process. Workers are already reaped above.
        anyhow::bail!("benchmark interrupted by signal");
    }
    let results = results.expect("results present when not interrupted")?;

    // W10-BENCH: a run in which a worker failed is reported as a failure, with a non-zero exit, and
    // nothing is saved. Its rows are shown only when other workers measured (never simulated ones).
    if results.failed() {
        if !results.results.is_empty() {
            if json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else {
                print_results(&results);
            }
        }
        eprintln!();
        if results.results.is_empty() {
            eprintln!("BENCHMARK FAILED: nothing was measured or saved.");
        } else {
            eprintln!(
                "BENCHMARK FAILED: the results above are incomplete; nothing was saved or used for \
                 pricing."
            );
        }
        for line in benchmark::describe_failures(&results.failures) {
            eprintln!("  {line}");
        }
        let slots: Vec<&str> = results
            .failures
            .iter()
            .map(|f| f.slot_key.as_str())
            .collect();
        anyhow::bail!("the benchmark failed on {}", slots.join(", "));
    }
    let simulated = results.is_simulated();
    // Slots that were down from the start (a declined SP1 beside a working card) do not fail a run in
    // which another slot measured, but the operator is told (W10-BENCH round 1).
    for line in benchmark::describe_not_benchmarked(&results.not_benchmarked) {
        eprintln!("WARNING: {line}");
    }

    // Persist only when calibration was requested. A calibration sweep is expensive
    // and useless unless the miner can load it (`load_cached_benchmark`), whereas a
    // plain `zkminer benchmark` stays a read-only measurement that writes no state.
    if calibrate && simulated {
        eprintln!("--calibrate: nothing to calibrate or save, the benchmark was simulated");
    } else if calibrate {
        benchmark::save_benchmark(&results);
        if !json {
            let calibrated: Vec<_> = results
                .device_benchmarks
                .iter()
                .filter(|d| !d.po2_samples.is_empty())
                .collect();
            println!(
                "Saved benchmarks to {} ({} device(s) calibrated)",
                benchmark::benchmark_cache_path().display(),
                calibrated.len()
            );
            // Not the size a card proves jobs at, which also depends on its VRAM: the miner logs that
            // ("risc0 job sizes"). The table's "po2" column is this value for a calibrated card, and
            // a guess from VRAM for any other.
            for d in calibrated {
                if benchmark::calibration_is_usable(&d.po2_samples) {
                    println!(
                        "  {}: po2 ceiling {}, fastest {}",
                        d.device_id, d.max_feasible_po2, d.optimal_po2
                    );
                } else {
                    println!("  {}: po2 ceiling {}", d.device_id, d.max_feasible_po2);
                }
            }
        }
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&results)?);
        return Ok(());
    }
    if simulated {
        print_simulated(&results);
        return Ok(());
    }
    print_results(&results);
    Ok(())
}

/// The header's worker list: the workers that started, then those found that did not (W10-BFIX).
/// "none" only when no worker was found at all, which is the one case that runs simulated.
fn workers_header(connected: &[String], not_started: &[(String, bool)]) -> String {
    if connected.is_empty() && not_started.is_empty() {
        return "none — install prover binaries in ~/.zkminer/provers (CPU/simulated only)".into();
    }
    connected
        .iter()
        .cloned()
        .chain(not_started.iter().map(|(key, declined)| {
            if *declined {
                format!("{key} (declined; see below)")
            } else {
                format!("{key} (failed to start; see below)")
            }
        }))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The table of a simulated run (no prover worker at all; W10-BENCH): every line says SIMULATED, and
/// there is no zkOP/s score, because nothing was proved.
fn print_simulated(results: &benchmark::BenchmarkSuite) {
    println!();
    println!("SIMULATED BENCHMARK: no prover worker was found, so nothing was proved or measured.");
    println!(
        "SIMULATED: these are CPU stand-ins, not proving speeds; no zkOP/s score; nothing saved."
    );
    println!(
        "{:<10} {:<18} {:>12} {:>10} {:>18}",
        "SIMULATED", "Program", "Cycles", "Time", "SIMULATED rate"
    );
    println!("{}", "─".repeat(72));
    for r in &results.results {
        println!(
            "{:<10} {:<18} {:>12} {:>9.2}s {:>14.0} c/s",
            "SIMULATED",
            r.program_name,
            r.cycles,
            r.duration.as_secs_f64(),
            r.throughput,
        );
    }
    println!("{}", "─".repeat(72));
    println!(
        "SIMULATED: install a prover worker in ~/.zkminer/provers (on a Mac, the beta kit's \
         install.sh) and run `zkminer benchmark` again."
    );
}

/// The measured results: the program table, the zkOP/s score, the device rows and the stages.
fn print_results(results: &benchmark::BenchmarkSuite) {
    println!();
    // "STARK", not "Time": from protocol v4 a worker's duration is the STARK proving time and
    // EXCLUDES the Groth16 wrap, which is reported per card under "Proving stages" below.
    println!(
        "{:<18} {:<10} {:<10} {:>8} {:>12} {:>10} {:>15}",
        "Program", "Backend", "Precompile", "Weight", "Cycles", "STARK", "STARK rate"
    );
    println!("{}", "─".repeat(86));

    for r in &results.results {
        let precompile = if r.precompile { "yes" } else { "-" };
        let weight = if r.weight > 0.0 {
            format!("{:.0}%", r.weight * 100.0)
        } else {
            "-".to_string()
        };
        println!(
            "{:<18} {:<10} {:<10} {:>8} {:>12} {:>9.2}s {:>12.0} c/s",
            r.program_name,
            r.prover_backend,
            precompile,
            weight,
            r.cycles,
            r.duration.as_secs_f64(),
            r.throughput,
        );
    }

    println!("{}", "─".repeat(86));
    println!();
    println!(
        "  {}  (all GPUs: each GPU's SP1 and RISC Zero scores blended, added up)",
        zkminer_prover::benchmark::format_mzkops(results.zkops)
    );
    let devices = &results.device_benchmarks;
    let mut seen: Vec<&str> = Vec::new();
    for d in devices {
        if seen.contains(&d.device_id.as_str()) {
            continue;
        }
        seen.push(&d.device_id);
        let Some(score) = zkminer_prover::benchmark::gpu_zkops(devices, &d.device_id) else {
            continue;
        };
        // Each zkVM in its own cycles per second: the scoring program's rate.
        let per_zkvm: Vec<String> = devices
            .iter()
            .filter(|r| r.device_id == d.device_id)
            .filter_map(|r| {
                let rate = r.scoring_cycles_per_sec()?;
                Some(format!("{} {:.2}M c/s", r.prover_backend, rate / 1e6))
            })
            .collect();
        println!(
            "    {}: {}  ({})",
            d.device_label,
            zkminer_prover::benchmark::format_mzkops(score),
            per_zkvm.join(", ")
        );
    }
    println!();

    // Device benchmarks summary
    if !results.device_benchmarks.is_empty() {
        println!("Device Benchmarks");
        println!("──────────────────────────────────────────────────────────────────────────");
        println!(
            "{:<26} {:<10} {:>5} {:>10} {:>10} {:>15} {:>9}",
            "Device", "Backend", "po2", "Segment", "Memory", "STARK rate", "Groth16"
        );
        println!("{}", "─".repeat(90));

        for d in &results.device_benchmarks {
            let rows_count = 1u64 << d.optimal_po2;
            let segment_str = if rows_count >= 1_000_000 {
                format!("{}M rows", rows_count / 1_000_000)
            } else {
                format!("{}K rows", rows_count / 1_000)
            };
            let mem_gb = d.memory_usage_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let mem_str = if mem_gb >= 1.0 {
                format!("{:.1} GB", mem_gb)
            } else {
                format!("{:.0} MB", mem_gb * 1024.0)
            };
            let tp_str = fmt_rate(d.throughput);
            let wrap_str = d
                .wrap_secs()
                .map(|w| format!("{w:.1}s"))
                .unwrap_or_else(|| "\u{2014}".to_string());

            // Truncate device label to fit column
            let label = if d.device_label.len() > 25 {
                format!("{}...", &d.device_label[..22])
            } else {
                d.device_label.clone()
            };

            println!(
                "{:<26} {:<10} {:>5} {:>10} {:>10} {:>15} {:>9}",
                label, d.prover_backend, d.optimal_po2, segment_str, mem_str, tp_str, wrap_str
            );
        }
        println!("{}", "─".repeat(90));
        // SP1 Metal port ZS4: an SP1 row on an Apple GPU shows its largest setting's figure.
        if results
            .device_benchmarks
            .iter()
            .any(benchmark::is_sp1_metal_row)
        {
            println!("{}", benchmark::SP1_METAL_MEMORY_NOTE);
        }
        println!();
    }

    print_proving_stages(&results.device_benchmarks);
}

/// `1.6M c/s`, `72.8K c/s`, `950 c/s`.
fn fmt_rate(rate: f64) -> String {
    if rate >= 1_000_000.0 {
        format!("{:.1}M c/s", rate / 1_000_000.0)
    } else if rate >= 1_000.0 {
        format!("{:.1}K c/s", rate / 1_000.0)
    } else {
        format!("{rate:.0} c/s")
    }
}

/// Per card and backend: each program's STARK time, and the Groth16 wrap that turns it into the proof
/// submitted on chain.
///
/// Grouped by device because the flattened program table above carries no device column, so on a
/// two-card box its rows were distinguishable only by order. The footer states the model the split
/// exists for — a fixed wrap plus a cycle-proportional STARK — rather than a per-program "total",
/// which for these deliberately small programs would mostly be the wrap and say little.
fn print_proving_stages(devices: &[benchmark::DeviceBenchmark]) {
    let staged: Vec<_> = devices
        .iter()
        .filter(|d| !d.program_stages.is_empty())
        .collect();
    if staged.is_empty() {
        return;
    }
    println!(
        "Proving stages (STARK = execution + core proofs + recursion; Groth16 = the on-chain wrap)"
    );
    println!("{}", "─".repeat(90));
    for d in staged {
        println!("{} / {}", d.device_label, d.prover_backend);
        println!(
            "  {:<16} {:>12} {:>10} {:>14} {:>10}",
            "Program", "Cycles", "STARK", "STARK rate", "Groth16"
        );
        for p in &d.program_stages {
            let rate = if p.stark_secs > 0.0 {
                p.cycles as f64 / p.stark_secs
            } else {
                0.0
            };
            let wrap = p
                .wrap_secs
                .map(|w| format!("{w:.2}s"))
                .unwrap_or_else(|| "\u{2014}".to_string());
            println!(
                "  {:<16} {:>12} {:>9.2}s {:>14} {:>10}",
                p.program_name,
                p.cycles,
                p.stark_secs,
                fmt_rate(rate),
                wrap,
            );
        }
        let measured: Vec<&str> = d
            .program_stages
            .iter()
            .filter(|p| p.wrap_secs.is_some())
            .map(|p| p.program_name.as_str())
            .collect();
        match d.wrap_secs() {
            Some(w) => {
                let basis = if measured.len() == 1 {
                    format!("measured on {} by difference", measured[0])
                } else {
                    // Median: the first wrap in a worker process is ~0.9 s slower; see `wrap_secs`.
                    format!("median of {} programs", measured.len())
                };
                // The cycle-weighted rate, not `throughput`: see `DeviceBenchmark::stark_rate`.
                let rate = d.stark_rate().unwrap_or(d.throughput);
                println!(
                    "  Groth16 wrap {w:.2}s (fixed; {basis}). A job of N cycles ≈ {w:.1}s + N / {} \
                     (cycle-weighted STARK rate).",
                    fmt_rate(rate)
                );
            }
            None => println!("  Groth16 wrap not measured on this card."),
        }
        println!();
    }
}
