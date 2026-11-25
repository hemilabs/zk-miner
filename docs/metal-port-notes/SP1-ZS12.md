# SP1-ZS12: SP1 on Metal on small Macs: the 24 GB tier end to end, the 16 GB refusal, the feedback procedure (Wave 4)

PLAN row (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 W4): "**Small-Mac path:** the 24 GB tier
end to end and a clean refusal on 16 GB (never the `builder.rs:115` panic), validated on owner hardware
(M1/M2 at 16-24 GB, an M4 Pro), with the measured `recommendedMaxWorkingSetSize` per machine fed back
into the tier table." Dependencies: ZS3 (merged, `e38fa6d`) and V5 (merged in the fork).

Inputs: PLAN §2.1 (D2), E-W3b-4 (24 GB tier figures), E-W3b-5 (V5 → ZS12: cache-off cost above 40 GiB
not measured, carried), E-W4-3 (the refusal below 24 GB was PARTIAL: zk-miner did not decline at the
handshake; ZS3 has since merged), E-W4-5, `SP1-ZS3.md` (the rule, the 24 GB decision, owner steps 1-4),
`SP1-ZS2.md` (owner step 4 and the ZS3/ZS12 hand-off), `SP1-ZS6.md` (owner step 2).

Branch `sp1int/ZS12` from `sp1-metal-int` @ `e38fa6d`, worktree
`/Users/user/zkminer/zk-miner-wt-sp1-ZS12`. Logs `/Users/user/zkminer/scratch/sp1/W4/ZS12/logs`, runs
`…/runs`, tools `…/tools`.

## Result

- **The 24 GB tier runs end to end on this Mac with simulated figures**, through the real release
  worker (`zkminer-prove-sp1 --benchmark`: canary, warm-up, the whole suite with its Groth16 proof, the
  zkop-mix score) and the real Metal server (Z0's `bf7fa259a`). The figures were RAM 24 GiB, a 16 GiB
  budget and the miner's 21 GiB ceiling. Two runs: one with only the budget and RAM simulated (R0), and one with
  12 GiB of incompressible memory held by another process, so that only about 18.5 GiB was free at
  the start (R1). In both, every program verified, rc 0, no exit 137 and no leftover process. The
  server + Groth16 helper peaked at 18.78 / 18.54 GiB, under the 19.00 GiB table figure.
- **But the product does not run it by itself.** With the selector left to the worker, a 24 GB Mac
  is declined at the handshake ("this Mac can never have the 22.25 GiB free …"). The cause is ZS3's
  rule: a 3 GiB reserve on top of free + inactive. This Mac's macOS keeps 2.16-2.17 GiB wired, and the
  rule admits a 24 GB Mac only at 1.75 GiB or less. The runs above used the operator's
  `SP1_METAL_TIER_SETTINGS=2^27`. Changing the rule is the owner's D2 decision, still open since ZS3
  (options and the measured numbers below). ZS12 does not change it.
- **The 16 GB refusal is clean at every layer** (simulated):
  - the dispatcher's handshake;
  - `--benchmark`;
  - the new report;
  - `install.sh`.

  It never panics and never starts a server. The fork's server-side refusal at Setup was
  verified at the W4 gate (E-W4-3). zk-miner never gets that far: it declines first.
- **Feedback into the table.** These pieces are new:
  - `--sp1-metal-memory` reads a Mac.
  - `sp1_metal_macs.rs` holds one row per measured Mac, and its tests hold the sizing table to every
    row.
  - `scripts/mac/sp1-metal-sample.py` samples a benchmark there.

  This Mac's row is in. ZS12's measurements went into `Setting::peak_bytes`'s record. The owner
  hardware (M1/M2 at 16-24 GB, an M4 Pro, a 24 GB Mac) is not here: the procedure and the exact steps
  are below.

## The 24 GB tier on this Mac

Run with `scratch/sp1/W4/ZS12/tools/run24.sh` (the worker's `--sp1-metal-memory` first, with `auto`, then
`tools/bench.py`: `--benchmark` in its own process group, `phys_footprint` of every member via
`proc_pid_rusage` and `vm_stat` / `vm.swapusage` every 0.25 s), under `gpu-run --huge --budget 16G`,
memguard running. Environment of the worker in both runs: `SP1_METAL_MAX_WORKING_SET_BYTES=16G`,
`ZKMINER_SP1_METAL_HOST_RAM_BYTES=24G`, `ZKMINER_WORKER_MAX_FOOTPRINT_BYTES=22548578304` (21 GiB = 24 −
3, the dispatcher's figure), `SP1_METAL_TIER_SETTINGS=2^27`. Release worker built by `make -f
Makefile.mac mac-build-sp1-worker` from this branch (SDK from the fork's `1d1baac0b`, docs-only after
`bf7fa259a`). Other agents' builds ran on the Mac throughout (load 7-9 before the runs): these are not
quiet-machine benchmarks.

| | R0: budget and RAM simulated | R1: + 12 GiB held by another process |
|---|---|---|
| free + inactive at the start (worker's reading) | 24.00 GiB (capped at the simulated RAM; 30.1 real) | 18.70 GiB |
| report with `auto` (same environment) | — | handshake **declined** ("can never have the 22.25 GiB free … at most 21.83 GiB", 2.17 GiB wired); start **refused, transient** ("18.51 GiB usable, 22.25 GiB needed for the 2^27 settings"); exit 3 |
| server | `2^27 -> "24 GB (minimum target)"`, threshold 2^27, budget 16.00 GiB, pool cache cap 8.00 GiB | same |
| whole run | rc 0, 275.8 s, every program verified | rc 0, 279.1 s, every program verified |
| zkop-mix `stark_secs` (3 runs, median scored) | 25.02 / 25.82 / 23.74 s, median **25.02 s** (2.00 M c/s) | 24.05 / 23.73 / 23.72 s, median **23.73 s** (2.11 M c/s) |
| sha256-chain, chacha-mix | 97.33 s, 17.43 s | 98.68 s, 17.15 s |
| Groth16 (chacha-mix), wrap by difference | 26.54 s (server's Groth16 proof 43.97 s) | 30.53 s (47.68 s) |
| Groth16 helper heap | "4 GiB of memory is available … limiting its Go heap to 12 GiB" | same |
| server + helper peak (Groth16 phase) | **18.78 GiB** (server 4.94 + helper 13.84) | **18.54 GiB** (5.47 + 13.07) |
| whole group peak (worker + server + helper, sampled together) | 18.84 GiB | 18.57 GiB |
| server alone, compressed phase | 16.16 GiB sampled; `metal-mem` lifetime max 16.29 GiB; GPU-resident peak 14.46 GiB | 16.62 GiB; 16.76 GiB; 14.46 GiB |
| worker alone | 0.433 GiB for about 2 s at the canary (t = 7-9 s), 0.03-0.09 GiB otherwise | same |
| Mac: free + inactive low, compressor, swap | 11.73 GiB, 3.51 GiB, 0.20 GiB (unchanged) | **3.94 GiB**, **19.96 GiB**, 0.20 → **2.97 GiB** |
| the other process's resident memory | — | 12.08 GiB → 4.83 GiB at 60 s → 0.01 GiB from 120 s on (moved to the compressor and swap) |
| memguard | no action | no action |

What R1 shows and what it does not:
- macOS made room by compressing and swapping the other process's memory (2.8 GiB swapped). The proof
  did not slow down: the zkop-mix median was 23.73 s, and the slower R0 figure is load noise. Groth16
  was about 4 s slower.
- It is not a real 24 GB Mac. This Mac's 36 GB let the compressor keep most of the 12 GiB in RAM, and
  the wired memory is a 36 GB Mac's. Whether a real 24 GB Mac runs it without heavy swapping is owner
  step 2.

## The 16 GB refusal

| Layer | How (simulated) | Result |
|---|---|---|
| Dispatcher handshake (`WorkerHandle::spawn`, the real worker) | `ZKMINER_SP1_METAL_HOST_RAM_BYTES=16G` / `18G`, each with `SP1_METAL_TIER_SETTINGS` `auto`, `2^27`, `2^28` (6 cases) | All 6 **declined**: "Worker sp1 declined the handshake (ResourceExhausted): sp1 unavailable on this host: this Mac has 16.0 GiB of memory: SP1 on Metal needs a Mac with at least 24 GB (… owner decision D2)". No panic, no server start (the stand-in server records any start). |
| Same, 16 GB Mac's budget | `SP1_METAL_MAX_WORKING_SET_BYTES=11453251584` (10.67 GiB, the PLAN's figure for a 16 GB Mac, not measured), forced `2^27` | **declined**: "below the 14 GiB … [budget read from SP1_METAL_MAX_WORKING_SET_BYTES=11453251584]" |
| `--benchmark` | `HOST_RAM=16G` | exit 1, "worker declined: cannot prove on this host: this Mac has 16.0 GiB …", no server started; also through `scripts/mac/sp1-metal-sample.py` (`runs/sample-16gb.*`) |
| `--sp1-metal-memory` | `HOST_RAM=16G` | exit 3, "handshake: SP1 declined: … at least 24 GB", "server start now: refused (permanent)" |
| `install.sh` | ZS6's `test-macos-kit-sp1.sh` case 5b (sysctl shim, 16 GiB) | PASS: RISC Zero installed, SP1 not, an earlier SP1 install removed; 5c `--force` installs with a warning |
| Server (`builder.rs:115`) | W4 gate (E-W4-3): the server refuses cleanly at Setup below its 14 GiB floor | not re-run: zk-miner declines before any server start in every case above |

The 24 GB handshake (`a_24_gb_mac_follows_the_rule`): with `auto` it is declined ("can never have the
22.25 GiB free … at most 21.84 GiB", 2.16 GiB wired). A forced `2^27` is offered, and a forced `2^28`
is declined ("below the 24 GiB").

## Findings

1. **At the 24 GB tier the Groth16 helper's heap is at its floor whatever the Mac has free.** The fork's
   Metal prover answers the helper's memory query from the GPU budget (`host_memory::available` →
   `set_unified_memory_query`, `device_caches.rs`): 4.24-4.67 GiB at a 16 GiB budget in both runs, so
   `cpu_helper_heap_limit` gives the 12 GiB floor (`CPU_HELPER_MIN_HEAP_LIMIT`). The 19.00 GiB figure is
   therefore that floor's peak (18.54-18.84 measured, five runs now). It is not a figure that a 24 GB
   Mac with less free memory would lower. That settles the assumption ZS3 left open ("on a 24 GB Mac
   the helper may size it lower, so the figure may be high there"): it cannot go lower, short of W5
   (Metal Groth16).
2. **The 24 GB decline is the rule's, not the measurements'.** A 24 GB Mac at a 16 GiB budget needs
   19.00 + 0.25 + 3 = 22.25 GiB free + inactive. Its best case is RAM less wired. Measured here:
   macOS wired 2.16-2.17 GiB (ZS3: 2.07-2.31). A real 24 GB Mac's wired figure is owner hardware. The
   owner's options, from `SP1-ZS3.md`, with the ZS12 numbers:
   - (a) The reserve against RAM only (condition 2), not on top of free + inactive. Then 19.25 GiB
     free + inactive is needed at start. R1 started with 18.70 and completed, by swapping 2.8 GiB of
     another process.
   - (b) A smaller reserve for 24 GB. 1.75 GiB fits a Mac with up to 2.0 GiB wired and nothing
     active.
   - (c) A 32 GB minimum. Then the 24 GB tier's settings run only on a 32-48 GB Mac's lower budgets.
   - (d) W5: a Metal Groth16 that removes the 13-14 GiB CPU helper from the peak (the Groth16 phase
     is the peak at every row).
3. **The worker exceeds `WORKER_BYTES` (0.25 GiB) for about 2 s.** It reached 0.433 GiB at the
   benchmark's canary, while the server is small (t = 7-9 s), in both runs. The whole group's
   simultaneous peak (18.84 GiB) is still under the summed figure (19.25). The rule adds the two peaks,
   which do not coincide. Not changed: see hand-offs.
4. **The server's compressed-phase footprint at 16 GiB is higher with the whole suite than V8
   measured on zkop-mix.** `metal-mem` lifetime max 16.29 / 16.76 GiB against 15.23 GiB, and
   GPU-resident 14.46 GiB against 12.86. sha256-chain and ecdsa-verify drive it. It stays under 19.00,
   which the Groth16 phase sets. Recorded in `peak_bytes`'s table.
5. **The fork warns of an OOM kill that did not happen.** At the 24 GB tier it logs "only 4 GiB of
   memory is available, and the Groth16 CPU helper needs ~13 GiB however its heap is limited; it will
   likely be OOM-killed". The warning comes from the budget-based reading of finding 1, not from the
   host (R0 had 11.7 GiB free at its lowest). It is misleading in a 24 GB Mac's log. Hand-off to the
   fork.
6. **Pre-existing kit regression, fixed here.** ZS3's round-2 paragraph in `packaging/macos/README.md`
   (the SP1 budget alias) sat outside the `<!-- kit:sp1 -->` blocks, so the RISC Zero kit's README
   mentioned SP1. `test-macos-kit-sp1.sh` case 2 failed on `sp1-metal-int` @ `e38fa6d` (43/44). The
   paragraph is now inside a `kit:sp1` block: 44/44.

## What changed

| File | Change | Linux / Windows |
|---|---|---|
| `crates/zkminer-prover/src/sp1_metal_macs.rs` (**new**, std only) | `MeasuredMac` (label, `hw.model`, RAM, `recommendedMaxWorkingSetSize`, macOS wired, the best-case verdict, server + helper peaks per setting, source), `MEASURED_MACS` (this M5 Max), `best_case_reading`, `verdict`, `uncovered`, `lookup`, `row_literal`, `hundredths`. **6 tests:** every measured peak inside the table; every row's verdict the rule's; rows unique and plausible; this Mac's row; a row that moves a line is caught (19.50 at 16 GiB reported; 16 GiB + 1 B takes the 20.25 row; 1.75 GiB wired is the 24 GB line); the row literal. Shared with the worker by `#[path]`, like `sp1_metal_sizing.rs` | a pure module, compiled everywhere, called only on macOS |
| `crates/zkminer-prover/src/lib.rs` (**shared, additive**) | `pub mod sp1_metal_macs;` (one line, before `sp1_metal_sizing`, rustfmt's order) | — |
| `crates/zkminer-prover/src/sp1_metal_sizing.rs` (ZS3's) | Doc and test only. The 16 GiB row of `peak_bytes`'s table adds ZS12's measurements (compressed phase 16.29 / 16.76; Groth16 phase 18.78 / 18.54, helper heap 12 GiB). The doc replaces "whose helper sees less" with finding 1. `the_figures_are_the_measurements_rounded_up` lists them. **No figure changed.** | — |
| `crates/zkminer-prove-sp1/src/metal_report.rs` (**new**, macOS only) | `--sp1-metal-memory`. It prints model, chip, RAM, `recommendedMaxWorkingSetSize`, wired (zk-miner's workers' and macOS's), free + inactive, RISC Zero footprint, the kill switch's state, the reading in this environment (`describe`), the budget's origin, the handshake verdict (`static_refusal`) and the start decision (`decide`, pure, nothing recorded). Then it prints the Mac's `MEASURED_MACS` row and what differs from it, or the row to add. Exit 0 / 3 / 1. 4 tests | not compiled |
| `crates/zkminer-prove-sp1/src/main.rs` (ZS1/ZS2/ZS3's file) | `#[cfg(target_os = "macos")]` only: `mod metal_report;`, the `#[path] mod sp1_metal_macs;`, and in `main` after `metal_tier::prepare_environment()` the `--sp1-metal-memory` branch, which runs before the footprint guard, the orphan reaper and the server install | compiled out |
| `crates/zkminer-prove-sp1/src/metal_tier.rs` (ZS3's) | 5 functions `fn` → `pub(crate) fn` (`sysctl_u64`, `host_ram`, `working_set`, `budget_origin`, `operator_setting`), for the report; no other change | not compiled |
| `crates/zkminer-prover/tests/sp1_metal_small_mac.rs` (**new**, macOS only, `#[ignore]`) | The real worker with a stand-in server: 16/18 GB × three selectors and a 10.67 GiB budget declined at the handshake; a 24 GB Mac by the rule (auto declined above 1.9 GiB wired, forced 2^27 offered, forced 2^28 declined); `--benchmark` refusing (16 GB permanent, 24 GB short of memory transient) with no server start; the report's verdicts and exit codes, and the switch reported, not obeyed. 4 tests | `#![cfg(target_os = "macos")]` |
| `scripts/mac/sp1-metal-sample.py` (**new**, Python stdlib) | The sampler of the feedback procedure: `--benchmark` with `phys_footprint` of worker, server and helper, and the Mac's memory, every 0.25 s; `.log`, `.samples`, `.summary` | macOS only |
| `packaging/macos/README.md` (**kit doc, shared**) | The SP1 budget paragraph wrapped in `<!-- kit:sp1 -->` markers (finding 6). The SP1 "Macs." bullet: a 24 GB Mac may still be declined, and `--sp1-metal-memory` says why | macOS kit only |
| `docs/macos-beta.md` | New section "SP1 on small Macs (ZS12)" | — |

Not changed:
- `Cargo.toml` / `Cargo.lock`: no new crate. The Makefile's local-SP1 build swaps `Cargo.lock` during a
  build and restores it.
- `dispatcher.rs`, `memory.rs`.
- `.github/workflows`: the TEMPORARY CI skip lines are as they were.
- The fork.

There is no clippy allow attribute.

## Verified vs assumed

Verified on this Mac (M5 Max, 36 GB, macOS 27.2, `recommendedMaxWorkingSetSize` 30,150,672,384 B):
- the 24 GB tier's whole benchmark with its Groth16 proof, at simulated RAM and budget, with and without
  12 GiB of other memory held, all verified (table above);
- the Groth16 helper's heap at the 12 GiB floor at a 16 GiB budget, and why (finding 1, code read in
  the fork and the log line in both runs);
- the refusals and their messages at the handshake, at `--benchmark` and in the report, with no
  server start; `install.sh`'s 16 GB skip (ZS6's test);
- the report on this Mac: its row holds ("it still holds"), exit 0, `2^28` at start.

Assumed, or not measurable here:
- **Every other Mac.** In particular:
  - a 24 GB Mac's `recommendedMaxWorkingSetSize`. 16 GiB is the plan's figure, Apple's two thirds of
    RAM, never measured. Above 16 GiB the 2^27 figure becomes the 20.25 GiB row, and a 24 GB Mac then
    needs 23.50 GiB free, so it is declined under any wired figure;
  - its wired memory;
  - its free memory in use;
  - whether it swaps under R1's load.
- **R1 is a stand-in for memory pressure, not for a smaller Mac** (see the table).
- **Timings** are single runs on a loaded Mac. The zkop-mix medians (25.02 / 23.73 s) are not a
  benchmark claim. The W4 gate's quiet-ish 23.67 s and W3b's 23.55 s at the same tier stand.
- The binaries of R0/R1 were built at 21:07 from this branch. Later edits are docs, a test array,
  rustfmt of the new files and the order of two `mod` lines. The final release worker (21:39) ran the
  integration tests.

## Tests and gates (memguard running)

| Gate | Command (logs in `scratch/sp1/W4/ZS12/logs/`) | Result |
|---|---|---|
| Shared tables, unit | `cargo test -p zkminer-prover --lib sp1_metal` (`unit-macs.log`) | **24 pass** (17 sizing, 6 measured Macs, and `dispatcher::tests::gpu_env_sp1_metal_names_the_metal_server`, which the filter also matches) |
| Host lib suite | `cargo test -p zkminer-prover --lib` (`unit-prover-lib.log`; rerun after the last edit, `unit-prover-lib-final.log`) | **339 pass**, 0 fail, 1 ignored (333 before, + 6) |
| Worker, targeted | `gpu-run --light cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- metal_report sp1_metal_macs sp1_metal_sizing metal_tier metal_device` (`unit-worker-targeted.log`) | **49 pass**, 1 ignored |
| Worker, full unit suite | `gpu-run cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` (`unit-sp1-full.log`) | **143 pass**, 0 fail, 3 ignored (252 s; ZS3's 133 + this item's 10) |
| Release worker | `make -f Makefile.mac mac-build-sp1-worker` (`build-worker-{1,2}.log`) | rc 0; `sp1-check-link` minos 26.0; no warning in a zk-miner crate |
| Small Macs, real worker | `ZKMINER_SP1_WORKER=target/sp1/release/zkminer-prove-sp1 gpu-run --light cargo test -p zkminer-prover --test sp1_metal_small_mac -- --ignored` (`small-mac-final.log`) | **4/4 pass** |
| KS1 handshake, real worker | the same with `--test sp1_metal_kill_switch` (`ks1-real-worker.log`) | **pass** |
| Kit SP1 test | `gpu-run --light bash scripts/ci/test-macos-kit-sp1.sh <rc2 kit> <bf7fa259a server> <release worker>` (`kit-sp1.log` before the README fix, `kit-sp1-after.log`) | **43/44 before** (case 2, finding 6), **44/44 after** |
| 24 GB tier E2E | `gpu-run --huge --budget 16G -- tools/run24.sh r0-24gb-forced27 0 …` and `r1-24gb-hog12-forced27 12 …` (`runs/`) | both rc 0, all verified (table above) |
| Sampler | `scripts/mac/sp1-metal-sample.py` on a 16 GB refusal (`runs/sample-16gb.*`) | rc 1 as expected, summary written, nothing left running |
| clippy (macOS) | `cargo clippy -p zkminer-prove-sp1 -p zkminer-prover --all-targets --no-deps [-- -D warnings]` (`clippy-macos.log`, `clippy-macos-warn.log`) | **no finding in this item's files**. The findings are the base's, in the files ZS3 lists (`dispatcher.rs`, `memory.rs`, `discovery.rs`, `worker.rs`, `engine.rs`, `benchmark.rs`, `zkminer-netguard`, `main.rs:3348` `is_sp1_executor_runner_comm`, `confinement.rs`, `warmup.rs`, `tests/comprehensive_zkvm_test.rs`). `-D warnings` stops at the library's, so the warn-mode run is the one that covers the tests and the worker |
| rustfmt | `rustfmt --edition 2021 --check` on the new files and `sp1_metal_sizing.rs` | clean. `main.rs` keeps the base's 16 rustfmt diffs, none in this item's hunks, and `lib.rs` its base `worker` line. `cargo fmt` was not run on the crates, because it would rewrite about 20 unrelated base files (as in ZS3) |
| Linux type-check | `tools/xcheck.sh x86_64-unknown-linux-gnu`: `-p zkminer-prover --lib --tests`, `-p zkminer-prove-sp1 --bins --tests` (`xcheck-linux-*.log`) | **rc 0** both. Type-check only |
| Windows type-check | `x86_64-pc-windows-msvc -p zkminer-prover -p zkminer-prove-sp1 --lib --bins` (`xcheck-win.log`) | **rc 0** |

## Numbers

- This Mac: macOS wired 2.16-2.17 GiB at every reading of this item; free + inactive 30.1 GiB at the
  report; `recommendedMaxWorkingSetSize` 30,150,672,384 B. Lines (fresh worker): 2^28 25.00 GiB, 2^27
  23.50 GiB; at a 16 GiB budget 2^27 needs 22.25 GiB. A 24 GiB Mac's best case is 21.83-21.84 GiB at
  this wired figure.
- 24 GB tier (simulated, 16 GiB budget, forced 2^27): server + helper 18.78 / 18.54 GiB, group 18.84 /
  18.57 GiB, server compressed phase 16.29 / 16.76 GiB lifetime max, GPU-resident 14.46 GiB, helper
  13.07-13.84 GiB at a 12 GiB Go heap. zkop-mix `stark_secs` medians 25.02 / 23.73 s (loaded Mac).
  Groth16 wrap by difference 26.54 / 30.53 s. Whole `--benchmark` 275.8 / 279.1 s.
- R1's pressure: free + inactive low 3.94 GiB, compressor 19.96 GiB, swap +2.77 GiB.

## The feedback procedure (`recommendedMaxWorkingSetSize` and the tier table)

Per Mac (owner hardware), with this branch's kit or a `make -f Makefile.mac mac-build-sp1` build:

1. **Read the Mac.** Quit other apps, wait a minute after login, and run it three times:
   `~/.zkminer/provers/zkminer-prove-sp1 --sp1-metal-memory 2>&1 | tee sp1-memory-$(sysctl -n hw.model).txt`.
   It needs no `ZKMINER_SP1_METAL` and starts nothing. It prints the figures, the handshake's verdict
   and either "this Mac is the row …: it still holds / update it: …" or "not in MEASURED_MACS … the row
   to add" with a Rust literal.
2. **Record the row.** Paste the literal into `MEASURED_MACS`
   (`crates/zkminer-prover/src/sp1_metal_macs.rs`). Take the **largest** `system_wired` of the three
   runs, and put the date in `source`.
3. **Measure the peaks** where the Mac can prove: advertised, or a 24 GB Mac with the operator's
   `2^27`.

   ```
   python3 -I scripts/mac/sp1-metal-sample.py ~/.zkminer/provers/zkminer-prove-sp1 out/<model> \
     ZKMINER_WORKER_MAX_FOOTPRINT_BYTES=$(( $(sysctl -n hw.memsize) - 3221225472 )) [SP1_METAL_TIER_SETTINGS=2^27]
   ```

   Then take `peaks_gib.sh` from `out/<model>.summary` (rounded up to a hundredth) as
   `server_helper_peak_2p27: Some(hundredths(<n>))`, and likewise with `SP1_METAL_TIER_SETTINGS=2^28`
   where the budget is 24 GiB or more. Keep the `.log`: its "Metal tier settings:" line, the
   helper's "limiting its Go heap" line and the `stark_secs` rows.
4. **Run the table's tests:** `cargo test -p zkminer-prover --lib sp1_metal`.
   - `every_measured_peak_is_inside_the_table` fails when a peak is above its budget row's figure.
     Then raise `Setting::peak_bytes` for that row to the measurement rounded up to a quarter GiB,
     list it in `the_figures_are_the_measurements_rounded_up`, and rerun the worker and sizing tests:
     the lines move.
   - A 24 GB Mac whose budget is not exactly 16 GiB lands on the 28.08 GiB row (20.25 GiB). Keep the
     row as measured and record it here. Moving `WORKING_SET_24GB_TIER_MAX_BYTES` needs a measured
     peak at that budget.
   - `every_measured_mac_gets_the_verdict_recorded_there` fails only when a row was edited by hand, or
     when the rule changed: then re-read the Mac.
5. **The fork's tier table** (`sp1-gpu` `metal_tier.rs`) is keyed by the budget too. zk-miner always
   passes the selector, so the fork needs a new row only for a new measured budget (PAR8). Record the
   per-Mac figures in the fork's `BASELINES-SP1.md` next to this note.

## Owner steps (owner hardware)

1. **The 24 GB decision (D2), now with ZS12's numbers** (finding 2): (a), (b), (c) or (d). The constant
   is `RESERVE_BYTES` in `HostMemory::need` (ZS3).
2. **A 24 GB Mac (M4 or M5 base, or a 24 GB M2 if one is at hand).**
   - The feedback procedure, steps 1-4. Its row records the decline (`best_case: None`) unless it has
     at most 1.75 GiB wired.
   - Then step 3 with `SP1_METAL_TIER_SETTINGS=2^27`: the real 24 GB tier.
   - Record `stark_secs`, the swap growth (`peaks_gib.swap` against the start) and the free + inactive
     low.
   - Confirm no exit 137 under the 21 GiB ceiling (ZS2 owner step 4).
   - `install.sh` installs SP1 there and `tools/macos-smoke.sh --sp1` passes (ZS6 owner step 2): with
     the current rule the smoke's SP1 step reports the worker declining. That is the expected answer
     until (1) is decided.
3. **A 16 GB Mac (M1 or M2):** step 1 only. It must say "handshake: SP1 declined: this Mac has 16.0 GiB
   … at least 24 GB", exit 3. `zkminer-prove-sp1 --benchmark` must exit 1 with the same message and no
   `sp1-gpu-server-metal` process (`pgrep -l sp1-gpu-server-metal` empty). `install.sh` says it skips
   SP1. Record its `recommendedMaxWorkingSetSize` (the plan's 10.67 GiB is unmeasured) in a row with
   `best_case: None`.
4. **An M4 Pro (24 or 48 GB) and any 32 GB Mac:** steps 1-4. On 48 GB, both settings: the 2^28 peak
   above 28.08 GiB is still assumed (ZS3 owner step 3).
5. **An 18 GB Mac (M3 Pro), if one is at hand:** as step 3 (declined by D2).
6. A pull request with the rows and any figure moved. Every row comes from a reading on its Mac.

## Hand-offs

- **ZS3 / owner (D2).** Finding 2. When the decision changes `RESERVE_BYTES` or `need`, the
  24 GB-specific lines are pinned in these places, which must move with it:
  - `sp1_metal_macs.rs`'s `a_row_that_moves_a_line_is_caught`;
  - `metal_report.rs`'s `the_row_read_is_the_rules_verdict`;
  - `sp1_metal_small_mac.rs`'s `a_24_gb_mac_follows_the_rule` (the "22.25 GiB" text and the 1.9 / 1.6
    GiB wired bands).
- **ZS3 / ZS3d (`WORKER_BYTES`).** Finding 3: the worker's 0.43 GiB at the benchmark's canary. The rule
  is safe because it sums non-coincident peaks. If ZS3d's runtime check compares the worker's own
  footprint with `WORKER_BYTES`, it will see 0.43 there.
- **ZS11 / ZS4 (dispatcher, from ZS2's ZS3/ZS12 hand-off).** The claim-time SP1 floor
  `unmeasured_peak_for("sp1")` is the Linux 18 GiB. The Metal 24 GB tier's measured group peak is
  18.84 GiB, and the table's 19.25 GiB (`HostMemory::group_peak(Pow27, 0)` at a 16 GiB budget). Not
  changed here: with the current rule the worker declines a 24 GB Mac first, and the floor is the
  dispatcher's.
- **Fork (V6 / B5).** Finding 5: the "will likely be OOM-killed" warning at the 24 GB tier comes from the
  budget-based memory query, not from host memory.
- **ZS10 (RC).** Owner steps 2-4 are ZS10's hardware rows too. The RC check should run
  `--sp1-metal-memory` on each test Mac and attach the output.
- **Merge.** Shared files, all additive:
  - `crates/zkminer-prover/src/lib.rs`: one `pub mod` line;
  - `main.rs`: two `mod` items and one `main` branch, all `cfg(target_os = "macos")`;
  - `metal_tier.rs`: five visibility changes;
  - `sp1_metal_sizing.rs`: doc and test arrays only (ZS3d may also edit this file: keep both sides);
  - `packaging/macos/README.md`: two markers and one bullet;
  - `docs/macos-beta.md`: one section.

  No dispatcher, `Cargo.toml` or `Cargo.lock` change.
- **Disk.** The target dir `/Users/user/zkminer/zk-miner-wt-sp1-ZS12/target` (about 12 GB: debug 8.0,
  sp1 2.7, sp1-native-bins 1.4) is deleted at merge. The Linux and Windows check dirs were deleted
  after the checks. Scratch: `scratch/sp1/W4/ZS12/home/.sp1/bin` holds an 86 MB server copy, and
  `circuits` is a symlink to `~/.sp1/circuits`.
