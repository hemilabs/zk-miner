# SP1-ZS4: SP1 on Metal, dispatcher and benchmark paths (Wave 4)

PLAN row (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 W4): "Z14 dispatcher and benchmark Metal
paths for SP1 (`dispatcher.rs:642,1265,1732,8152,8527,8860,9625,10079`; `benchmark.rs:1718-1770,2180`);
no simulated fallback on failure (the risc0 W10-BENCH lesson); QoS raise, Low Power / thermal logging.
Benchmarks only with Metal compress (R2)." Deps ZS1, ZS3 (merged `e38fa6d`), V4. Hand-offs taken: SEC1 → ZS8
→ "ZS4/ZS3, whichever adds the SP1 Metal environment to `gpu_env`" (the final-wrap queue directory); V8 →
ZS4 (the benchmark through the real worker, not the fork's test alone).

Branch `sp1int/ZS4` from `sp1-metal-int` @ `e38fa6d`; fix round 1 merged `sp1-metal-int` @ `1c8be2b`
(ZS12, the W4 gate report) first (merge `7c39bbd`; conflicts only in the `mod` list of the worker's
`main.rs` and in `docs/macos-beta.md`, both sides kept). Worktree `/Users/user/zkminer/zk-miner-wt-sp1-ZS4`.
Logs and scripts: `/Users/user/zkminer/scratch/sp1/W4/ZS4/` (`runs/`, `tools/`).

## Z14, site by site

The cited lines are the beta base `4d61d56`'s (the later sites are +20 on this branch). Each was written
for the RISC Zero Metal worker, and an SP1 worker on the Apple GPU has the same `metal` tag, so each now says
which worker it serves. The rule is one predicate, `dispatcher::is_risc0_metal(backend, gpu_tag)`: every
`metal` slot except an SP1 one (the test pools' `mock` worker keeps standing in for RISC Zero, so every
existing test and every non-SP1 path is unchanged).

| Site (base) | What it is | For SP1 on Metal |
|---|---|---|
| `dispatcher.rs:642` `recycle_after_proofs_for` | Metal count recycle, 200 proofs (M9) | **Shared, unchanged**, now with the SP1 evidence in its doc: the SP1 server's footprint is flat between proofs (14.49 GiB, W3b gate), a recycle restarts the server (3.9-4.7 s plus warm-up), ZS2's guard caps the group and the worker exits 75 after a confirmed device failure. Test: SP1 and RISC Zero Metal slots get the same count |
| `:1265` `note_used` | M9's fresh footprint reading of the worker pid at a proof's end | **RISC Zero only.** The SP1 worker is 55 MiB and proves in its server child; ZS2 guards that group |
| `:1732` `gpu_vram_bytes` "metal" | `hw.memsize - 8 GiB` as the slot's figure | Shared, unchanged: the SP1 worker ignores `ZKMINER_CUDA_VRAM_BYTES` on a Mac (ZS3 sizes from available memory); the figure feeds routing and the device row (below) |
| `:8152` `risc0_slots` claim limit | W7-M10 owner tier on the claim side | Already RISC Zero only (`keys_for_prefix(risc0)`); no change |
| `:8527` `metal_figures` | Entry to every owner-tier step: the job's tier, the idle-gap respawn, the benchmark's idle tier, the per-tier job counts | **RISC Zero only** (`None` for SP1). Before, `ZKMINER_OWNER_ACTIVE=auto` could respawn an SP1 worker at a smaller `ZKMINER_CUDA_VRAM_BYTES` it never reads, restarting its server for nothing |
| `:8860` `benchmark_timeout_for` | M6's scaled Metal deadline | Already RISC Zero only; SP1 keeps the configured per-step bound (1800 s), now documented: SP1's slowest step here is sha256-chain (91.99 s at this item's run), the first also pays the server start (≈30 s cold, V8). Test added |
| `:9625` pre-proof growth net | M9 recycle when the idle footprint outgrows its baseline | **RISC Zero only** (same reason as `:1265`) |
| `:10079` `after_metal_proof` | W7-M10 early respawn after the last proof, plus the growth check | Kept for SP1 (the count recycle's respawn then happens in the idle gap, not in the next job); the growth-check half is RISC Zero only (`respawn_early_in_background`) |
| `benchmark.rs:1718-1770` advice | W10-BENCH's per-worker advice | **SP1's own** (`benchmark_failure_advice_for`, `SP1_METAL_BENCHMARK_ADVICE`, `SP1_METAL_START_ADVICE`): `tools/macos-smoke.sh --sp1`, and the quarantine check on `~/.zkminer/provers/zkminer-prove-sp1` and `~/.sp1/bin/sp1-gpu-server-metal`. `benchmark_failure_advice(gpu_tag)` keeps its signature |
| `benchmark.rs:2180` device row | po2 / Memory of a GPU row | An SP1 Metal row's Memory is the SP1 server group's figure from ZS3's table for the largest setting the Mac's figure admits idle (`sp1_metal_row_memory`: 2^28 from 24 GiB, else 2^27): 21.75 GiB here (shown "21.8 GB"), 19.0 GiB on a 24 GB Mac. Before: the risc0 segment estimate. po2 keeps the discrete-card rule, as SP1 on CUDA. It is not the setting the run used (the worker picks it at its server's start and no protocol field reports it), so `zkminer benchmark` prints `benchmark::SP1_METAL_MEMORY_NOTE` under its device table whenever an SP1 Metal row is shown (fix round 1). Display only: calibration is RISC Zero's |

## The other parts of the row

| Part | Where | Change |
|---|---|---|
| No simulated fallback | host: unchanged W10-BENCH code (it is per slot, so it covers `sp1:metal:0`); worker `--benchmark` | Verified end to end below. In the SP1 worker's own `--benchmark` **on a Mac**, a failed warm-up now fails the run (it was discarded, failure included) and a failed run prints `BENCHMARK FAILED: <names> did not prove and verify` (exit 1). Off a Mac the warm-up is still discarded and no new line is printed (`ZS4_BENCH_RULES`, fix round 1) |
| R2: only Metal compress scores | worker, `hybrid_benchmark_refusal` | With `SP1_METAL_HYBRID=1|true` (the fork's rule for its CPU-compress bring-up hybrid) the IPC `Benchmark` answers an `Error` naming the variable before that arm builds a prover, and `--benchmark` exits 1 (`BENCHMARK REFUSED`) before it starts any server. Under the miner the worker's background prewarm (after the handshake and after the warm-up) has usually started the hybrid server for jobs already (seen in `runs/hybrid.err`), so "before any server starts" holds for the by-hand `--benchmark` only; the refusal does not use that server and nothing is saved. The worker also warns at start (jobs still prove). Never off a Mac |
| QoS raise | worker, new `metal_start.rs` (`cfg(target_os = "macos")`), called first in `main` | Clears the Darwin background policy (`setpriority(PRIO_DARWIN_PROCESS, 0, 0)`) and runs the main thread at user-initiated, before any thread or server exists; logs what it found (a `taskpolicy -c` clamp cannot be lifted: warned). `ZKMINER_WORKER_QOS=0` turns it off (the RISC Zero worker's knob). Why the policy is the lever: probed, a child of a `taskpolicy -b` process inherits it (`getpriority(PRIO_DARWIN_PROCESS)` 1), a child started after the parent clears it reads 0, and `setpriority` on another pid has no effect, so it must be cleared in the worker before it spawns `sp1-gpu-server-metal` (`scratch/.../bgprobe*.py`). No rayon pool is set: the worker does no proving CPU work (no new dependency either) |
| Low Power / thermal | `metal_start::power_state` (NSProcessInfo `isLowPowerModeEnabled`, `thermalState`; IOKit power source; raw C API, no crate) | Logged at worker start and at each benchmark (`warn` when reduced), printed by `--benchmark`, and **carried by every SP1 benchmark row** (`BenchmarkEntry::power_state`, read before the STARK and merged with a reading after it, as the RISC Zero worker's W7-M11 rows), so the host's existing marks (`entry_power_reduced`, the redo advice) apply to SP1 rows. `ZKMINER_POWER_STATE_IN_BENCH=0` honoured. `None` off a Mac (Linux/Windows rows unchanged) |
| Test aids | worker, **a Mac only** | `ZKMINER_TEST_FORCE_FAIL` (W10-BENCH's knob: `warmup` fails the IPC `Warmup` and the warm-up proof; a program name fails that step before the GPU; never read on `Prove`/`Execute`, a structural test checks it) and `BENCH_ONLY=<program>` for `--benchmark` (exit 2 on an unknown name). Off a Mac neither is read (`force_fail_knob` and `bench_only` return `None`), so the Linux CUDA warm-up and benchmark paths are as before (fix round 1) |
| Queue dir (SEC1/ZS8 hand-off) | `dispatcher.rs` `gpu_env` Metal SP1 block; `prepare_private_queue_dir` / `with_private_queue_dir` / `make_private_dir` / `macos_acl`, called from `WorkerHandle`'s one spawn path (`worker.rs`, macOS only) | `SP1_GROTH16_QUEUE_DIR=~/.zkminer/locks` for the Metal worker (operator's inherited value wins). At each SP1 spawn on a Mac the directory is created 0700 (parents too), an existing one with group/other access tightened to 0700, and a symlink, non-directory or other user's directory refused. Fix round 1: an extended ACL on it (`chmod +a`) is removed (libSystem's `acl_get_link_np` / `acl_set_link_np` through a local `extern "C"` block, no crate) and checked gone; the variable is rewritten to the directory's real path (parents' symbolic links resolved), and every directory above that real path must be owned by this user or root and not group/other-writable unless sticky. Any failure drops the variable with a warning (the server's `/private/tmp` default, as before). Not checked: ACLs on the parents (only their owner and mode). Done at spawn, not in `gpu_env`, so `gpu_env` stays a pure function its tests can call |

Docs: `docs/macos-beta.md` (the shared-Mac section now describes the fix; new "SP1 on Metal: the
benchmark (ZS4)"; debug variables `BENCH_ONLY`, `SP1_METAL_HYBRID`, the SP1 reading of
`ZKMINER_TEST_FORCE_FAIL`), `packaging/macos/README.md` (two sentences in the existing `kit:sp1`
troubleshooting paragraph; no marker added).

## Tests and gates (M5 Max 36 GB, macOS 27.2, 2026-11-24; memguard running; logs in `runs/`)

| Gate | Command | Result |
|---|---|---|
| prover, all tests | `ZKVM_ALLOW_SKIP=1 cargo test --locked -p zkminer-prover --features testing --tests` (`unit-prover-all.log`) | **all pass**: lib 338 (+5), `worker_lifecycle` 45/3 ignored (the owner-tier and recycle tests, with `mock` as RISC Zero, unchanged), `benchmark_failure`, `benchmark_partial`, `benchmark_declined_sibling`, new `benchmark_sp1_metal` 1/1, the rest as base |
| new unit tests (prover) | in the run above | `an_sp1_metal_slot_takes_no_risc0_metal_path` (no figures, no tier, no respawn, no env change, no fresh footprint; same recycle count and benchmark bound), `gpu_env_gives_sp1_metal_the_miners_queue_dir`, `the_sp1_queue_dir_is_made_private` (temp dirs: fresh 0700 with parent, 0755 tightened, symlink refused and target untouched, file refused, other backends untouched), `an_sp1_metal_failure_gets_sp1_advice`, `an_sp1_metal_row_shows_the_sp1_figure` |
| new integration test | `--test benchmark_sp1_metal` (mock SP1 worker on `sp1:metal:0`, suite without zkop-mix) | pass, all three entry points: failed, not simulated, SP1 advice, refused by the cache. Fix round 1: the test sets the pool's SP1 host-memory figure to 64 MiB (new testing hook `WorkerPool::test_set_expected_host_peak`), so the host's free memory no longer refuses the slot first; the host-memory branch is gone and the zkop-mix and kept-rows assertions always run |
| worker, targeted | `make -f Makefile.mac mac-test-sp1 SP1_TEST_ARGS="zs4_bench_tests metal_start::"` (`unit-sp1-targeted.log`) | **8/8**: power state readable on this Mac, description, knob off, the calling thread runs user-initiated; hybrid rule, force-fail names, `BENCH_ONLY` names, test aid absent from `Prove`/`Execute` and the hybrid refusal ahead of `get_prover!` |
| worker, full suite | `gpu-run -- make -f Makefile.mac mac-test-sp1` (`unit-sp1-full.log`; release, `--test-threads=1`, plus the SP1 build-script and circuit-installer tests) | script tests all PASS; unit **140 pass, 1 fail, 3 ignored**. The fail is ZS3's `metal_tier::tests::a_risc0_worker_group_is_counted` ("counted 2015688 bytes"), **base, release only**: it fails 2/2 alone in the release build and passes in a debug build (`unit-sp1-debug-one.log`; ZS3 ran its suite in debug). Its stand-in's `vec![1u8; 768 << 20]` is read only at its last byte, so the optimiser need not touch the memory (hand-off below) |
| kit | `gpu-run --light -- scripts/ci/test-macos-kit-sp1.sh <rc2 kit> <server bf7fa259a> <this branch's release worker>` (`kit-test.log`) | First round: **43 pass, 1 fail**, the fail base: case 2 ("the README of the RISC Zero kit mentions SP1"), caused by ZS3's round-2 paragraph in `packaging/macos/README.md` at lines 61-63 of `e38fa6d` (the `SP1_METAL_MAX_WORKING_SET_BYTES` sentences outside any `kit:sp1` block; the first note said 42-44, which was wrong). ZS12 put them in a `kit:sp1` block; after the merge, fix round 1: **44 pass, 0 fail** (`r1/kit-test.log`). This item's README lines are inside the existing `kit:sp1` block |
| clippy | `cargo clippy -p zkminer-prover --features testing --all-targets --no-deps -- -D warnings`; worker via `tools/clippy.mk` (Makefile.mac's SP1 env, `--bins --tests`) | **no finding in this item's hunks or files**; the remaining ones are the base's (dispatcher type complexity, memory.rs, discovery.rs, worker.rs `&PathBuf`, the worker's `is_sp1_executor_runner_comm`, `confinement::prepare`, `warmup.rs`). No `allow` added |
| rustfmt | new files `rustfmt`; the edited files formatted by hunk (`tools/apply_fmt_hunks.py`, `fmt/`) | The first round missed five hunks in the worker's `main.rs` (the `BENCH_ONLY` chain, the warm-up-only condition, the program filter, the `Warmup` arm's closure body, a test array): fixed in round 1. Now `rustfmt --edition 2021 --check` reports exactly the base's count on every touched file (main.rs 16 = 16, dispatcher.rs 16 = 16, benchmark.rs 2 = 2, the CLI's benchmark.rs 0, the new files 0), and no remaining diff is in a ZS4 line (`git blame`). Base drift left alone (as ZS1/ZS3) |
| Linux type-check | `tools/xcheck.sh x86_64-unknown-linux-gnu`: `-p zkminer-prover --lib --tests`, `-p zkminer-prove-sp1 --bins --tests` | **rc 0** both; 22 warnings, the gate's set exactly (one new `at` dead-field warning from a test was removed by making that test block macOS-only). Round 1 (`tools/xcheck-r1.sh`, `r1/xcheck-linux-*.log`): rc 0 both, warning sets identical to the reviewer's round-1 logs. Type-check only: that Linux *behaviour* is unchanged rests on the code (`ZS4_BENCH_RULES` is `false` off a Mac, so every new branch is dead there) and the structural test `the_zs4_rules_are_a_macs_only`, not on a Linux run (owner hardware) |
| Windows type-check | `x86_64-pc-windows-msvc -p zkminer-prover --lib` (the gate's command); also with `-p zkminer-prove-sp1 --bins` | **rc 0**; warning list identical to the W4 gate's. Round 1: `-p zkminer-prover --lib` rc 0 |
| CI skip lines | `.github/workflows` | untouched |

### Real runs (release worker of this branch, server at `bf7fa259a` from the shared target, debug CLI of this branch, scratch HOME, `gpu-run --huge --no-budget`, SP1 on Metal switched on for the run)

| Run | Result |
|---|---|
| `zkminer benchmark --json` (`real-json.*`; load 7.8 → 5.5) | **rc 0.** zkop-mix(3202) `stark_secs` 23.61 / 23.68 / 23.77 s, median **23.68 s = 2.111 M c/s, 2.11 MzkOP/s** (W4 gate 23.67 s, V8 23.62 s): unchanged. Suite STARK: sha256-chain 91.99, ecdsa-verify 9.01, bigint-mul 7.75, memory-merkle 7.28, chacha-mix 16.08 s. Server setting 2^27 at the gpu-run SP1 ceiling (22.00 GiB), as at the gate. Power state nominal (no row marked). `~/.zkminer/locks` created `drwx------` |
| `ZKMINER_TEST_FORCE_FAIL=warmup zkminer benchmark --calibrate` | **rc 1**, no table, `BENCHMARK FAILED: nothing was measured or saved.`, the worker's forced-failure line, the `macos-smoke.sh --sp1` advice; no `benchmarks.json` |
| `ZKMINER_TEST_FORCE_FAIL=zkop-mix zkminer benchmark --calibrate` | **rc 1**, the 5 real rows shown under `BENCHMARK FAILED: the results above are incomplete; nothing was saved or used for pricing.`, "no result for program: zkop-mix", SP1 advice, no `benchmarks.json`, `0.00 MzkOP/s` |
| `SP1_METAL_HYBRID=1 zkminer benchmark` | **rc 1**, `BENCHMARK FAILED`, the refusal names `SP1_METAL_HYBRID=1` and the CPU compress; SP1 advice |

### QoS A/B (`tools/qos_ab.sh`, `qos-*.tsv`): the worker's `--benchmark BENCH_ONLY=memory-merkle`, A = `ZKMINER_WORKER_QOS=0`, B = default, interleaved A B, load 3-6.6 (other sessions)

| Launch | Arm | first key setup (server start + Setup) | warm-up STARK (fibonacci) | memory-merkle STARK | wall |
|---|---|---|---|---|---|
| `taskpolicy -b`, 4 pairs | A (off) | 9.60-9.66 s | 2.17-2.28 s | 9.61-9.90 s | 22.8-23.0 s |
| | B (on) | **3.94-4.51 s** | **1.66-1.68 s** | 7.25 / 12.50 / 12.65 / 13.00 s | 13.5-19.8 s |
| normal, 3 pairs | A | 4.37-4.67 s | 1.79-1.84 s | 7.54 / 12.63 / 12.98 s | 14.6-19.8 s |
| | B | 4.01-4.36 s | 1.66-1.80 s | 7.60 / 12.80 / 7.78 s | 14.0-19.1 s |

- Measured: under a background launch the change gives back the server's start and its first proof
  (key setup −5.1 to −5.7 s, warm-up STARK −0.5 s, 4/4 pairs); under a normal launch no regression
  (every B within or below the A range).
- **Not established:** the memory-merkle STARK itself. It is bimodal (about 7.3-7.8 s or 12.5-13.0 s)
  in every arm except background-A (9.6-9.9 s), independent of the arm, so 4 pairs cannot show the
  effect. The cause of the bimodality is not known (not this change: normal-A shows it too). A quiet-
  machine rerun with more pairs, or a zkop-mix A/B, is needed before claiming a STARK figure.

## Fix round 1 (2026-11-24)

Review findings and what was done (logs in `scratch/sp1/W4/ZS4/r1/`):

| Finding | Fix |
|---|---|
| Major: worker changes not gated to macOS (warm-up failure, `BENCHMARK FAILED` line, `BENCH_ONLY`, `ZKMINER_TEST_FORCE_FAIL` in the `Warmup` arm and `benchmark_program`) | `const ZS4_BENCH_RULES: bool = cfg!(target_os = "macos")` in the worker's `main.rs`. Off a Mac: `bench_only()` and `force_fail_knob()` return `None` (so the `Warmup` arm and `benchmark_program` run exactly as before), `run_benchmarks_by_hand` discards the warm-up's result as before (the two warm-up-failure branches are `ZS4_BENCH_RULES && ...`) and prints no `BENCHMARK FAILED` line; the exit codes are the base's. The hybrid refusal and the power state were already macOS-only. New unit test `zs4_bench_tests::the_zs4_rules_are_a_macs_only` (the constant, and that each reader and both branches are behind it). On this Mac: `BENCH_ONLY=bogus` rc 2, `ZKMINER_TEST_FORCE_FAIL=warmup --benchmark` rc 1 with `BENCHMARK FAILED: warm-up fibonacci did not prove and verify`, no server left (`r1/bin-runs/`) |
| Minor: five ZS4 hunks in `main.rs` not rustfmt-clean | Formatted (see the rustfmt row) |
| Minor: the SP1 row's Memory can come from another setting than its throughput | Kept the figure (the largest setting the Mac admits), documented it as that in code, `docs/macos-beta.md` and here, and `zkminer benchmark` prints `SP1_METAL_MEMORY_NOTE` under the device table when an SP1 Metal row is shown (`benchmark::is_sp1_metal_row`). Reporting the setting that ran needs a protocol field (`BenchmarkEntry` has none, and each backend constructs it): hand-off below |
| Minor: README lines cited wrong | Corrected to 61-63 of `e38fa6d` (kit row and hand-offs); ZS12 has since fixed that defect |
| Minor: the queue-dir check ignores ACLs and symlinked parents | ACL removed and checked; real path used; the real path's parents checked for owner and mode (see the Queue dir row). Unit test `the_sp1_queue_dir_is_made_private` adds: a `chmod +a 'everyone allow list,add_file,search,delete_child'` 0700 dir (ACL removed, `ls -le` shows no entry), a symlinked parent (accepted, the variable names the real path), a 0777 parent (refused), the same parent sticky (accepted), a symlink into the 0777 parent (refused), `/usr/share` (root-owned, refused) |
| Minor: "refuses before any server starts" is false in the miner path | Corrected in code comments, `docs/macos-beta.md` and here (the R2 row). Behaviour kept: skipping the prewarm under the hybrid would change the job path of a bring-up mode for a benchmark-only gain |
| Minor: the integration test passes without its intended path on a busy Mac | Deterministic now (the integration-test row) |
| Minor: 34.64 GiB host peak unexplained | Explained below and handed off (base code: ZS2's group footprint plus the dispatcher's 16 GiB Groth16 helper stand-in) |
| Minor: QoS / power lines repeated per worker spawn; prewarm panic in the log | Not changed in round 1 (noise, no harm): each SP1 worker process logs its QoS and power state once at start, and the host forwards worker stderr, so every spawn repeats the block; which spawns the three PIDs of the real run were was not investigated. A quieter form (log at `debug` when nothing was changed and the state is nominal) is an option for ZS10's release polish. The `sp1-server-prewarm` panic ("Connection refused") is base (also in ZS3/ZS9 logs): hand-off below |

Gates rerun in round 1 (all on this Mac, memguard running): prover all tests (`r1/unit-prover-all.log`:
lib 344 pass / 1 ignored, `benchmark_sp1_metal` 1/1 on the short-suite path, `worker_lifecycle` 45/3
ignored, every other test binary as before); worker targeted 9/9 (`r1/unit-sp1-targeted2.log`); worker
full suite under `gpu-run` (`r1/unit-sp1-full.log`): **151 pass, 1 fail, 3 ignored**, the fail ZS3's
release-only `metal_tier::tests::a_risc0_worker_group_is_counted` as before; clippy prover
(`r1/clippy-prover.log`) and worker (`r1/clippy-sp1.log`): every finding on a base line (`git blame`),
none in this item's lines, no `allow` added; `cargo check -p zkminer-cli` rc 0, no warning in the edited
file; Linux and Windows type-checks rc 0; kit 44/44. The real `zkminer benchmark` runs above were not
repeated: on a Mac nothing in the benchmark path changed in round 1 except the CLI's added note line.

### The 34.64 GiB SP1 host peak in `benchmarks.json`

`runs/real-json.out` stores `host_peak_bytes` = `host_peaks.sp1` = 37196191960 B (34.64 GiB) on this
36 GB Mac. It is not one measurement: `WorkerPool::host_peak_for_slot` takes the worker group's
lifetime-max footprint (20016322776 B = 18.64 GiB, consistent with the server's 18.21 GiB `metal-mem`
maximum in `runs/real-json.err`, at `SP1_METAL_TIER_SETTINGS=2^27`) and, because SP1's Groth16 helper
ran and exited, adds `memory::SP1_GROTH16_HELPER_PEAK_BYTES` (16 GiB, a CUDA-era stand-in). ZS3's table
already counts the helper inside the 2^27 group figure (18-19 GiB, `sp1_metal_sizing.rs`), so on a Mac the
helper is counted twice. `budget_from_measurement` (factor 2, capped at `max_admissible_budget`) hides
it on 36 GB and 48 GB Macs (24 and 33 GiB either way), but on a 64 GB or larger Mac it raises the SP1
reservation (about 45 GiB instead of about 37 GiB). Base code (ZS2 and the old stand-in); the figure is
stored by this item's benchmark path. Hand-off below.

## Verified vs assumed

- **Verified here:** every row above. The SP1 Metal slot's exemption from the owner tier and the growth
  net, and the shared count/deadline, by unit tests on the real pool code. The queue directory's mode
  rules on temp dirs and in the real runs. The power-state reading on this Mac (nominal).
- **Assumed / not run:** a reduced power state on an SP1 row (needs Low Power Mode or a battery: `pmset`
  needs sudo, the Mac Studio has no battery; the host-side marking is W7-M11's, already tested, and the
  worker's merge is the RISC Zero worker's code); the queue's cross-user cases (ZS8's owner steps 1.3 and
  4 on a second account); other Macs; Linux/Windows beyond type-checks.

## Numbers

All measured above; nothing estimated. zkop-mix median 23.68 s (2.111 M c/s); background-launch key setup
9.60-9.66 → 3.94-4.51 s; the SP1 device row shows 21.75 GiB (ZS3's 2^28 figure) on this Mac while the
run used 2^27 (group lifetime max 18.64 GiB; stored host peak 34.64 GiB with the 16 GiB helper stand-in).

## Owner steps

1. A quiet-machine QoS A/B of the STARK under `taskpolicy -b` (`tools/qos_ab.sh bg 8 taskpolicy -b`, or
   with `BENCH_ONLY=zkop-mix`), to settle the memory-merkle bimodality.
2. ZS8's second-account steps 1.3 and 4, now with the private `~/.zkminer/locks`: expect no effect from
   the other user.
3. Optional: one `zkminer benchmark` with Low Power Mode on (System Settings, Battery or Energy), to see an
   SP1 row marked "Low Power Mode" and the redo advice.

## Hand-offs

- **ZS3 / ZS11 / ZS12 (host memory floor).** A benchmark (and a job) reserves `memory::unmeasured_peak_for(sp1)`
  = 18 GiB of host memory even after an SP1 suite was measured (`budget_from_measurement` floors at it), so
  at 19-20 GiB available this Mac refused the mock SP1 benchmark (`benchmark_sp1_metal` log). The Mac floor
  should come from ZS3's table (`HostMemory::group_peak`), as ZS2 and ZS3 already noted.
- **ZS11 (dispatcher).** ZS3's hand-offs "transient start refusal → no claim / retry" and "`cycle
  measurement failed` blacklisting a host-side shortage" are claim-path changes and stay ZS11's; this item
  changed no claim or Execute path.
- **ZS3d.** `is_risc0_metal` keeps every RISC Zero Metal recycle/tier path off SP1 slots; ZS3d's planned
  restarts are the SP1 worker's own, and the 200-proof count recycle (shared) restarts the server too.
- **ZS3 (two base defects found by this item's gates).** (1) `metal_tier::tests::a_risc0_worker_group_is_counted`
  fails in the release build `mac-test-sp1` uses: make the stand-in's memory observable
  (`std::hint::black_box` on the vector, or write every page). Still failing after the ZS12 merge.
  (2) `packaging/macos/README.md` lines 61-63 (at `e38fa6d`) mentioned SP1 outside a `kit:sp1` block,
  so the RISC Zero kit's README failed `test-macos-kit-sp1.sh` case 2. Fixed on `sp1-metal-int` by ZS12
  (the kit test passes 44/44 after the merge); nothing left to do.
- **ZS3 / ZS11 / ZS12 (the stored SP1 host peak on a Mac).** The helper stand-in is added on top of a
  group footprint that already contains the helper (see "The 34.64 GiB SP1 host peak"): on a Mac,
  `host_peak_for_slot` should not add `SP1_GROTH16_HELPER_PEAK_BYTES` (the group guard sees the helper
  while it lives), or the Mac's SP1 figure should come from ZS3's table. Matters on 64 GB and larger Macs.
  Next to the 18 GiB floor hand-off above.
- **ZS3 / ZS3d (report the running setting).** The device row cannot show the setting that ran: the
  worker chooses it and no protocol field carries it. ZS3d's runtime adaptation needs the host to know
  the running setting anyway; once it does (a `BenchmarkEntry` or handshake field, a protocol change),
  `sp1_metal_row_memory` should take it instead of the vram rule, and `SP1_METAL_MEMORY_NOTE` can go.
- **ZS9 / ZS11 (prewarm panic in the log).** `thread 'sp1-server-prewarm' panicked ... Connection
  refused` with a VRAM-floor explanation appears in this item's successful run (`runs/real-json.err`) and
  in ZS3's and ZS9's logs: a user-visible panic on a path that recovers. Base, not ZS4's.
- **ZS10.** The RC check can use `ZKMINER_TEST_FORCE_FAIL` and `SP1_METAL_HYBRID=1` on the real kit for the
  failure paths (rc 1, SP1 advice, nothing saved).
- **Fork (optional).** The server's own threads keep the default QoS class; setting user-initiated in
  `sp1-gpu-server-metal` would be a fork item (macOS+Metal gated) if the owner's A/B shows a gain.

## Shared files (for the merge)

All additive:
- `crates/zkminer-prover/src/dispatcher.rs`: `is_risc0_metal` and its uses (five one-line conditions), doc
  additions on the recycle count and benchmark deadline, the queue-dir lines in ZS1's macOS SP1 block of
  `gpu_env`, `prepare_private_queue_dir` / `with_private_queue_dir` / `make_private_dir` and the
  `macos_acl` module after `sp1_queue_dir`, three tests in `declined_backend_tests`, and (round 1) one
  testing hook `test_set_expected_host_peak` in the `cfg(any(test, feature = "testing"))` impl block
  before `test_set_gpu_tag`. ZS3d/ZS11 also edit this file.
- `crates/zkminer-cli/src/commands/benchmark.rs` (round 1): one `if` after the device table printing
  `SP1_METAL_MEMORY_NOTE`.
- `crates/zkminer-prover/src/worker.rs`: two lines (macOS) in `spawn_on_this_thread`.
- `crates/zkminer-prover/src/benchmark.rs`: SP1 advice constants and `benchmark_failure_advice_for`, the
  `describe_failures` backend split, the SP1 Metal device-row arm and `sp1_metal_row_memory`, (round 1)
  `SP1_METAL_MEMORY_NOTE` and `is_sp1_metal_row`, two tests.
- `crates/zkminer-prove-sp1/src/main.rs`: the `metal_start` module line, the QoS/power block at the top of
  `main`, `run_benchmarks_by_hand` and the helpers after it (round 1: `ZS4_BENCH_RULES`, `bench_only`), the hybrid refusal and power log in the
  `Benchmark` arm, the forced failure in the `Warmup` arm, two hunks in `benchmark_program`, one test module.
- `docs/macos-beta.md`, `packaging/macos/README.md`.
- No `Cargo.toml` / `Cargo.lock` change, no new crate, no kit script change.

## Disk

67 → 57 GiB free during the item (other chains building). This worktree's `target/` (worker release,
debug, cross-check dirs) is deleted at merge. Scratch HOME `scratch/sp1/W4/ZS4/home` holds the 86 MB server
and 56 MB worker copies.
