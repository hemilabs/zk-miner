# SP1-MAIN1: GitHub main merged into the SP1-on-Metal line (Wave 8 pre)

The SP1-on-Metal integration line (`sp1int/KS1F`, `fd13d6b8`) was 267 commits behind zk-miner
`origin/main` (`1c92e91a`, the merge of #65 `max/sp1-warmup-wrap`) and 130 ahead, from the merge base
`4d61d569`. This item merges main into it, locally.

**Where.** Branch `sp1int/MAIN1` from `sp1int/KS1F`, worktree `/Users/user/zkminer/zk-miner-wt-sp1-MAIN1`.
A real merge commit (`git merge origin/main`), not a rebase: the SP1 notes cite the line's commits by
sha. Builds used `CARGO_TARGET_DIR=/Users/user/zkminer/zk-miner-wt-sp1/target` (the integration
worktree's target; the worktree's `target` is a symlink to it, which `.gitignore`'s `/target` covers).
Scratch, tools and logs: `/Users/user/zkminer/scratch/sp1/W8pre/MAIN1/` and `KIT-MAIN1/`.

**What did not change.**
- The SP1 fork (`deps/sp1-metal`) and the risc0 fork (`deps/risc0`): only read.
- No new crate beyond what main brings, no clippy `allow`. Nothing was pushed.

## What each side brought

- **main** (22 PR merges, #44 to #65): the shipped RISC Zero Metal port (#44 `metal-3.1-v2`), the
  Windows and Intel work (Low-integrity workers, commit accounting, learned per-card host peaks, the
  B70 tuning), per-card GPU sizing and the card line (`CardTaken`, finish-time ETAs, `after_spills`),
  the risc0 pins up to `5ac79f1c9` (#52, the M2 fix), the hemilabs/sp1 pin moved from `d20bbb645` to
  `02d758e20` (#57, #61, #64/#65's base), SP1's portable executor everywhere (`.cargo/config.toml`,
  protocol v19: a measured job is proved without executing it again, #61), SP1 progress reporting
  through the server's progress file, `--install-artifacts`, and SP1's warm-up proving Groth16 (#65).
- **ours** (KS1 to KS1F on top of the SP1 Metal port): SP1 on Metal in the dispatcher (ZS3d pauses,
  ZS11 GPU sharing markers, ZS13/ZS13b charges), the SP1 worker's Metal paths, the kill switch
  (`ZKMINER_SP1_METAL`, `prover.sp1_metal`), the orphan reapers (KS1E/KS1F), the macOS kit with SP1
  (`KIT_SP1=1`), and the KS1F risc0 M2 NTT guard.

## Conflicts: 17 files

| File | ours | main | Resolution |
|---|---|---|---|
| `Cargo.toml` (risc0 comment) | history to `5ac79f1c9` in short | the same pin, with every intermediate pin described | main's text (same pin `5ac79f1c9`) |
| `Cargo.toml` (`[patch.crates-io]` SP1) | `d20bbb645`; "the only place the commit is named" | `02d758e20`; zkminer-cli names the commit too | main's commit `02d758e20`, our single-place rule (see "The SP1 pin") |
| `crates/zkminer-cli/Cargo.toml` | `sp1-sdk` by version (through the patch, so `SP1_SRC=local` reaches it) | `sp1-sdk` by git rev | ours (by version); it resolves to the same `02d758e20` package, `Cargo.lock` unchanged |
| `Cargo.lock` | (merged cleanly) | | equals main's: risc0 `5ac79f1c9` (18 crates), hemilabs/sp1 `02d758e20` (50 lines) |
| `Dockerfile.build` (3 sp1-gpu-server stages) | `SP1_SERVER_GIT`/`SP1_SERVER_REV` overrides, the `sp1-fork` mount | `SP1_USE_PORTABLE_EXECUTOR=1`, the native-executor grep | both: our overrides and mount with main's variable and checks |
| `RELEASE-DEPS.md` | the KS1F rule (every macOS kit's risc0 has `f402661b0`) | the full pin history, table row | main's history and row, then our KS1F rule paragraph; main's SP1 row (`02d758e20`) |
| `crates/zkminer-prover-protocol/src/types.rs` | `SP1_METAL_ENV`, the switch types (`Sp1MetalSwitch`, `Sp1MetalSource`) | `INSTALL_BUNDLED_SERVER_ARG`, `INSTALL_ARTIFACTS_ARG`, the Low-integrity env | both (adjacent additions) |
| `crates/zkminer-config/src/config.rs` | `prover.sp1_metal` and its test | `prover.max_locked_stake_fraction`, `[artifacts]` tests | both fields, both `Default` entries, all tests |
| `crates/zkminer-cli/src/commands/run.rs` | the SP1 pause note and the paused-SP1 reclaim before the claim gate | the claim gate at the job's po2 (`backend_fits_for_claim_at_po2`, outstanding counts, the commit half) | ours first (it `continue`s), then main's gate |
| `crates/zkminer-prover/src/lib.rs` | `sp1_metal_*`, `sp1_orphans` modules | `sp1_shard_caps`, `windows_account`, `windows_crash` | both |
| `crates/zkminer-prover/src/memory.rs` | `sp1_measure_cap_for` (pure; the 4 GiB Mac cap) | the cap bounded by physical memory (Windows commit) | main's physical bound in `sp1_measure_cap_bytes`, which then calls our pure `sp1_measure_cap_for` |
| `crates/zkminer-prover/src/worker.rs` | the private SP1 queue dir before the env is built | `env` built before `env_clear` (kept for later use) | our macOS override first, then main's `env` |
| `crates/zkminer-prover/src/bin/mock_worker.rs` | `MOCK_FAIL_ON=prove` with the refused marker (ZS11) | `MOCK_PROVE_ERROR_KIND` and the `prove cap=` record | main's record line, then ours, then main's error kinds |
| `crates/zkminer-prover/src/benchmark.rs` | the SP1 Metal row's memory (`sp1_metal_row_memory`) | `find_optimal_gpu_po2(vram, backend, gpu_tag)` | our Metal arm with main's function for its po2 column |
| `crates/zkminer-prover/src/dispatcher.rs` (13) | see below | | see below |
| `crates/zkminer-prove-sp1/src/main.rs` (5) | see below | | see below |
| `packaging/macos/README.md` | "Updating", the `kit:sp1` / `kit:no-sp1` version lines | `zkminer --version` exists now | ours, with main's `--version` sentence in both kit variants |
| `packaging/macos/install.sh` | the SP1 lines; "Neither binary has --version" | "the worker has no --version" | ours, with main's sentence ("the workers have no --version") |
| `scripts/ci/assemble-macos.sh` (3) | `risc0_mode` (resolved `auto`), the M2 NTT fix line and check | `risc0_src = local` block (main's own f3fa97a9, the same intent) | ours (a superset of main's) |

**dispatcher.rs.**
- New items on both sides at the same places (the private queue dir and its ACL module vs
  `WorkerRecycled`; the SP1 Metal `WorkerPool` helpers vs the card line, `MeasuredRunScope`,
  `with_slot_estimates`; the paused-SP1 calls vs `backend_side_by_side`, `claim_slots`,
  `commit_fits_for_claim`): both.
- `discover_and_spawn`: our sweep of dead SP1 markers and the KS1E orphan reaper, then main's
  `survey_workers` (which replaced `discover_workers_reporting` there).
- Both benchmark paths: main's `benchmark_po2` VRAM check, then our busy marker and
  `metal_benchmark_alone`.
- `expected_host_peak`: main split it (`backend_host_peak` -> `slot_host_peak` -> learned or
  `published_card_host_peak_at_po2` -> `published_host_peak`). Our ZS11 floors (the SP1 server group's
  table figure, RISC Zero's observed group peak) now live in `published_host_peak`; see the semantic
  fixes for the per-card figure.
- `host_want`: our ZS13b SP1 charge with main's `slot_host_peak(key, po2)` as its base.
- `idle_host_holdings_except`: our doc lines, main's removal of `#[cfg(unix)]`.
- `make_host_room` and `try_reserve_for`: our `available_beside_sp1_starts`, then main's code
  (Windows tracked reservation; idle workers of the same backend on other cards).
- `prove_on_slot`: main's guard (`CardTaken`, `finishes_in_time`, the card ETA), then our busy marker
  and RISC Zero peak note; main's `memory_held_for_waiter` check, then our 2^27 admission set-up.

**zkminer-prove-sp1/src/main.rs.**
- Modules: both (`executor_build` in its sorted place).
- `run_worker_loop`: main's shared IPC writer (`IPC_OUT`, the progress poller) with our macOS command
  reader thread; `main` keeps our socket clean-up after the loop.
- `--benchmark` by hand: ours (the ZS4 rules, `BENCH_ONLY`), with main's `warmup_spec()` (no backend
  argument since #65).
- `apply_sp1_worker_tuning`: main's signature (`total_vram`), our macOS early return.
- `install_artifacts`, the progress poller: main's.

## The SP1 pin

Main pins hemilabs/sp1 `02d758e20` (35 commits after `d20bbb645`: Windows, CUDA, HIP and SYCL fixes,
the circuit artifact pins, `SP1_PROGRESS_FILE`, the Groth16 queue on Windows). The merge takes it: it
is what main's Linux and Windows releases build and ship, and the Metal fork does not reach those
builds. Cargo.toml stays the one place that names it (our rule); `zkminer-cli`'s optional `sp1-sdk`
is by version and resolves to the same package (the lock is main's, byte for byte).

On a Mac nothing changes: `SP1_SRC=local` (the default with `deps/sp1-metal` present) patches the fork
in, and Makefile.mac drops the 50 `hemilabs/sp1?rev=02d758e20` source lines. The fork's graph still
equals the pin's for every crate this workspace builds: the dependency lists of every `sp1-*`/`slop-*`
package are identical in KS1F's lock (`d20bbb645`) and main's (`02d758e20`), and the kit's worker built
`--locked` against the fork.

What the fork (based on `d20bbb645`) does not have of the 35 commits, the Mac does not get either.
Among them `SP1_PROGRESS_FILE` (hemilabs/sp1 #25): main's worker sets it and polls the file, and
the fork's server never writes it, so on a Mac the TUI shows an SP1 proof as "setting up" until it
ends (the progress is display only; no timeout reads it). Open question 1.

## Protocol version

No renumbering. Main is at v19 (v18 and v19 are main's, #61's measured run). Our side added no wire
message and no field: the KS1 switch types are host-side only. `PROTOCOL_VERSION` stays 19.

## Semantic fixes (merged cleanly, did not build or did not hold)

| Where | What | Fix |
|---|---|---|
| `dispatcher.rs` (4 places) | our `HostMemoryShortage`s had no `kind` (main added it) | `kind: HostMemoryKind::Ram` (all four are RAM on a Mac) |
| `dispatcher.rs` tests | our stub `WorkerSlot` lacked main's `deaths_without_proof` | added |
| `benchmark.rs` tests | our `DeviceBenchmark` lacked main's `benchmark_po2`, `highest_proved_po2` | `None` |
| `zkminer-prove-sp1` `--benchmark` | our early `BenchmarkRun`s lacked main's `out_of_memory` | the warm-up's value |
| `dispatcher.rs` `published_card_host_peak_at_po2` | main charges a proof its card's own benchmark figure (`expected_peaks_by_device`) before the backend's, which bypassed our ZS11 floors on a Mac | on macOS the backend's figure (`published_host_peak`, with the floors); a Mac has one GPU, so that figure is its card's |
| `dispatcher.rs` test `both_benchmark_paths_run_alone_on_a_mac` | main moved each benchmark path's body into a `_once` function (`after_spills`) | the test reads `benchmark_slot_once` and `benchmark_slot_streaming_once` |

Checked and not a clash: one orphan reaper per kind (main has none for SP1 servers; its `owner_of` is
Linux VRAM attribution), one warm-up path (#65 only changes `warmup_spec`; our server prewarm is
separate), one benchmark table (main's per-GPU po2 function feeds our Metal row's po2 column).

## CI workflows

Our TEMPORARY skip lines are all kept (build-docker 1, build-macos 3, e2e 1, netguard-linux 2).
Main's other changes are taken: build-windows, release, netguard-linux's `ZKMINER_CI_ALLOW_SKIP`,
and e2e's new `advisories` job (`cargo deny check advisories`), which has no skip line of its own
(open question 2). No job added here.

## Commits

| Commit | What |
|---|---|
| `e7e22026` | the merge (parents `fd13d6b8`, `1c92e91a`), with the fixes below so that it builds and its tests hold |
| this note | SP1-MAIN1.md |

## Verification

All on the M5 Max (36 GiB), 2026-12-02. Every test, kit-test, install, smoke and benchmark run used a
scratch HOME under `scratch/sp1/W8pre/MAIN1/` (checked by each tool before it runs); every config had
`rpc_url = "http://127.0.0.1:9"`. The real `~/.sp1/circuits` and `~/.risc0/extensions` were
symlinked read-only into the verify HOME (removed after). Cargo's git database got hemilabs/sp1
`02d758e20` once (`cargo metadata --locked`, online; cargo's own fetch); every build after that was
offline. Logs: `MAIN1/logs/`, `MAIN1/verify/logs/`, `KIT-MAIN1/logs/`.

| Check | Result |
|---|---|
| `cargo fmt --check` | fails on both parents too (205 files on main with this rustfmt, which CI does not run). Per conflicted file, `rustfmt --check` finds no difference the merge added: each has at most main's count (run.rs 110, dispatcher.rs 11, the SP1 worker's main.rs 16, the rest equal) |
| clippy: `-p zkminer-prover-protocol -p zkminer-config --all-targets`; `-p zkminer-prover --features testing --lib --bins --tests`; `-p zkminer-cli --bins --tests`; `-p zkminer-prove-sp1 --bin zkminer-prove-sp1 --tests` | rc 0 each. 139 + 5 warning sites, none new: each warned line is on main or on KS1F as it is (`clippy-host-3.log`, `clippy-sp1-3.log`) |
| `cargo test -p zkminer-prover-protocol -p zkminer-config` | **112 passed** |
| `cargo test -p zkminer-prover --features testing` (lib, bins, every integration test but `comprehensive_zkvm_test`) | **625 passed, 1 failed, 21 ignored**. The failure, `worker_lifecycle::a_worker_that_lost_its_server_is_replaced_and_the_next_proof_succeeds`, is main's own test and fails on `origin/main` itself here (run in a detached main worktree, `main-check.log`): main's `note_death_mid_proof` sets the card aside at the third death, and the test expects 1 failure each of 3 rounds. `comprehensive_zkvm_test` needs prebuilt guest ELFs (`target/riscv-guest/zkminer-prover/...`, "ELF not found"); not run |
| `cargo test -p zkminer-cli` (with the mock worker rebuilt) | **371 passed, 0 failed** |
| `cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` (`gpu-run --light`, git pin) | **235 passed, 1 failed, 3 ignored**. The failure, `threshold_tests::the_cards_recorded_cap_bounds_the_worker_with_the_others` (67,108,864 where it wants 134,217,728), also fails on `origin/main` (`main-check.log`): main's #56 made the smallest measured threshold 67M |
| RISC Zero Metal worker: `cargo test --release -p zkminer-prove-risc0 --features metal --bin zkminer-prove-risc0-metal` (exclusive GPU) | **90 passed, 1 failed, 1 ignored**. The failure, `rss_self_guard_tests::the_guard_reads_this_process_and_sees_it_grow` (RSS 20.8 MB before and after a 256 MiB `vec!`), is main's new test; the crate is byte-identical to main's. In release the unused vector is likely optimized away; main's CI runs it in debug on Windows. Not changed here |
| `scripts/ci/test-metal-tc.sh` (main changed it) | 12 passed, 0 failed (5-7 skipped: no build_kernel dir given) |

### The kit (KIT-MAIN1)

`KIT-MAIN1/dist/zkminer-0.1.0-macos-arm64.tar.gz`, 172,967,914 B, sha256
**`edc315b1f06dd85ba79df237553e78f9b48cea237b65f3028f774aed81a1d46c`**. BUILDINFO: `commit=e7e22026…`,
`commit_dirty=no`, `risc0_rev=5ac79f1c9…`, `risc0_src=git`,
`risc0_m2_ntt_fix=f402661b09f8abf73ab146da5733f2e5be320fcb ok` (the KS1F guard passed before and after
the build step), `sp1_rev=78880d565…`, `sp1_src=local`, `sp1_sdk_version=6.8.1`, and main's
`groth16_url` on `artifacts.risczero.net`.

**How it was built** (`KIT-MAIN1/tools/`, KS1F's recipe). Rebuilt here with the kit's settings
(`build.sh env`, then `cli`, `risc0worker` = Makefile.mac `mac-build-worker`, `sp1worker` =
`mac-build-sp1-worker` from `KIT-MAIN1/sp1-78880`, a `git clone --shared` of the fork at `78880d565`):
`zkminer`, `zkminer-prove-risc0-metal` and `zkminer-prove-sp1`, all three changed by the merge. The
SP1 worker built `--locked` against the fork's path crates with the `02d758e20` lock (Makefile.mac's
filter): the graphs agree. **Reused:** `sp1-gpu-server-metal` from KIT-KS1F (itself KIT-M2FIX's;
SHA256SUMS checked; the fork is unchanged). Packaged with `ASSEMBLE_SKIP_BUILD=1 KIT_SP1=1
AOT_ARCHES=none`, as KS1F.

| Binary | sha256 (KIT-MAIN1) |
|---|---|
| `zkminer` | `8882e719…` (rebuilt) |
| `provers/zkminer-prove-risc0-metal` | `ab8907bf…` (rebuilt) |
| `provers/zkminer-prove-sp1` | `2661ef99…` (rebuilt) |
| `provers/sp1-gpu-server-metal` | `8da07cc4…` (reused, = KIT-KS1F) |

| Kit check | Result |
|---|---|
| `check-macos-kit.py --version 0.1.0 --commit e7e22026…` | ok |
| `check-macos-release.sh` | ok |
| `test-check-macos-kit.sh <kit> e7e22026…` | **25 passed, 0 failed** |
| `test-macos-kit-sp1.sh <kit> <server> <worker>` (`gpu-run --light`, `SP1_TEST_TREE=sp1-78880`) | **95 passed, 0 failed** (KS1F: 95) |

### Install, smoke, benchmark in a fresh HOME (`MAIN1/verify/`)

- Downloaded as a browser leaves it (quarantined), `shasum -c` OK. `./install.sh` under `env -i` (no
  `ZKMINER_*`/`SP1_*`): rc 0, "SP1 on Metal is installed and ON by default on this Mac", and main's
  line "This kit's version and commit are in …/BUILDINFO (the workers have no --version)".
  `zkminer init` rc 0, `rpc_url` set to `http://127.0.0.1:9`; `zkminer --version`: `zkminer 0.1.0`.
- `tools/macos-smoke.sh --sp1` (`gpu-run --huge`): **RESULT: ok, RISC Zero and SP1 (exit 0)**. RISC
  Zero fibonacci verified; the SP1 worker's `--benchmark` (warm-up now with Groth16, #65) proved and
  verified all 10, "SP1 setting: 2^28 for all 10 proofs (1 server start …)", SP1 wall 148 s (after one
  refused start, 22.48 GiB free right after the RISC Zero proof, and a 5 s memory wait, which the
  smoke handles as designed). No process of this HOME left.
- `zkminer benchmark` once (`gpu-run --huge`), against KIT-M2FIX's of today
  (`M2FIX/verify/logs/fresh/g-bench.out`):

| | KIT-M2FIX | KIT-MAIN1 | Change |
|---|---|---|---|
| RISC Zero zkop-mix | 68.33 s | 68.15 s | -0.3% |
| RISC Zero weighted STARK rate | 901.3K c/s | 902.6K c/s | +0.1% |
| SP1 zkop-mix | 11.33 s (4.41M c/s) | 11.32 s (4.42M c/s) | -0.1% |
| SP1 Groth16 wrap (chacha-mix, by difference) | 13.34 s | 12.80 s | -4.0% (faster) |
| Score | 3.46 MzkOP/s | 3.47 MzkOP/s | |

No regression over 3%. The SP1 wrap is the one number that moved, and in the expected direction: since
#65 the discarded warm-up proof pays the first Groth16's costs, which the timed wrap paid before.

## Open questions

1. **The Metal fork is on `d20bbb645`; the pin is `02d758e20`.** The Mac kit therefore lacks main's 35
   SP1 commits, chiefly the progress file. Rebasing the fork onto `02d758e20` is a separate item.
2. **e2e's `advisories` job** runs on PRs from metal-3.1 (main added it after the TEMPORARY skip). It
   is cheap (no build); left as main has it.
3. **Retire after three deaths vs ZS2.** Main's `note_death_mid_proof` sets a card aside after three
   worker deaths in a row without a completed proof. Our ZS2 test (a Mac worker at its footprint
   ceiling) expected repeats never to retire the slot; it now runs two rounds, so main's rule holds
   on a Mac too (the safer side). Main's own server-lost test has the same contradiction and fails on
   main; left as main has it.
4. **Main's tests that fail on main here:** the SP1 card-cap threshold test (67M smallest tier) and the
   risc0 RSS self-guard test in a release build. Neither is touched by this merge.
