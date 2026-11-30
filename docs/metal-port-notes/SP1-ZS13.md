# SP1-ZS13: F1 and G1 fixes (Wave 7)

Branch `sp1int/ZS13`, from `sp1-metal-int` at `ecf86537`. Worktree
`/Users/user/zkminer/zk-miner-wt-sp1-ZS13`. Scratch and logs: `/Users/user/zkminer/scratch/sp1/W7/ZS13/`.

This item fixes the two majors that keep KS1 off:
- **F1**: SP1 Macs stop claiming after one job.
- **G1**: `zkminer benchmark` fails with SP1 on and both GPU backends installed.

It follows the F1/G1 review (`scratch/sp1/F1G1-review/REPORT.md`, with the critiques folded in) and the
owner's decisions of 2026-11-30 (`DECISIONS.md`). Two commits:

| Commit | What |
|---|---|
| F1 (`6055e543`) | the 4 GiB Mac measurement cap, the cold-worker charge, the Mac eviction planner, one measure worker on macOS, the starvation WARN |
| G1 (the next one) | each Mac GPU benchmark runs alone; a stale SP1 level is cleared before the SP1 benchmark; this note and the kit README figures |

**KS1 stays OFF in code** (`SP1_METAL_DEFAULT_ENABLED = false`, unchanged). The runs below switched SP1
on for each run only (`ZKMINER_SP1_METAL=1`).

## The owner's decisions, and where each one is

| # | Decision | Where |
|---|---|---|
| 1 | 4 GiB Mac SP1 measurement cap; env can only lower it | `memory::SP1_METAL_MEASURE_CAP_BYTES`, `sp1_measure_cap_bytes` |
| 2 | One SP1 measure worker on macOS | `dispatcher::sp1_measure_pool_default` |
| 3 | Starvation WARN on all platforms, log only | `run.rs` `MeasureStarvation` |
| 4 | `MEMORY_LIMIT` on the Mac prove worker | **not in this item** (unchanged: no `MEMORY_LIMIT` on the Mac prove worker) |
| 5 | Recycle idle measure workers before GPU benchmarks, skip busy ones | `metal_benchmark_alone` step 2 |
| 6 | A busy other-backend worker fails the TUI `[b]` row, never overlaps | `metal_benchmark_alone` step 1 |
| 7 | A stale SP1 pause or 2^27 at benchmark time: restart SP1 clean unless a tier is forced | `sp1_benchmark_clean_level` |
| 8 | Land idle-trim (IT1) before the KS1 re-gate | sequencing: the full re-gate runs after IT1 |
| 9 | 24 GB tier: KS1 off on 24 GB Macs until a real 24 GB Mac passes | owner hardware (below) |

## Report citations, checked against `ecf86537`

Every file:line in the report was re-read before editing. All hold (within a line or two), with one
detail that changed the code:
- `memory.rs:84-95`: the cap (`min(24 GiB, budget)`, env lower-only). Holds. The comment described
  Linux's RSS monitor; it now also says how a Mac enforces the cap.
- `dispatcher.rs:8580-8584`: biggest first. `:8604-8614`: all-or-nothing. Both hold.
- `dispatcher.rs:10036-10045`: one busy key empties the whole `evict_idle_siblings` set. Holds.
  - Detail: it now returns **only workers it shut down**, not ones "found already gone", although its
    doc comment still says otherwise. So an empty result cannot tell "busy" from "already dead".
    `metal_benchmark_alone` therefore asks the slot afterwards (`still_live`: lock busy, or a live
    worker) before it fails a row.
- `dispatcher.rs:547-552`: `wait_for_reclaim` only ends early after a gain. Holds.
- `run/witness/runtime.rs:1503`: RISC Zero calls `derive_program_id` on the run path. Holds, so the new
  room-making in `derive_program_id` is gated on SP1 and macOS.
- `sp1_metal_adapt.rs:70` (`STALE_AFTER` 120 s) and `:661-664` (a paused record from a dead writer is
  inherited as 2^27). Both hold.
- `dispatcher.rs:4640-4644`: the measure pool defaults to 2. Holds.
- `run.rs:11986-11993`: the debug-only transient refusal. Holds.
- `benchmark_slot` `:5779`, `benchmark_slot_streaming` `:6189`, the busy marker `:5803-5807`: hold.

## F1: what changed

**`crates/zkminer-prover/src/memory.rs`**
- New `SP1_METAL_MEASURE_CAP_BYTES` = 4 GiB. Its doc gives the derivation: real guests used 3-42 MiB;
  22.0 GiB proof charge minus the 16.05 GiB measured 2^28 peak with the arena leaves about 5.9 GiB;
  on the 24 GB tier, 19.25 minus 15.12 leaves about 4.1 GiB.
- `sp1_measure_cap_bytes(total)`: the pure rule is now `sp1_measure_cap_for(total, mac, operator)`. On
  macOS it clamps to 4 GiB. `ZKMINER_SP1_MEASURE_PEAK_BYTES` can still only lower it. Off macOS the
  result is unchanged. The doc now says how each executor enforces the cap:
  - Linux: the native executor's RSS monitor;
  - Mac: the portable executor counts page bytes in-process, in-band.
- New `sp1_measure_charge_bytes(total, set_up)`: the cap, plus `sp1_metal_sizing::CPU_PROVER_BYTES`
  (7.25 GiB) on a Mac whose measure worker has not built its CPU prover. Off macOS it is the cap.
  - The 4 GiB `MEMORY_LIMIT` on the measure worker still equals the cap.

**`crates/zkminer-prover/src/dispatcher.rs`**
- `execute_cycles`, `derive_program_id` and `warm_measure_worker` charge `sp1_measure_charge_bytes`.
  Warm or cold comes from `measure_slot_set_up(key, pid)`; `warm_measure_worker` is always cold there.
- `derive_program_id`: under `cfg(target_os = "macos")` and only for SP1, a refused reservation falls
  back to `make_measure_room`, as in `execute_cycles`. RISC Zero and Linux are unchanged.
- `make_measure_room`: for an SP1 measurement on macOS the victims come from the new
  `plan_mac_sp1_measure_room`:
  - other backends' idle workers first, the SP1 prove workers (the idle server) last;
  - within each group, the smallest holding that closes the gap, else the largest and so on;
  - victims the final set does not need are then dropped;
  - never the caller, and all or nothing (`None`: nothing is recycled).
  - The 60 s cooldown, `MIN_EVICTABLE_HOLDING` and the reclaim wait are unchanged.
  - Off macOS, and for RISC Zero measurements, the biggest-first loop is unchanged.
- `sp1_measure_pool_default()`: 1 on macOS, 2 elsewhere. `ZKMINER_SP1_MEASURE_WORKERS` still
  overrides it.
- `sp1_metal_floor_bytes` is now `pub(crate)`, so the memory test can read the 2^28 charge.

**`crates/zkminer-cli/src/commands/run.rs`**
- `MeasureStarvation`: measurements refused for host memory 5 minutes in a row, with none succeeding,
  log one WARN, then at most one every 10 minutes. A success resets it.
  - The WARN names the backend and the refusal. Every refusal stays transient: no strike, no cache.
  - It runs on all platforms (decision 3).

## G1: what changed

All in `crates/zkminer-prover/src/dispatcher.rs` unless noted. Every call site is
`cfg(target_os = "macos")`, so Linux and Windows are unchanged.

- **`metal_benchmark_alone(key)`**, called in **both** `benchmark_slot` and `benchmark_slot_streaming`
  (the TUI's `[b]`). It runs right after the busy marker, under the Apple GPU's guard, before the slot
  lock and the reservation. It does nothing unless the pool has an SP1 and a RISC Zero slot on the
  Apple GPU. The steps are the pure `benchmark_alone_steps`:
  1. The other backend's Metal slot(s), one call each: recycled when idle. If it could not be recycled
     and its slot is still busy or live, the row fails with a typed `HostMemoryShortage` whose context
     names it ("… is busy on the Apple GPU's memory …").
  2. Idle measure workers holding at least `MIN_EVICTABLE_HOLDING`, one call each. A busy one is
     skipped and logged; it blocks nothing.
  3. `wait_for_reclaim(BENCHMARK_RECLAIM_WAIT)` only when something was recycled.
- **`sp1_benchmark_clean_level`**, SP1 slot only, with the slot held, before
  `metal_idle_tier_for_benchmark` / `ensure_alive`.
  - It reads the slot's state file **raw**: the new `sp1_metal_state::fresh_record_in`, fresh, writer
    alive or not. `record_in` is now that, filtered by a live writer, with unchanged behaviour.
  - It acts when the level is paused, or 2^27 where ZS3's table fits 2^28 on this Mac
    (`sp1_metal_2p28_fits_table`: the working set reaches 24 GiB, and 21.75 + 0.25 + 3 GiB ≤ RAM).
  - It does nothing when `SP1_METAL_TIER_SETTINGS` is anything but unset/auto.
  - When it acts, it kills a live worker (as `metal_idle_tier_for_benchmark` does) and removes the
    file. The respawn then has no saved level, and ZS3's start rule sizes it from the memory free now.
- Unchanged: warm-up placement (not moved under the GPU lock), key order, requests, reservations, the
  post-benchmark recycle and respawn, SP1's prewarm and calibration (`shutdown_all` already covers it).
  There is no high-water fold (D5) and no calibration change (D6).

## Tests (unit), all on this Mac

`zkminer-prover --features testing --lib` (under `gpu-run --light`): **399 passed**, 0 failed, 1
ignored. That is 384 at the W4b gate plus 15 from this item: 8 in F1's commit (5 memory, 3
dispatcher; the existing cap test now checks the off-Mac rule) and 7 in G1's. `zkminer-cli --bin zkminer`: **214 passed**
(+1). Logs: `logs/unit-prover-g1.log`, `logs/unit-cli-f1.log`.

| Report check 1 asks for | Test |
|---|---|
| cap per platform | `memory::sp1_measure_cap_is_4_gib_on_every_mac`, `sp1_measure_cap_is_the_default_within_the_budget` (off-Mac rule), `the_operator_can_only_lower_the_sp1_measure_cap`, `the_platform_cap_follows_its_own_rule` |
| the charge function | `memory::the_sp1_measure_charge_adds_the_cpu_prover_only_on_a_cold_mac_worker`; `dispatcher::every_sp1_measure_charge_uses_the_charge_function` (all three sites, and the derivation's room-making is macOS + SP1 only) |
| eviction planner: smallest set, SP1 server last, never the caller, all-or-nothing | `dispatcher::the_mac_sp1_measure_plan_takes_the_smallest_set_and_the_sp1_server_last` (incl. the critique's {sp1 11.3, risc0 2.5}, need 7, avail 6 → risc0 only) |
| busy measure worker does not block the GPU-worker eviction; no wait when nothing was evicted | `dispatcher::a_busy_measure_worker_does_not_block_the_benchmark_eviction`, `a_busy_other_backend_worker_fails_the_benchmark`; on a pool: `sp1_metal_coexist_tests::metal_benchmark_alone_on_a_stub_pool` (< 1 s with nothing up, a held other slot fails typed) |
| state-file reset rules | `dispatcher::the_sp1_benchmark_level_reset_rules` (live/dead writer × paused / 2^27 / 2^28 / none / forced / 24 GB), `the_2p28_table_fit`; on a pool with a real file: `sp1_metal_coexist_tests::a_stale_sp1_level_is_cleared_before_a_benchmark` (dead-writer paused record removed, 2^28 kept) |
| both benchmark functions call the new helper | `dispatcher::both_benchmark_paths_run_alone_on_a_mac` (order: busy marker < helper < slot lock and reservation; slot lock < level clean < idle tier and `ensure_alive`; both `cfg(macos)`) |
| Mac cap ≤ 2^28 charge minus the measured peak | `memory::the_mac_measure_cap_fits_under_the_proof_charge` (22.0 − 16.05 ≥ 4; 24 GB tier 19.25 − 15.12 ≥ 4) |
| starvation WARN | `run::tests::measure_starvation_warns_after_five_minutes_then_every_ten` |
| one measure worker on macOS | `dispatcher::the_sp1_measure_pool_is_one_worker_on_a_mac` |

## Runs on this Mac (36 GB M5 Max), with the current SP1 server

All runs used binaries built here, under exclusive `gpu-run --huge --no-budget` with memguard running.
memguard took no action: no `memguard_stops` or `memguard_kills` in any ZS13 end record. One heavy SP1
process ran at a time.

| Binary | Built from | sha256 |
|---|---|---|
| `sp1-gpu-server-metal` | fork `zkminer/metal` `acde45312` (`make -f Makefile.mac mac-build-sp1-server`, target `scratch/sp1/W7/ZS13/sp1-server`), minos 26.0 | `50169e9d…524b94c8` |
| `zkminer-prove-sp1` | this branch, SDK `acde45312` (`mac-build-sp1-worker`) | `358fce3c…bc526bb7` |
| `zkminer` | this branch, release | `af85d2e1…86db4d6a` |
| `zkminer-prove-risc0-metal` | the W4b gate's (`225f46a`; RISC Zero code unchanged since) | `0d0ee0fc…9b9ffc4b` |

Scratch HOME `scratch/sp1/W7/ZS13/home`: both backends installed. `.sp1/circuits` and
`.risc0/extensions` are symlinks to the existing copies, so nothing was downloaded. Each run used a
clean environment (`tools/clean.sh`).

### Simulated claim (`sp1_metal_claim_sim`), UNCLAIMED=2, JOBS=3, default cap: PASS

- **Setup** (`logs/claim-u2j3.*`): both backends installed. The programId was **derived** on the measure
  worker (`zkminer simulate`'s path, which `claim-1`/`claim-2` at ZS10 could not get past).
- **Result:** rc 0, 98 s in all.
- **Measurement:**
  - programId derived in 10.1 s; 2 jobs measured and not claimed, then 3 measured, claimed (simulated),
    proved and verified.
  - **No measurement refusal at all**, and no measurement evicted the SP1 server.
  - The measurements after a proof were cold (each proof recycles the measure worker, ZS11): 13.2 s and
    6.2 s, against 1.0 s warm.
- **Proving:**
  - Proofs 24.0 / 17.8 / 16.2 s wall (17.5 / 16.1 / 14.4 s in the worker) at 2^28.
  - The first proof recycled the idle RISC Zero worker and the measure worker (ZS11).
  - Seal 356 B; the pinned v6.1.0 verifier accepts each proof, and the 3 negative controls revert.
- **Memory:** the sampled SP1 group peaked at 19.76 GiB, and free + inactive bottomed at 11.92 GiB.
  This run used the sampler before the fix below, so these peaks are indicative only.

### Two-backend `ZKMINER_SP1_METAL=1 zkminer benchmark`: PASS, twice

`tools/bench.sh`, `logs/bench-both-{1,2}.*`:

| | run 1 | run 2 |
|---|---|---|
| rc, wall | 0, 443.5 s | 0, 404.5 s |
| rows | RISC Zero and SP1 | RISC Zero and SP1 |
| SP1 level | 2^28 ("none -> 2^28" at its own slot) | 2^28 |
| SP1 zkop-mix `stark_secs` (3 scored) | 12.12 / 11.99 / 12.00 s | 12.09 / 12.00 / 11.98 s |
| median | **12.00 s** (4.17 M c/s) | **12.00 s** (4.17 M c/s) |
| RISC Zero zkop-mix | 68.11 s (0.91 M c/s) | 68.13 s |
| score | 3.37 MzkOP/s | 3.37 MzkOP/s |
| SP1 Groth16 wrap (chacha-mix, by difference) | 14.07 s | (same table) |
| groups over 1 GiB at once | see below | **0 samples** (RISC Zero > 1 GiB t 0.5-258.1 s, SP1 t 263.4-401.3 s) |
| SP1 group peak / free + inactive low | 21.10 / 7.36 GiB | 21.21 / 9.60 GiB |
| memguard | no action | no action |

- **Order of events (both runs):**
  1. The prewarmed SP1 server (2^28) started at the handshake.
  2. `metal_benchmark_alone` recycled it before the RISC Zero benchmark: "recycling sp1:metal:0's idle
     worker … unified memory for this benchmark", waited 1.3-2.1 s.
  3. RISC Zero ran alone, and the existing post-benchmark recycle ended it.
  4. SP1 respawned with no inherited level ("none -> 2^28"), so `sp1_benchmark_clean_level` had nothing
     to clear in the CLI flow.
- **Run 1's overlap figure is not usable.** The ZS10 sampler counted every process on the Mac whose
  arguments name `sp1-gpu-server`, and another agent's SP1 server was running at the time. It saw an
  "SP1 group" of 1.3-4.3 GiB at t 134-160 s, during the RISC Zero benchmark. This run's own log has no
  SP1 server start in that window (its SP1 worker had been recycled at t 31 s and was not respawned
  until t 297 s).
- **The fix, used in run 2:** the sampler (`tools/run-sampled.py`, ZS13 copy) now counts only the
  command's own process tree, by ppid, and reports anything else that names the server as
  `outside_sp1`. That was 0 in run 2.
- **G1's acceptance (W4b):** rc 0, both rows, no overlap of the two groups in the samples. It is met by
  run 2.

## Re-gate checks (REPORT.md), with the SP1 figure updated

Check 4's SP1 expectation is now **"SP1 at 2^28 within ±5 % of 12.0 s"**, was 18.52 s. 12.0 s is the
fork's E-W6b-9 figure with the arena on by default, and it is measured here through zkminer: 12.00 s in
both runs. The kit README's SP1 speed bullet now gives these figures (12.0 s, 4.17 M c/s, Groth16 about
14 s, server + helper 21.1 GiB), and it gains one sentence on the 4 GiB Mac measurement limit. That
recheck was ZS10's hand-off. The W4b gate note keeps its 18.52 s as history.

| # | Check | Status in this item |
|---|---|---|
| 1 | Unit tests | **Ran**: all listed above pass |
| 2 | Claim sim UNCLAIMED=2 JOBS=3, default cap, no refusal > 60 s outside a proof | **Ran, pass**: no refusal at all (both backends installed, programId derived) |
| 3 | Claim sim with both backends, 3 SP1 + 1 RISC Zero job; no SP1 measurement evicts the SP1 server | **Partly**: both backends installed and no measurement evicted the SP1 server, but `sp1_metal_claim_sim` has no RISC Zero job. Gate phase |
| 4 | `zkminer benchmark` 3×, rc 0, both rows, SP1 ±5 % of **12.0 s**, no pause or memguard action, no overlap | **2 of 3 runs**: both pass on rc, rows, 12.00 s, no pause, no memguard action. Overlap is 0 in run 2 (run 1's sampler is not usable, above). The third run is in the gate phase |
| 5 | TUI `[b]` with SP1 warm, and right after RISC Zero proving | Not run (interactive). Gate phase |
| 6 | A benchmark followed by a claim | Not run in one process. Gate phase |
| 7 | A 4 GiB guest at 2^28 peaks ≤ 22.0 GiB; a ~5 GiB guest refused then skipped | Not run (needs a large-memory guest). Gate phase |
| 8 | 30-minute SP1-only soak, no starvation WARN | Not run. Gate phase |
| 9 | 24 GB Mac | Owner hardware (below) |

Decision 8: run the full 9-check re-gate after IT1 (idle trim) merges. Without IT1, the F1 margin with
KS1 on is about 0.2 GiB (estimated, REPORT.md).

## Linux, Windows, CI, shared files

- **Linux** (`x86_64-unknown-linux-gnu`, `-p zkminer-prover -p zkminer-prove-sp1 -p zkminer-cli
  --all-targets`, stub C compilers, a stub OpenSSL header dir, `--offline --locked`): rc 0, **29
  warnings, the W4b gate's count**. None is in this item's code. `logs/xcheck-linux.log`.
- **Windows** (`x86_64-pc-windows-msvc`, `-p zkminer-prover -p zkminer-prove-sp1 --lib --bins`): rc 0.
  `logs/xcheck-win.log`.
- The scripts are `tools/xcheck.sh`, `tools/fakecc-win` and `fakessl/`. The earlier stubs under
  `scratch/w10` had been deleted.
- Type-check only: nothing was linked or run on Linux or Windows.
- **Behaviour off macOS:** the cap, the charge and the pool size are the same values as before. The
  planner, the derivation's room-making and both G1 helpers are compiled out. The starvation WARN is the
  only cross-platform change, as decided (log only).
- **clippy** (`-p zkminer-prover --features testing --lib --tests`, `-p zkminer-cli --bin zkminer
  --tests`): rc 0, no warning in this item's lines, and no allow attribute was added.
- **rustfmt:** no rustfmt diff in this item's lines. The pre-existing diffs elsewhere are untouched:
  `dispatcher.rs` has 16 before and after, `memory.rs` 1. `cargo fmt -p` would reformat unrelated files,
  as ZS10 noted, so it was not applied.
- **CI:** `.github/workflows` is untouched, so the TEMPORARY skip lines are as they were.
- **Dependencies:** no new crate. `Cargo.toml` and `Cargo.lock` are unchanged.
- **SP1 fork:** nothing edited. The server was only built from `acde45312`, into this item's scratch.

## Remaining risks (from the review, unchanged by the runs)

- SP1 guests over 4 GiB are never claimed on a Mac; Linux miners can still take them.
  - The production guest sizes are unknown. The owner may want to ask whether any Hemi SP1 guest is
    large.
- With KS1 on, the margin is only about 0.2 GiB until IT1 (estimated). The claim run here never got
  near it: free + inactive stayed at or above 11.9 GiB.
- On a 24 GB Mac every measurement is cold (ZS11 recycles the measure worker for every proof). That
  adds 38-170 CPU-seconds per job (unmeasured; owner hardware).
- `CPU_PROVER_BYTES` (7.25 GiB) must stay accurate.
  - Not re-measured with the `acde45312` SDK.
  - The sampled SP1 worker (the measure worker with its CPU prover) peaked at 7.53 GiB in the claim run,
    under the old sampler. That is above the 7.25 GiB figure, so it should be re-measured at the gate.
- The CLI's SP1 prewarm is still thrown away by the first benchmark (about 4 s of server start here). A
  TUI `[b]` while mining costs one SP1 server restart, and a busy RISC Zero worker fails the row
  (decision 6).
- **Doc nit, not changed (outside this item):** `evict_idle_siblings`' doc comment says it also returns
  keys "found already gone". It does not.

## Owner steps (owner hardware)

1. **A real 24 GB Mac (decision 9; KS1 stays off on 24 GB until it passes):**
   - `ZKMINER_SP1_METAL=1 zkminer benchmark` with both backends;
   - the claim sim with `ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=3`;
   - record the cold measurement time per job and whether any measurement is refused for more than
     60 s outside a proof.
2. **M1-M4, a plain M5 or M5 Pro:** the same two runs (the arena and the M5 Max-only defaults differ
   there, fork E-W6b-9 to E-W6b-12).

## How to rerun

```bash
S=/Users/user/zkminer/scratch/sp1/W7/ZS13; W=/Users/user/zkminer/zk-miner-wt-sp1-ZS13
source /Users/user/zkminer/env.sh; cd $W
make -f Makefile.mac mac-build-sp1-server SP1_SERVER_TARGET_DIR=$S/sp1-server
make -f Makefile.mac mac-build-sp1-worker
CARGO_TARGET_DIR=$W/target cargo build --offline --locked --release -p zkminer-cli --bin zkminer
CARGO_TARGET_DIR=$W/target cargo test --offline --locked --release -p zkminer-cli --test sp1_metal_claim_sim --no-run
# copy the binaries into $S/home (see "Runs"), then:
$S/tools/claim.sh claim-u2j3 ZKMINER_TEST_SP1_UNCLAIMED=2 ZKMINER_TEST_SP1_JOBS=3
$S/tools/bench.sh bench-both-2
# unit tests
~/zkminer/bin/gpu-run --light -- cargo test --offline --locked -p zkminer-prover --features testing --lib
cargo test --offline --locked -p zkminer-cli --bin zkminer
# Linux / Windows type-check
$S/tools/xcheck.sh x86_64-unknown-linux-gnu $S/logs/xcheck-linux.log -p zkminer-prover -p zkminer-prove-sp1 -p zkminer-cli --all-targets
$S/tools/xcheck.sh x86_64-pc-windows-msvc $S/logs/xcheck-win.log -p zkminer-prover -p zkminer-prove-sp1 --lib --bins
```

## Disk

- About 83 GiB free after the runs (112 at the start).
- **This worktree's `target/` (13 GB) is deleted at merge.**
- `scratch/sp1/W7/ZS13` holds 3.8 GB: the server target `sp1-server/` (3.0 GB), the HOME (APFS clones)
  and the logs. The server target and the HOME can be deleted after the gate. Keep `logs/` and
  `tools/`.
