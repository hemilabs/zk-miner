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
| G1 (`c14a56ea`) | each Mac GPU benchmark runs alone; a stale SP1 level is cleared before the SP1 benchmark; this note and the kit README figures |
| Fix round 1, F1 | per-backend starvation WARN that a quiet spell resets; the 4 GiB cap's room corrected (an open owner item) |
| Fix round 1, G1 | reclaim wait after the clean-level kill; both table outcomes tested; doc fix; README Groth16 range; this note |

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
  the 22.0 GiB proof charge minus the 16.05 GiB measured zkop-mix 2^28 peak with the arena leaves about
  5.9 GiB. **Fix round 1 corrected this:** the trace-heavy guests peak far higher, so for them the
  room is 0.79 GiB, not 5.9. See "Fix round 1" below and the open owner item.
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
  log one WARN, then at most one every 10 minutes. A success resets it. Fix round 1: one per backend,
  and a quiet spell of 5 minutes with no refusal also resets it.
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
(+1). After fix round 1: **399** and **216** (+2 starvation tests; the other changes extend existing
tests), logs `logs/r1-unit-prover.log`, `logs/r1-unit-cli.log`. Logs: `logs/unit-prover-g1.log`, `logs/unit-cli-f1.log`.

| Report check 1 asks for | Test |
|---|---|
| cap per platform | `memory::sp1_measure_cap_is_4_gib_on_every_mac`, `sp1_measure_cap_is_the_default_within_the_budget` (off-Mac rule), `the_operator_can_only_lower_the_sp1_measure_cap`, `the_platform_cap_follows_its_own_rule` |
| the charge function | `memory::the_sp1_measure_charge_adds_the_cpu_prover_only_on_a_cold_mac_worker`; `dispatcher::every_sp1_measure_charge_uses_the_charge_function` (all three sites, and the derivation's room-making is macOS + SP1 only) |
| eviction planner: smallest set, SP1 server last, never the caller, all-or-nothing | `dispatcher::the_mac_sp1_measure_plan_takes_the_smallest_set_and_the_sp1_server_last` (incl. the critique's {sp1 11.3, risc0 2.5}, need 7, avail 6 → risc0 only) |
| busy measure worker does not block the GPU-worker eviction; no wait when nothing was evicted | `dispatcher::a_busy_measure_worker_does_not_block_the_benchmark_eviction`, `a_busy_other_backend_worker_fails_the_benchmark`; on a pool: `sp1_metal_coexist_tests::metal_benchmark_alone_on_a_stub_pool` (< 1 s with nothing up, a held other slot fails typed) |
| state-file reset rules | `dispatcher::the_sp1_benchmark_level_reset_rules` (live/dead writer × paused / 2^27 / 2^28 / none / forced / 24 GB), `the_2p28_table_fit`; on a pool with a real file: `sp1_metal_coexist_tests::a_stale_sp1_level_is_cleared_before_a_benchmark` (dead-writer paused record removed, 2^28 kept; fix round 1: 2^27 cleared where 2^28 fits and kept where it does not, whatever the test env's budget, and a forced tier never reset) |
| both benchmark functions call the new helper | `dispatcher::both_benchmark_paths_run_alone_on_a_mac` (order: busy marker < helper < slot lock and reservation; slot lock < level clean < idle tier and `ensure_alive`; both `cfg(macos)`) |
| Mac cap ≤ 2^28 charge minus the measured peak | `memory::the_mac_measure_cap_room_under_the_proof_charge` (fix round 1, was `…_fits_under_the_proof_charge`): holds for zkop-mix (22.0 − 16.05 = 5.95 ≥ 4; 24 GB tier 19.25 − 15.12 = 4.13 ≥ 4); does **not** hold for ecdsa-verify (22.0 − 21.21 = 0.79 < 4), and the test pins that gap |
| starvation WARN | `run::tests::measure_starvation_warns_after_five_minutes_then_every_ten`, `measure_starvation_is_reset_by_a_quiet_spell`, `measure_starvation_is_tracked_per_backend` |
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
both runs (12.05 s in fix round 1's run). The kit README's SP1 speed bullet now gives these figures
(12.0 s, 4.15-4.17 M c/s, Groth16 13.4-14.1 s idle and 18.7 s once on a busy Mac, server + helper
21.1-21.2 GiB), and it gains one sentence on the 4 GiB Mac measurement limit. That
recheck was ZS10's hand-off. The W4b gate note keeps its 18.52 s as history.

**Superseded (ZS14, 2026-12-01).** Check 4's SP1 expectation is now **11.3 s at 2^28** (±5 %), the
W7 gate's figure for the W7 server (11.300 s, fork PLAN E-W7-3). The KS1 re-gate measured medians of
11.31-11.33 s, which sat outside ±5 % of 12.0 s on the fast side (SP1-KS1-REGATE.md, check 4). The
12.0 s figures in this note stay as the record of what was measured here (SP1-ZS14.md).

| # | Check | Status in this item |
|---|---|---|
| 1 | Unit tests | **Ran**: all listed above pass |
| 2 | Claim sim UNCLAIMED=2 JOBS=3, default cap, no refusal > 60 s outside a proof | **Ran, pass**: no refusal at all (both backends installed, programId derived) |
| 3 | Claim sim with both backends, 3 SP1 + 1 RISC Zero job; no SP1 measurement evicts the SP1 server | **Partly**: both backends installed and no measurement evicted the SP1 server, but `sp1_metal_claim_sim` has no RISC Zero job. Gate phase |
| 4 | `zkminer benchmark` 3×, rc 0, both rows, SP1 ±5 % of **12.0 s**, no pause or memguard action, no overlap | **3 runs on this branch** (two before fix round 1, one after it): all rc 0, both rows, 12.00 / 12.00 / 12.05 s, no pause, no memguard action. Overlap is 0 in runs 2 and 3 (run 1's sampler is not usable, above). The gate phase repeats it after IT1 |
| 5 | TUI `[b]` with SP1 warm, and right after RISC Zero proving | Not run (interactive). Gate phase. It is the only run that reaches `sp1_benchmark_clean_level`'s kill of a live worker (and the reclaim wait fix round 1 added after it): confirm the SP1 row lands at 2^28 |
| 6 | A benchmark followed by a claim | Not run in one process. Gate phase |
| 7 | A 4 GiB guest at 2^28 peaks ≤ 22.0 GiB; a ~5 GiB guest refused then skipped | Not run (needs a large-memory guest). Gate phase. Fix round 1: use a guest that holds 4 GiB **and** has a heavy (ecdsa-like) trace, not a memory-only guest. By the figures below it is expected to exceed 22.0 GiB, which is the open owner item |
| 8 | 30-minute SP1-only soak, no starvation WARN | Not run. Gate phase. Fix round 1 makes a single late refusal after a quiet spell no longer WARN at once |
| 9 | 24 GB Mac | Owner hardware (below) |

Decision 8: run the full 9-check re-gate after IT1 (idle trim) merges. Without IT1, the F1 margin with
KS1 on is about 0.2 GiB (estimated, REPORT.md).

## Fix round 1 (review of `6055e543` + `c14a56ea`)

`sp1-metal-int` had not moved (still `ecf86537`), so nothing was merged; the SP1 fork's `zkminer/metal`
is still `acde45312`, the server binary used before (sha256 `50169e9d…`).

**Major: the 4 GiB cap's room was wrong.** The derivation used zkop-mix's 2^28 peak (16.05 GiB). The
trace-heavy benchmark guests peak far higher at 2^28 with the arena (the `sp1-gpu-server` group's
`phys_footprint`, from the worker's `metal-mem` lines):

| Guest | Peak at 2^28 | Room under the 22.0 GiB charge | Source |
|---|---|---|---|
| zkop-mix | 15.80-16.05 GiB | 5.95 GiB | fork PLAN E-W6b-3; every ZS13 benchmark |
| bigint-mul | 20.40-20.68 GiB | ~1.3-1.6 GiB | review `bench1`, `bench-both-2` |
| ecdsa-verify | **21.21 GiB** (lifetime max) | **0.79 GiB** | `bench-both-1/2`, review `bench1`; fix round 1's run: group 21.18 GiB |

So a guest that uses the whole 4 GiB **and** has an ecdsa-like trace could take the server about
3.2 GiB past its charge, more than the 3 GiB host reserve. This is an estimate from the figures above
(it assumes the guest's pages add to the trace's peak one for one); no such guest was run. Real guests
measured so far use 3-42 MiB, so it has not happened. What changed:
- `memory.rs`: the cap's doc now gives these figures and says 4 GiB does not fit every guest.
- The test is now `the_mac_measure_cap_room_under_the_proof_charge`. It still asserts 4 GiB fits for
  zkop-mix (2^28 and the 24 GB tier), and it pins the gap for ecdsa-verify (room 0.79 GiB, overshoot
  3.21 GiB > the 3 GiB reserve), so a change in the table, the cap or the peaks has to revisit it.
- The cap stays 4 GiB (owner decision 1 is binding). **Owner item:** decision 1 cited the 5.9 GiB
  room. The options are: (a) keep 4 GiB and accept the possible overshoot for a 4 GiB heavy-trace
  guest; (b) a lower Mac cap, at most 0.75 GiB (real guests used at most 42 MiB); (c) charge an SP1
  proof on a Mac its measured guest memory on top of the floor. Re-gate check 7 should use a 4 GiB
  guest with a heavy trace.
  **Resolved:** the owner chose (c) (DECISIONS.md amendment 1b), implemented in ZS13b
  (`SP1-ZS13b.md`).

**Minors fixed:**
- Starvation WARN (`run.rs`): now one `MeasureStarvation` per backend (`MeasureStarvationByBackend`),
  so RISC Zero successes no longer hide SP1 refusals; and a refusal 5 minutes or more after the last
  one starts a new run, so one late refusal neither warns at once nor counts the quiet time. Tests
  `measure_starvation_is_reset_by_a_quiet_spell`, `measure_starvation_is_tracked_per_backend`.
- `sp1_benchmark_clean_level`: after it kills a live SP1 worker it now waits for the memory to come
  back (`wait_for_reclaim`, `BENCHMARK_RECLAIM_WAIT`), so the respawn's start rule does not read the
  memory free before the killed server's pages return. Only when it killed something. Not exercised by
  a run here (the CLI flow never reaches a live degraded worker); re-gate check 5 covers it.
- Its test now covers both table outcomes whatever the env budget: the rule is in
  `sp1_benchmark_clean_level_as(.., forced, fits_2p28)`, which the test calls with fits true and false
  (2^27 cleared / kept, a pause cleared either way, a forced tier never reset).
- `evict_idle_siblings`' doc comment now matches the code.
- Kit README: the Groth16 wrap is a range from three idle runs (13.35, 13.52, 14.07 s) plus the busy
  run (18.67 s), and the SP1 zkop-mix line gives the three medians.

**Not changed (noted above under remaining risks):** `metal_benchmark_alone`'s no-op without both
backends (as designed); `CPU_PROVER_BYTES`; the pre-existing prewarm panic.

**Runs after the fix** (binaries: `zkminer` release sha256 `38ae0dbf…`, `sp1_metal_claim_sim`
`51962995…`, the same `zkminer-prove-sp1` `358fce3c…`, server `50169e9d…`, RISC Zero worker
`0d0ee0fc…`), under exclusive `gpu-run --huge --no-budget`, memguard running, one heavy SP1 process at a
time, no memguard action:
- **Claim sim UNCLAIMED=2 JOBS=3** (`logs/r1-claim-u2j3.*`): PASS, rc 0, 80.3 s. programId derived in
  7.1 s; 2 jobs measured, not claimed; 3 measured (1.0, 7.2, 7.2 s; the last two cold after a proof),
  claimed (simulated), proved (17.0 / 16.7 / 17.0 s wall), each accepted by the pinned v6.1.0 verifier
  with the 3 negative controls reverting. **No measurement refusal**; no measurement evicted the SP1
  server. Peaks: SP1 group 19.08 GiB, SP1 worker group 7.51 GiB, free + inactive low 11.51 GiB.
- **Two-backend `ZKMINER_SP1_METAL=1 zkminer benchmark`** (`logs/r1-bench-both.*`): PASS, rc 0,
  410.8 s, both rows. SP1 started "none -> 2^28"; zkop-mix 12.05 s (4.15 M c/s); Groth16 13.35 s.
  RISC Zero zkop-mix 68.22 s; score 3.36 MzkOP/s. The prewarmed SP1 server was recycled before the
  RISC Zero benchmark (waited 1.4 s). Overlap: **0 samples** with both groups over 1 GiB (RISC Zero
  t 1.0-258.8 s, SP1 t 268.3-406.9 s; `outside_sp1` 0). SP1 group peak 21.18 GiB.
- Unit tests, clippy (no warning in this item's lines, no allow attribute), rustfmt (no diff in this
  item's lines; `dispatcher.rs` keeps its 16 pre-existing diffs), Linux and Windows type-checks rc 0
  (`logs/r1-*`).

### Fix round 1, re-check on the merged tip

`sp1-metal-int` then moved to `5f5c19d0`, which merges this branch and rustfmts three `assert_eq!`
lines in the starvation tests. The branch was fast-forwarded to it. The diff from `86e481e2` (where
the runs above were made) is only inside `run.rs`'s `mod tests`, so the production code is the same.
The claim sim and the two-backend benchmark were therefore not repeated, and their figures above
(claim rc 0, no refusal; benchmark rc 0, both rows, SP1 12.05 s at 2^28) apply to this tip. The SP1
fork's `zkminer/metal` is still `acde45312`. Re-run on `5f5c19d0` (`logs/r1b-*`):
- rustfmt: no new diffs. Per-file `rustfmt --check` counts are equal to base `ecf86537` (run.rs 114,
  dispatcher.rs 16, memory.rs 1, sp1_metal_state.rs 0). The repo has older rustfmt diffs elsewhere.
- unit: `zkminer-prover --features testing --lib` 399 passed, 1 ignored; `zkminer-cli --bin zkminer`
  216 passed (both under `gpu-run --light`).
- Linux cross-check rc 0, 29 warnings (same count as before); Windows cross-check rc 0.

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
  - The sampled SP1 worker group peaked at 7.53 GiB (old sampler), 7.495 GiB (the review's run, own-tree
    sampler) and 7.512 GiB (fix round 1's claim run, own-tree sampler). That group is the measure
    worker with its CPU prover **plus** the prove worker's client (0.44 GiB at its peak in the
    benchmarks), so the measure worker alone is probably under 7.25 GiB, but that is inferred, not
    measured. Not changed here; a per-process measurement at the gate settles it.
- The CLI's SP1 prewarm is still thrown away by the first benchmark (about 4 s of server start here). A
  TUI `[b]` while mining costs one SP1 server restart, and a busy RISC Zero worker fails the row
  (decision 6).
- **Doc nit, fixed in fix round 1:** `evict_idle_siblings`' doc comment said it also returns keys "found
  already gone". It now says it returns only the workers it shut down (the code is unchanged).
- `metal_benchmark_alone` does nothing unless both Metal backends are present (as REPORT.md and
  critique-G1 specify). So with SP1 on Metal and no RISC Zero Metal slot, idle measure workers are not
  recycled before the SP1 benchmark. Decision 5 reads more broadly ("before GPU benchmarks"); noted for
  the owner, not changed.
- The SP1 worker's `sp1-server-prewarm` thread panics once per benchmark after a respawn (the server's
  version probe returns ""). Pre-existing (W4 ZS3 logs show it too), not from ZS13; the warm-up's next
  start succeeds and the rows are unaffected. Seen again in fix round 1's benchmark.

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
