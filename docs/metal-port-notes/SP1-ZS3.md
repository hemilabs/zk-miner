# SP1-ZS3: SP1 on Metal, start-time choice of 2^27 / 2^28 from available memory (Wave 4)

PLAN row (`deps/sp1-metal/sp1-gpu/docs/metal-port/PLAN.md` §6 W4): "Z10 unified-memory single budget;
Z15 Metal-measured SP1 tiers; a SP1 sizing table like `metal_sizing.rs` keyed by GPU working set (from
V3); admission footprint plus 3 GiB reserve; minimum 24 GB tier, **clean refusal on 16 GB** (D2)."
The owner's tier-selection decision of 2026-11-24 adds that zk-miner itself chooses between the 2^27
settings (the 24 GB tier's full settings) and the 2^28 settings (item Z0's row). It chooses from the
memory **available** on the host, and it adapts while running (ZS3d). This item is the start-time
choice.

Inputs:
- E-W3b-4 (sizing figures);
- Z0's note (`notes/Z0.md`, result **FIT**, merged in the fork at `bf7fa259a`);
- ZS2's hand-offs (read available memory after the reaper; the guard ceiling; the measure-worker pool);
- V2's Mach reading (`gnark-ffi` `macos_host::available`);
- D2.

Branch `sp1int/ZS3`, worktree `/Users/user/zkminer/zk-miner-wt-sp1-ZS3`. Round 0 was `8a1eea9` + `7b7da44`
on `sp1-metal-int` @ `b9f6276`. **Fix round 1** first merged `sp1-metal-int` @ `a1684a1` (ZS6) cleanly
(`2bb0d27`), then made the changes below (`40d7142`, `ed9b59b`). **Fix round 2** merged `sp1-metal-int`
@ `a6c34aa` (ZS9; conflict in `main.rs`, both sides kept: `cfb91e4`), made the changes in "Fix round 2",
then merged `sp1-metal-int` @ `70e25b4` (ZS7). **Fix round 3** merged `sp1-metal-int` @ `b01f5ae` (the
first W4 gate report, docs only, clean) and made the changes in "Fix round 3".

Logs and runs:
- round 0: `/Users/user/zkminer/scratch/sp1/W4/ZS3/{logs,runs,tools}`;
- round 1: `/Users/user/zkminer/scratch/sp1/W4/ZS3/r1/{logs,runs,tools}`;
- round 2: `/Users/user/zkminer/scratch/sp1/W4/ZS3/r2/{logs,runs,tools}`;
- round 3: `/Users/user/zkminer/scratch/sp1/W4/ZS3/r4/{logs,runs}` (tools reused from `r2/tools` and
  `review-perf-r3/tools`);
- the reviewers': `review-perf-r1/`, `review-tests-r1/`, `review-perf-r2/`, `review-spec-r2/`,
  `review-tests-r2/`, `review-perf-r3/`, `review-tests-r3/`.

## The rule (after fix round 3)

When the SP1 worker is about to start `sp1-gpu-server-metal`, it reads the Mac, applies one pure rule and
passes the result to the server through Z0's selector `SP1_METAL_TIER_SETTINGS`. The start point is
`build_prover`, **after** `reap_orphaned_gpu_servers` has returned (ZS2's hand-off). The SDK's server
child inherits the selector, and the server reads it once at Setup. The rule takes the setting it can
prove with, largest first, when all three conditions hold. They are the dispatcher's
`memory::can_admit` pair plus ZS2's ceiling:

```
group_peak(s) = server+helper peak(s, budget) + max(worker now, 0.25 GiB) [+ 7.25 GiB if the worker is about to build its CPU prover]
1 live       server+helper peak(s) + (worker's own growth) + 3 GiB reserve (+ margin)  <=  Mach free + inactive + own server's footprint
2 committed  group_peak(s) + RISC Zero groups' footprint + 3 GiB reserve                <=  installed RAM
3 ceiling    group_peak(s)                                                               <=  ZKMINER_WORKER_MAX_FOOTPRINT_BYTES (when set)
RAM < 23 GiB -> refuse, permanent (D2)           budget < 14 GiB -> refuse, permanent (server floor)
2^28 also needs a budget >= 24 GiB               none fits -> refuse: transient for 1 and 2, permanent for 3
forced 2^27: starts past 1, 2, 3 (warning)       forced 2^28: must pass budget, 1, 2, 3 itself (round 3)
                                                 (3 is transient when a fresh worker, without the CPU prover, fits)
```

**At the handshake** (`sp1_usability` -> `metal_tier::static_refusal`) the same rule runs on the Mac's
*best case* (`HostMemory::best_case`). The best case is:
- free + inactive = installed RAM less the wired memory that is macOS's own (Mach's wired total, less
  the wired bytes of zk-miner's workers);
- no RISC Zero worker;
- a fresh worker.

If even that cannot fit 2^27 (`sizing::never_fits`), the worker declines SP1 there, permanently and
with the numbers. The same holds for D2, a budget below the floor, a ceiling under every setting's
group peak, and a malformed `SP1_METAL_TIER_SETTINGS` (round 2). Free + inactive can never exceed RAM
less the wired pages, so the refusal is never wrong for as long as macOS's wired memory does not shrink.
An operator's forced `2^27` passes the never-fits and ceiling checks (round 2), with a warning;
D2, the budget floor and a malformed value decline whatever the operator says. A forced `2^28` is
declined when the best case does not fit 2^28 itself (budget below 24 GiB, ceiling, RAM, or never
enough free; round 3). The verdict is the pure `metal_tier::handshake_verdict`.

**A forced `2^28`** (round 3, owner-side choice after the W4 gate: zk-miner's admission is the guard,
because the server accepts 2^28 at any budget). At a server start `decide` refuses it wherever
`forced_2p28_misfit` (= `sizing::misfit(m, 2^28, growth, 0)`, the rule's own conditions) finds a
reason: **permanently** for a budget below 24 GiB, or a ceiling that even a fresh worker's 2^28 group
passes; **transiently** for memory (1, 2) and for a ceiling only this worker's CPU prover passes; and
transiently without a full reading (it cannot be checked; a budget read on its own below 24 GiB is
still permanent). It never falls back to 2^27 behind the operator's back: the message says "set 2^27
or auto". A worker holding its CPU prover drops it before a forced-2^28 start when that is what keeps
2^28 out (`cpu_prover_blocks_start(m, true)`). A forced `2^27` keeps the round-2 contract (it starts
through a shortage, bounded by ZS2's guard), so a 24 GB Mac can still be measured through the worker.

**The CPU prover** (round 2). Since ZS9, `Execute` / `ProgramId` on macOS never start a server; they
may start the background prewarm. Before a proving worker builds its CPU prover there,
`metal_tier::cpu_prover_coming` flags it, under the same lock as the start-time choice:
- a server start decided from then on counts the CPU prover's 7.25 GiB as growth in all three
  conditions (`sizing::choose_with_growth`), until the next command arrives or the worker's footprint
  holds it;
- a server that is up or starting and was chosen without it is checked with that growth. When the two
  do not fit together, the worker ends that server **between jobs** (`retire_server`, a planned
  restart) and answers the CPU command, instead of refusing it. A refusal there reached the dispatcher's
  `Execute` path as an untyped error, which blacklists the job (review round 2).
- Before a `Prove` / `Benchmark` server start, a worker that holds its CPU prover drops it when no
  setting fits with it and one would without it (`cpu_prover_blocks_start`). It is rebuilt by the next
  CPU command (seconds).

The pure functions are in `crates/zkminer-prover/src/sp1_metal_sizing.rs`: `choose(&HostMemory,
margin)`, `choose_with_growth(&HostMemory, growth, margin)`, `misfit(&HostMemory, setting, growth,
margin)`, `never_fits`, `Refusal::permanent_for(&HostMemory)`, `HostMemory::{need, committed,
group_peak, best_case}`. `margin` is ZS3d's hysteresis. The worker side's pure functions are
`metal_tier::{decide, handshake_verdict, pending_growth, cpu_prover_misfit, cpu_prover_blocks_start}`.

The figures (`Setting::peak_bytes`, `WORKER_BYTES`, `CPU_PROVER_BYTES`) are the largest measured,
rounded up to a quarter GiB. Since round 3 each server + helper figure is the maximum of the setting's
**compressed-phase** peak (server alone) and its **Groth16-phase** peak (server + helper, sampled
together), over every measurement on record: Z0's, V8's and the W3b gate's, ZS3's rounds 0-2 and the
ZS3 reviews r1-r3. The Groth16 phase is the larger in every row. They are **not upper bounds**: the Groth16 helper sizes its Go heap from
the memory free at that moment, so a run with more free memory than any measured one can pass them
(see "Assumed"). ZS2's footprint guard, not this table, bounds such a run.

| Term | Budget | Compressed phase (server) | Groth16 phase (server + helper) | Figure |
|---|---|---|---|---|
| server + helper, `2^28` | 28.08 GiB | Z0 footprint 20.0-20.6 GiB; ZS3 runs 12.0-12.41 | **21.74 GiB** (r1 `exec28-footprint1`), 21.69 (r1 `exec28`, helper Go heap 15 GiB), 20.07-20.40 (r1, review-perf-r2), 19.83 / 19.84 (review-perf-r3 `o-kill18`, `p-auto`); Z0 sampled 19.5-20.6 | **21.75 GiB** (unchanged; covers all) |
| server + helper, `2^27` | 28.08 GiB | Z0 15.87-16.10 GiB; ZS3 runs 11.0-12.06 | **20.01 GiB** (review-perf-r3 `x-exec`, server 5.8 + helper 14.2-14.7), 19.84 (`m-hog5`), 19.65 (`m-hog5b`), 19.64 (review-perf-r1 `run1`), 19.45 (r1 `e3-avail23`), 19.29 (r1 `prove27`), 18.0-18.79 (review-perf-r2); Z0 sampled 18.3-19.0 | **20.25 GiB** (was 19.50; round 3) |
| server + helper, `2^27` | 16 GiB | V8 / W3b gate 15.23 GiB | **18.84 GiB** (r1 `prove27ws16`, heap 12 GiB), 18.04 (r1), 18.06 (r2 `p2-24gb-forced27`); V8 / W3b gate 18.2 | **19.00 GiB** (unchanged; covers all) |

Between a 16 and a 28.08 GiB budget the 2^27 figure is the 28.08 GiB one: the W4 gate's 2^27 run at a
22.00 GiB budget peaked at 18.18 GiB (summed `ps` RSS of the whole group), under it.
| worker, no CPU prover | any | **54-55 MiB** (release, Hello then Prove, 8 runs) | **0.25 GiB** |
| worker's CPU prover (Execute / ProgramId) | any | **7.16 GiB** (r1 `exec28`, release); 7.11 GiB (review run1) | **7.25 GiB** |

The lines that follow on this Mac (36 GiB RAM, 28.08 GiB budget, fresh worker) are:
- **2^28: 25.00 GiB free + inactive**, and 25.00 GiB committed;
- **2^27: 23.50 GiB** (22.75 before round 3).

On the 24 GB tier (16 GiB budget) 2^27 needs **22.25 GiB**. Z0 reported **FIT** for 2^28, so both rows
are live.

## Fix round 3: findings and what was done

Review round 3 left one major finding (perf; also in the first W4 gate report,
`docs/metal-port-notes/SP1-W4-GATE.md`, `b01f5ae`), with the owner-side choice given in the task: keep the
full 3 GiB reserve.

| # | Finding | What was done |
|---|---|---|
| 1a | **The 2^27 figure (19.50 GiB at 28.08 GiB) is below measured group use at 2^27** (`review-perf-r3/runs/`: 20.01 `x-exec`, 19.84 `m-hog5`, 19.65 `m-hog5b`), so the reserve shrank to about 2.5 GiB at the boundary (major) | Fixed. `Setting::peak_bytes(Pow27)` above a 16 GiB budget is now **20.25 GiB** (81 quarters): the largest measurement, 20.01, rounded up to a quarter GiB. Recomputed from the reviewers' sample files: per-sample server + helper maxima `x-exec` 20.01 (its Prove ran on the 2^27 server started after the Execute; the first 2^28 server was ended for the CPU prover), `m-hog5` 19.84, `m-hog5b` 19.65, all 2^27 per their `Metal tier settings:` lines. Lines on this Mac: 2^27 **23.50 GiB** free + inactive (was 22.75), 2^28 unchanged 25.00. |
| 1b | Every figure = max(compressed phase, Groth16 phase) over all measurements on record | Done, and stated in `peak_bytes`'s doc table and here (table above, now with a column per phase). Every `*.samples` file under `scratch/sp1/W4/ZS3/` (rounds 0-2, reviews r1-r3) was rescanned for per-sample server + helper maxima and server-alone maxima, and joined with Z0's, V8's and the W3b gate's figures. The Groth16 phase is the larger everywhere; the compressed phase peaks at 20.6 GiB (Z0, 2^28), 16.10 (Z0, 2^27), 15.23 (V8, 16 GiB). **2^28's 21.75 still covers every measurement** (largest 21.74, r1 `exec28-footprint1`; 21.69 `exec28`; review r3 19.83-19.84). **2^27 at 16 GiB, 19.00, still covers** (largest 18.84). Test `the_figures_are_the_measurements_rounded_up` now lists every measurement per row, and checks that the 2^27 figure is 20.01 rounded up. |
| 1c | zk-miner's admission must guard a forced 2^28 below its figure (the server accepts it) | Done (`metal_tier::forced_2p28_misfit`, `forced_2p28_message`; `decide`, `handshake_verdict`, `cpu_prover_blocks_start(m, forced_2p28)`; rule above). A forced 2^28 must pass the rule's own conditions for 2^28: budget >= 24 GiB, ceiling, committed RAM, memory available, with the CPU prover to come counted. Below them it is refused (permanent for the budget and for a ceiling a fresh worker cannot pass; otherwise transient), never silently swapped for 2^27. A forced 2^27 is unchanged. Tests: `the_worker_chooses_unless_the_operator_forces` (tight, short, exactly at the line and a byte below, a 16 GiB budget, CPU prover growth, ceilings), `d2_holds_for_a_forced_setting_without_a_reading`, `the_handshake_honours_a_forced_setting` (24 GB Mac declined, this Mac advertised, 12 GiB wired declined with "25.00 GiB free that the 2^28 settings need"), `the_cpu_prover_is_dropped_only_when_it_blocks_the_start`. E2E below. |

Also changed: test inputs that sat between the old and new 2^27 lines (23.0 GiB available, 30 GiB with
the CPU prover to come, the RISC Zero committed sums, the best-case figures) were moved to the new
lines; comments naming 19.25 / 22.75 were updated.

## Fix round 1: findings and what was done

| # | Finding (severity) | Done |
|---|---|---|
| 1 | **24 GB never fits; the refusal never ends and is not clean (major)** | **Clean half: fixed.** The handshake now declines a Mac whose best case cannot fit (`Refusal::NeverFits`, permanent, `WORKER_DECLINED`). E2E `e8-24gb`: a simulated 24 GiB Mac with this Mac's 2.07 GiB of macOS-wired memory is declined at Hello: "can never have the 22.25 GiB free … at most 21.93 GiB can be free". **Working half: PENDING OWNER** (see "Owner decision needed" below). Arithmetic with the measured figures: a 24 GB Mac needs 22.25 GiB free + inactive, which only a Mac with at most 1.75 GiB wired and nothing active could ever have. |
| 2 | **Admission leaves out the worker's own memory (7 GiB CPU prover) (major)** | Fixed. The worker term is in all three conditions, measured. Round 1 showed the 7 GiB is the CPU prover built by `Execute` / `ProgramId`: a Prove-only worker stays at 54-55 MiB (8 runs). That growth is now charged where it happens (`cpu_executor_fits`), and a worker that holds it is charged its real footprint (`worker_held`). The ceiling (condition 3) compares the **whole** group, worker included. E2E `e2-exec-auto`: with 2^28 running, the Execute was refused (`ResourceExhausted`: 32.22 GiB needed, 31.02 usable), and the Prove that followed completed at 2^28. |
| 3 | RISC Zero footprint subtracted from free + inactive: double count, note misattributed it (minor, raised twice) | Fixed. The subtraction is gone. The RISC Zero groups count in condition 2 (against RAM), as `can_admit`'s `fits_committed` counts in-flight claims. The owner lists the RISC Zero worker among what reduces availability; condition 1 sees its active and wired pages through free + inactive. Test `risc0_holdings_count_against_ram_once` covers the reviewer's example (4 GiB held, 26 GiB available): it is now 2^28, where round 0 refused. |
| 4 | No reading -> start 2^27 unchecked (minor, raised twice) | Fixed. Without a reading the worker refuses (transient, "could not read … retry, or set SP1_METAL_TIER_SETTINGS"). Only an operator's explicit `2^27` / `2^28` starts a server then. |
| 5 | E-W1-5 not closed (minor) | Closed here (see "E-W1-5"). |
| 6 | Ceiling check compares only server + helper (minor, raised twice) | Fixed: `group_peak` includes the worker (finding 2). Test `the_footprint_ceiling_bounds_the_whole_group`. |
| 7 | Permanent refusals other than RAM only at `build_prover`; SP1 advertised, then every job fails (minor) | Fixed. `static_refusal` at the handshake covers D2, the budget floor, the ceiling and never-fits. E2E: `e5-ram16` (D2), `e10-ceiling18` ("ceiling 18.00 GiB … below … 19.75 GiB: server, Groth16 helper and worker") and `e8-24gb`: all three declined at Hello. |
| 8 | `set_var` SAFETY comment wrong; worse for ZS3d (minor, raised three times) | Fixed as far as std allows, with an honest comment. `metal_tier::prepare_environment()` runs in `main` before the first thread (ZS2's guard). It reads the operator's value and gives the variable a value of at least four bytes (`auto` when unset). Every later `set_var` therefore overwrites an existing value with one no longer than it: no new environment entry, so the environment array is not reallocated. The SAFETY comment states what holds: std's lock covers Rust readers. It also states what is assumed: BSD `setenv` copies a value that fits in place, not re-verified against Apple's source. Nothing else in the process reads this variable. |
| 9 | Forced warning says "memory" when the budget decides (minor) | Fixed (`forced_warning`, test `the_forced_warning_names_the_reason`). E2E `e7-forced28-ws16`: "SP1_METAL_TIER_SETTINGS=2^28 set by the operator, although the working-set budget (16.00 GiB) is below the 24 GiB 2^28 is measured from, so it runs unmeasured; the rule would start 2^27". |
| 10 | Simulation overrides live in release; RAM one bypasses D2; Makefile refuses an indented line (minor) | Fixed. Both overrides can only **lower** the real figure (`lowered`, test `simulations_only_lower_the_figures`). E2E `e6-ram64-avail12` logged RAM 36.00 GiB with `HOST_RAM=64G`. `Makefile.mac` reads `^[[:space:]]*tier-settings=`, checked by shell on 4 inputs (indented accepted; `2^27,auto` and `#tier-settings=` refused). |
| 11 | Log line says "measured group peak", a table constant without the worker (minor) | Fixed. The line now reads "table figures: server and Groth16 helper 21.75 GiB, worker 0.25 GiB, 25.00 GiB needed of 29.08 GiB usable", and the memory line lists both conditions per setting. |
| 12 | Design consequences recorded as hand-offs (transient refusal -> plain error; 24 GB; double count) (minor) | Double count fixed (3); 24 GB: see 1; the transient refusal is still `Internal` at Prove. Hand-off to ZS4 / ZS11 below. |

## Fix round 2: findings and what was done

| # | Finding (severity) | Done |
|---|---|---|
| 1 | **An operator's forced setting cannot pass the handshake's NeverFits / CeilingTooLow decline (major, raised twice)** | Fixed. `handshake_verdict(operator, host_ram, best, origin)` (pure) lets a forced `2^27` / `2^28` through `NeverFits` and `CeilingTooLow` with a warning ("advertising SP1 only because the operator set …"), as `decide` does at a start. D2, the budget floor and a malformed value still decline. Test `the_handshake_honours_a_forced_setting`. E2E with the round-2 release worker: `h1-24gb-auto` declined (variant 8, "at most 21.91 GiB can be free", 2.09 GiB wired); `h2-24gb-forced27` **advertised** (variant 0); `p2-24gb-forced27` (simulated 24 GiB RAM, 16 GiB budget, forced 2^27): server `"24 GB (minimum target)"`, Groth16 **proof** (variant 4, 26.9 s). `h3-ceiling19-auto` declined, `h4-ceiling19-forced27` advertised and started 2^27 with the ceiling warning. The note's override contract and owner step 1 now hold. |
| 2 | **D2's 24 GB minimum not delivered; 19.00 GiB measured on a 36 GB Mac (major)** | **PENDING OWNER** (unchanged decision, below). Now measurable through the product: with (1), owner step 1 runs on a real 24 GB Mac with `SP1_METAL_TIER_SETTINGS=2^27`. `p2` is the same run on this Mac with simulated figures: group peak 18.12 GiB (server + helper 18.06), helper Go heap limited to 12 GiB (the fork logged 4.56 GiB available at Groth16). That is this Mac's memory, not a 24 GB Mac's, so the 19.00 GiB figure is kept. |
| 3 | Invalid `SP1_METAL_TIER_SETTINGS` advertised, then every job declined (minor, raised twice) | Fixed: declined at Hello, before any memory reading. `h5-bad-selector`: variant 8 "SP1_METAL_TIER_SETTINGS=\"2^29\" is not one of 2^27, 2^28 or auto". |
| 4 | No reading + forced -> D2 not applied (minor) | Fixed. `decide` takes a `Reading` with RAM and budget on their own; D2 and the floor refuse from them when the full reading fails. Test `d2_holds_for_a_forced_setting_without_a_reading`. |
| 5 | CPU-prover refusal (`ResourceExhausted`) blacklisted by the dispatcher's Execute path (minor) | Fixed in the worker; no dispatcher change. The refusal is gone: a server that does not fit beside the CPU prover is ended between jobs and the CPU command answered (above). E2E `p1b-exec-then-prove`: 2^28 prewarm up; Execute -> "ending this worker's server before its CPU prover is built" -> Execute **answered** (variant 5, 5.04 s); the next prewarm counted the CPU prover ("29.97 GiB needed for the 2^27 settings", 26.84 usable) and started none. The dispatcher's untyped `cycle measurement failed` mapping stays a ZS4 / ZS11 hand-off for any other Execute failure. |
| 6 | Execute / ProgramId start the server at growth 0, pick 2^28, then refuse; misleading "retry" text (minor, raised twice) | Fixed by (5) and by `choose_with_growth`: since ZS9 those arms start no server themselves, and a start decided while a CPU prover is coming counts it. Test `a_start_beside_the_cpu_prover_counts_it` (30.88 GiB usable: 2^28 alone, 2^27 with the CPU prover); `the_cpu_prover_to_come_is_counted`. The "retry" message for the worker's own server no longer exists. |
| 7 | `RISC0_METAL_MAX_WORKING_SET_BYTES` (the kit's RISC Zero cap) declines SP1 under a message naming only the SP1 variable (minor) | Fixed. A budget refusal names where the budget was read (`budget_origin`): "[budget read from RISC0_METAL_MAX_WORKING_SET_BYTES=4G, the RISC Zero cap, which the SP1 server also reads while SP1_METAL_MAX_WORKING_SET_BYTES is unset: set SP1_METAL_MAX_WORKING_SET_BYTES to give SP1 its own budget]". `h6-alias4g`. Kit docs: `packaging/macos/README.md` gains a paragraph (additive). Test `the_budget_origin_names_the_variable_read`. |
| 8 | Ceiling refusal permanent when only this worker's CPU prover causes it (minor) | Fixed: `Refusal::permanent_for(&m)` makes `CeilingTooLow` transient when a fresh worker fits under the same ceiling; the message says so. Tests in `a_24_gb_mac` and `a_ceiling_misfit_from_the_cpu_prover_is_transient`. |
| 9 | 2^27 figure is not an upper bound (minor) | Documented as such in `peak_bytes` and here; not raised (a raise would be an estimate). Bounded at run time by ZS2's guard. Round 3 raised it to 20.25 GiB from the review's measurements (not an estimate). |
| 10 | `lib.rs` moved `pub mod worker;` (minor) | Fixed: the only `lib.rs` change is now the one `pub mod sp1_metal_sizing;` line (rustfmt does not reorder it). |
| 11 | Measure pool (2 x 7 GiB) blocks SP1 starts on a 36 GB Mac (hand-off) | Kept on ZS11's checklist (hand-offs). |
| 12 | E2E binary older than the committed sources (minor) | The round-2 release worker was rebuilt by `make -f Makefile.mac mac-build-sp1-worker` from the round-2 tree after its last code edit (19:31); every round-2 E2E run used that binary or the 19:29 one, whose code differs only in comments and in a malloc call that was added and removed again (see "Verified"). |

Also in round 2: under a simulated smaller RAM, the available figure is capped at that RAM (`p2`
logged 26.85 GiB available on a "24 GiB" Mac before the cap).

### Owner decision needed: the 24 GB tier (D2)

D2 says the 24 GB tier is the minimum target and is meant to work. With the measured figures and the
rule as specified ("peak plus the 3 GiB reserve fits in available memory"), it does not fit. A 24 GB Mac
at its 16 GiB budget needs 19.00 GiB (server + helper) + 0.25 GiB (worker) + 3 GiB = **22.25 GiB free +
inactive**. Free + inactive is at most RAM less wired. macOS wired 2.07-2.31 GiB on this Mac during round
1 (`vm_stat`), and active pages (macOS, the desktop, the dispatcher) come on top. A 24 GB Mac therefore
reaches 22.25 GiB only with at most 1.75 GiB wired and essentially nothing active.

The worker now declines such a Mac cleanly at the handshake when its own best case says so. It no
longer advertises SP1 and fails every proof. Making the tier work needs one of these:
- (a) take the 3 GiB reserve against total RAM (condition 2 already does), not on top of free +
  inactive. 24 GB would then need 19.25 GiB free + inactive;
- (b) a smaller 24 GB-specific reserve;
- (c) raise the minimum to 32 GB.

Each changes the rule the plan states, so it is not made here. With (a), this Mac's lines would drop to
22.00 / 19.75 GiB. The constant is `RESERVE_BYTES`, used in `HostMemory::need`.

A 24 GB Mac has never been measured (ZS12). Its wired figure, its typical free + inactive and the
Groth16 helper's peak there are owner hardware. The 19.00 GiB figure was measured on this 36 GB Mac,
where the helper's Go heap was sized from the memory then free (12 GiB); on a 24 GB Mac the helper may
size it lower, so the figure may be high there. Since round 2 the owner can measure it through the
worker with `SP1_METAL_TIER_SETTINGS=2^27` (owner step 1), which the handshake no longer declines.

### E-W1-5 (closed for ZS3)

E-W1-5 says: "Until ZS3 sets `SP1_METAL_MAX_WORKING_SET_BYTES`, the product default budget sits at
memguard's kill line, with no host reserve at allocation." **ZS3 deliberately does not set the budget.**
The server keeps `recommendedMaxWorkingSetSize` (or the operator's value), and the host reserve is
enforced in two places instead:
- **at start**, by the admission above (the 3 GiB reserve on top of the whole group's measured peak,
  live and committed);
- **in flight**, by ZS2's footprint self-cap (`ZKMINER_WORKER_MAX_FOOTPRINT_BYTES` = RAM - 3 GiB from the
  dispatcher).

Lowering the budget would move the server off the rows whose footprints Z0 and this item measured (all
at the device budget, or at 16 GiB for the 24 GB tier), so the table would no longer describe what runs.
A budget-level reserve, if wanted, is a new measured row (PAR8 / owner).

## What changed

Round 0 and round 1 together, relative to `sp1-metal-int`:

| File | Change | Linux / Windows |
|---|---|---|
| `crates/zkminer-prover/src/sp1_metal_sizing.rs` (**new**, std only) | The table (`Setting::{Pow27, Pow28}`, `peak_bytes`, `min_working_set`, `selector`). `WORKER_BYTES`, `CPU_PROVER_BYTES`. `HostMemory` (adds `worker_held`; `usable`, `worker_peak`, `group_peak`, `need`, `committed`, `best_case`). `Refusal` (adds `NeverFits`, `TooMuchCommitted`; the shortage variants name their setting; `permanent_for`, round 2). `misfit`, `choose`, `choose_with_growth` (round 2), `never_fits`. `Setting::from_operator`, `working_set_budget`, `parse_bytes`, `server_takes_tier_settings`. **17 unit tests.** Shared with the worker by `#[path]` (no dead-code allowance). | A pure module, compiled everywhere as `metal_sizing.rs` is; nothing outside macOS calls it. |
| `crates/zkminer-prover/src/lib.rs` (**shared, additive**) | `pub mod sp1_metal_sizing;` | — |
| `crates/zkminer-prove-sp1/src/metal_tier.rs` (**new**, `cfg(target_os = "macos")` via its `mod`) | Readers: `mach_vm_bytes` (free + inactive **and wired**, `host_statistics64`); `recommended_working_set`; `held_now` (RISC Zero groups' footprint, this worker's footprint, its server group's, and their wired bytes, via `proc_pid_rusage` V4); `read_host_memory` (overrides only lower; available capped at RAM); `budget_origin`. `handshake_verdict` (pure) / `static_refusal` (handshake). `prepare_environment` (startup). `decide(operator, Reading)` (pure). `forced_warning`. `choose_for_server_start` (records the chosen setting under the shared lock). Round 2: `cpu_prover_coming` / `command_arrived` / `server_ended` / `pending_growth` / `cpu_prover_misfit` (the CPU prover beside a server), `cpu_prover_in_the_way` / `cpu_prover_blocks_start` / `without_cpu_prover` (dropping it before a start). **19 tests** (one is the ignored stand-in of another). Round 3: `forced_2p28_misfit`, `forced_2p28_message`, the forced-2^28 guard in `decide` / `handshake_verdict`, `cpu_prover_blocks_start(m, forced_2p28)`; four tests extended. | Not compiled. |
| `crates/zkminer-prove-sp1/src/main.rs` | All `#[cfg(target_os = "macos")]` hunks:<br>- `mod metal_tier` and `#[path] mod sp1_metal_sizing`;<br>- `main`: `metal_tier::prepare_environment()` before `start_guard`;<br>- `build_prover`: choose after the reaper; `server_ended()` when the SDK's build fails after it (round 2: the build result is returned rather than `?`-ed, the same on every OS);<br>- `sp1_usability`: `static_refusal()` (was `host_ram_refusal()`);<br>- round 2: the worker loop calls `command_arrived()` per command; the `Execute` and `ProgramId` arms' macOS block calls `make_room_for_cpu_prover` before `start_prewarm` (the round-1 `cpu_executor_fits` check, dead on macOS since ZS9, is gone); `Prove` and `Benchmark` call `release_cpu_prover_in_the_way` before `get_prover!`; `retire_server`, `end_server_processes` and a device-failed prewarm call `server_ended()`;<br>- merge with ZS9: `mod server_lifecycle` and `apply_server_prewarm_env()` kept beside ZS3's lines;<br>- `apply_sp1_worker_tuning`: on macOS returns at once (round 0, Z10);<br>- the test listing of the Metal server is Z0's. | The cfg hunks are compiled out; `cfg!(target_os = "macos")` is false there, so the tuning runs as before. |
| `crates/zkminer-prove-sp1/src/metal_device.rs` | `missing_capabilities` also wants `tier-settings=` with `2^27` and `2^28` (round 0). | Not compiled. |
| `crates/zkminer-prover/tests/sp1_metal_kill_switch.rs` (**shared, additive**) | The stand-in's `--capabilities` gains `tier-settings=…` (round 0). The spawned worker gets `SP1_METAL_MAX_WORKING_SET_BYTES=24G` (round 1), because the handshake now declines `gpu-run --light`'s 2 GiB budget. | The test is macOS-only and ignored by default. |
| `Makefile.mac` (**kit script, additive**) | `mac-build-sp1-server` refuses a server without `tier-settings` (2^27, 2^28); the line may be indented (round 1). | macOS kit only. |
| `packaging/macos/README.md` (**kit doc, additive**, round 2) | One paragraph: the SP1 prover reads `RISC0_METAL_MAX_WORKING_SET_BYTES` while `SP1_METAL_MAX_WORKING_SET_BYTES` is unset, needs 14 GiB, and how to cap RISC Zero only. | macOS kit only. |

Not changed:
- `Cargo.toml` / `Cargo.lock`: no new crate.
- `dispatcher.rs`.
- `.github/workflows`: the TEMPORARY CI skip lines are kept.

There is no clippy allow attribute.

**Operator override:** `SP1_METAL_TIER_SETTINGS=2^27|2^28` forces that setting, with a warning that names
the reason it would not be chosen, at the handshake and at every server start (round 2: the handshake
honours it too). Round 3: a forced `2^28` is started only where 2^28 fits its own figures (above). D2 and the budget floor still refuse, also without a full memory reading (round 2).
`auto`, empty or unset lets the worker choose. Any other value is a permanent refusal, now at the
handshake (round 2).

**Z10 (unchanged from round 0):** on macOS the worker does not apply its CUDA host/VRAM tuning
(`apply_sp1_worker_tuning`). Its scaled `SP1_WORKER_*` counts would override the measured rows.

## Verified vs assumed

**Verified on this Mac** (real release worker at `bf7fa259a`, real Z0 server, Groth16 circuit, Hello
then [Execute] then Prove fibonacci Groth16, scratch HOME, `phys_footprint` of each group member every
0.25 s through `proc_pid_rusage`):
- the figures in the table;
- the choice, the log lines, and the value arriving in the server (its own `Metal tier settings:` line);
- round 2: ending a 2^28 server for the CPU prover and answering the Execute; the next start counting
  the CPU prover; dropping a held CPU prover before a Prove start;
- the handshake declines for D2, the ceiling, never-fits, a malformed selector and the RISC Zero
  budget alias, and a forced setting passing never-fits and the ceiling (round 2);
- round 3: a forced 2^28 declined at the handshake for a 16 GiB budget, advertised and started at
  28 GiB, and refused (transient, no server started, no `WORKER_DECLINED`) at a Prove with 20 GiB
  available;
- the transient refusal with no server started;
- overrides that cannot raise.

The `footprint(1)` tool rounds to whole GB above 10 GB. The first three runs used it, and their figures
(`r1/runs/*-footprint1.*`) are superseded by the exact `proc_pid_rusage` reruns.

**Assumed / not measured:**
- **The guest.** Every round-1 proof is fibonacci, a small guest. The Groth16 phase is guest-independent
  and is where these runs peak (server 5.2-5.9 GiB + helper 14.1-16.3 GiB). The compressed phase is
  guest-dependent: Z0 measured zkop-mix at 20.55 GiB server max for 2^28, under the 21.75 figure.
  A heavier guest's compressed phase has not been measured through this worker.
- **The gnark helper's heap.** It sizes its Go heap from the memory available at Groth16 (12, 14 or 15
  GiB seen), so the Groth16 phase follows the memory left. A 2^27 run whose helper sees about 17 GiB
  free would reach about 21.7 GiB like `exec28`'s 2^28 run, above the 20.25 figure (an extrapolation). The helper takes
  only what is free, so that excess comes out of available memory, not out of the reserve. Against a
  tight ceiling it could matter.
- **Budgets other than 16 and 28.08 GiB.** The figures above 28.08 GiB, and between 16 and 28.08 GiB for
  2^27, are the 28.08 GiB ones (ZS12).
- **Sampling.** The 0.25 s sampling can hide a shorter spike. The quarter-GiB rounding and the reserve
  are the margin.
- **Wired memory.** `static_refusal` takes the wired figure at the handshake as macOS's own, less
  zk-miner's workers' wired bytes. A Metal app of another program holding wired memory at that moment
  would make the bound lower than it can be. The refusal is then permanent for that worker's life (the
  dispatcher respawns workers). Not seen here: macOS wired was 2.07-2.31 GiB.
- **The `setenv` in-place copy.** That macOS's `setenv` copies a value in place when it fits is the BSD
  behaviour, not re-verified against Apple's source.
- **Dropping the CPU prover** (round 2) frees only part of it at once: in `p1b` the worker's footprint
  fell from 7.11 to 5.63 GiB in the 56 ms before the next reading (malloc keeps freed small blocks for
  reuse). `malloc_zone_pressure_relief` returned 0 bytes in a unit experiment on this macOS, so it was
  not kept. `without_cpu_prover` assumes the whole CPU prover is freed, so the start after a drop may
  still refuse (it did in `p1b`: 22.03 GiB usable, 22.50 needed). The real remedy is a fresh worker
  (hand-off to ZS3d / ZS11).

## Tests and gates, round 3 (M5 Max 36 GB, macOS 27.2; memguard running)

Logs in `/Users/user/zkminer/scratch/sp1/W4/ZS3/r4/logs`, runs in `r4/runs`. Disk before the builds: 63 GiB
free on `/System/Volumes/Data`.

| Gate | Command | Result |
|---|---|---|
| Shared table, unit | `cargo test -p zkminer-prover --lib sp1_metal_sizing` | **17/17 pass**. |
| Host lib suite | `cargo test -p zkminer-prover --lib` (`unit-prover-lib.log`) | **333 pass**, 0 fail, 1 ignored. |
| Worker, targeted | `gpu-run --light cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- metal_tier sp1_metal_sizing metal_device metal_capability threshold every_guest_command server_lifecycle prewarm per_job warmup_runs` (`unit-targeted.log`; `ZKMINER_SP1_GUESTS_DIR` = the D4 fixtures) | **71 pass**, 2 ignored. |
| Worker, full unit suite | `gpu-run cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` (`unit-sp1-full.log`) | **133 pass**, 0 fail, 3 ignored (239 s). |
| Release worker | `make -f Makefile.mac mac-build-sp1-worker` (`build-worker.log`), after the last code edit | rc 0; `sp1-check-link` minos 26.0. |
| KS1 handshake, real worker | `ZKMINER_SP1_WORKER=target/sp1/release/zkminer-prove-sp1 gpu-run --light cargo test -p zkminer-prover --test sp1_metal_kill_switch -- --ignored` (`ks1-real-worker.log`) | **pass**. |
| Handshake E2E, forced 2^28 | `r2/tools/hello.py` under `gpu-run --light` | `h8-forced28-ws16` (`2^28`, budget 16G): **declined**, variant 8, "SP1_METAL_TIER_SETTINGS=2^28 is set, but the GPU working-set budget (16.00 GiB) is below the 24 GiB the 2^28 settings are measured from [budget read from SP1_METAL_MAX_WORKING_SET_BYTES=16G]". `h9-forced28` (budget 28G): advertised, prewarm "starting the server with SP1_METAL_TIER_SETTINGS=2^28 (forced by the operator; … 25.00 GiB needed of 30.29 GiB usable)", given up at Shutdown. `h10-forced28-avail20`, `h11-forced27-ws16`: advertised (prewarm skipped by ZS9's own check). |
| Prove E2E, forced 2^28 short of memory | `review-perf-r3/tools/drive.py <worker> fixtures/sp1/elf/zkop-mix-sp1-guest <home> r4/runs/p3-forced28-avail20 prove SP1_METAL_TIER_SETTINGS=2^28 ZKMINER_SP1_METAL_AVAILABLE_BYTES=20G` under `gpu-run --huge --no-budget` | Prove answered variant 8 in 0.06 s: "SP1_METAL_TIER_SETTINGS=2^28 is set, but not enough memory available … 20.00 GiB usable, 25.00 GiB needed for the 2^28 settings …; … set 2^27 or auto". Not `WORKER_DECLINED` (transient); no server started, no leftover process. |
| clippy (macOS) | `cargo clippy -p zkminer-prove-sp1 -p zkminer-prover --all-targets --no-deps -- -D warnings` (`clippy-macos.log`) | **No finding in this item's files**. The 30 errors are the base's, in the same files as round 2 (`dispatcher.rs`, `memory.rs`, `discovery.rs`, `worker.rs`, `benchmark.rs`, `engine.rs`, `confinement.rs`, `warmup.rs`, `main.rs:3333`, `zkminer-netguard`). |
| Linux type-check | `scratch/sp1/W4/ZS3/tools/xcheck.sh x86_64-unknown-linux-gnu <log> -p zkminer-prover --lib --tests` and `… -p zkminer-prove-sp1 --bins --tests` (`xcheck-linux-*.log`) | **rc 0** both; no warning in this item's files. Type-check only. Windows not re-run (no Windows-reachable line changed: both files are macOS-only or pure). |
| rustfmt | `rustfmt --edition 2021` on `sp1_metal_sizing.rs`, `metal_tier.rs` | Applied; clean. |

## Tests and gates, round 2 (M5 Max 36 GB, macOS 27.2; memguard running)

Logs under `scratch/sp1/W4/ZS3/r2/logs/`, runs under `r2/runs/`, run on the round-2 tree before the
ZS7 merge (ZS7 touches no crate; re-checked after it, see the last row).

| Gate | Command | Result |
|---|---|---|
| Shared table, unit | `cargo test -p zkminer-prover --lib sp1_metal_sizing` (`unit-sizing.log`) | **17/17 pass** (new: `the_cpu_prover_to_come_is_counted`; `a_24_gb_mac` extended for `permanent_for`). |
| Worker, targeted | `gpu-run --light cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- metal_tier sp1_metal_sizing metal_device metal_capability threshold every_guest_command server_lifecycle prewarm per_job warmup_runs` (`unit-targeted.log`) | **71 pass**, 2 ignored, including ZS9's structural tests of the Execute / ProgramId macOS block. |
| Worker, full unit suite | `gpu-run cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` (`unit-sp1-full.log`) | **133 pass**, 0 fail, 3 ignored (239 s). |
| Host lib suite | `cargo test -p zkminer-prover --lib` (`unit-prover-lib.log`) | **333 pass**, 0 fail, 1 ignored. |
| KS1 handshake, real worker | `ZKMINER_SP1_WORKER=target/sp1/release/zkminer-prove-sp1 gpu-run --light cargo test -p zkminer-prover --test sp1_metal_kill_switch -- --ignored` (`ks1-real-worker.log`) | **pass**. |
| Kit build of the worker | `make -f Makefile.mac mac-build-sp1-worker` (`build-sp1-worker.log`) | **pass** (binary 19:31, minos 26.0, SDK `bf7fa259a`). |
| Handshake E2E | `r2/tools/hello.py` (Hello, then Shutdown) under `gpu-run --light` | `h1-24gb-auto` declined; `h2-24gb-forced27` advertised; `h3-ceiling19-auto` declined; `h4-ceiling19-forced27` advertised; `h5-bad-selector` declined; `h6-alias4g` declined naming the alias; `h7-16gb-forced27` declined (D2). Variants checked in `*-v.out`. |
| Proof E2E | `r2/tools/drive.py` under `gpu-run --huge --no-budget`, `GPU_RUN_SP1_CEILING=0` | `p1b-exec-then-prove`: see finding 5 (Execute answered; the Prove refused, transient, 22.03 usable / 22.50 needed after the CPU prover drop; no leftover server). `p2-24gb-forced27`: proof, 26.9 s, group 18.12 GiB. `p1` (before the drop-before-start change): Execute answered, Prove refused (20.73 / 22.50). |
| clippy (macOS) | `cargo clippy -p zkminer-prove-sp1 -p zkminer-prover --all-targets --no-deps -- -D warnings` (`clippy-macos.log`) | **No finding in this item's code**. Both crates still fail on base findings (`main.rs:3333` `is_sp1_executor_runner_comm`, `confinement.rs`, `warmup.rs`, `dispatcher.rs`, `memory.rs`, `discovery.rs`, `benchmark.rs`, `worker.rs`, `engine.rs`, `zkminer-netguard`). |
| rustfmt | `rustfmt --check` on `sp1_metal_sizing.rs`, `metal_tier.rs`, `lib.rs`; `main.rs` by hunk | Clean. `main.rs` keeps 16 base-file diffs that `cargo fmt` would change; none is in a ZS3 hunk, so `cargo fmt` was not applied. |
| Linux type-check | `tools/xcheck.sh x86_64-unknown-linux-gnu`: `-p zkminer-prover --lib --tests`; `-p zkminer-prove-sp1 --bins --tests` (`xcheck-linux-*.log`) | **rc 0** both; no warning in this item's files. Type-check only. |
| Windows type-check | `x86_64-pc-windows-msvc -p zkminer-prover -p zkminer-prove-sp1 --lib --bins` (`xcheck-win-bins.log`) | **rc 0**; its warnings are base ones. |
| After the ZS7 merge (`b128796`) | `git diff 62f4e7c b128796 -- crates` | Clean merge; **no crate file changed**, so the crate gates above stand for the merged head. `Makefile.mac` merged with ZS7's lines (`SP1_SERVER_RUST`, `SP1_TEST_ARGS`); ZS3's `tier-settings` check is intact. |

## Tests and gates (M5 Max 36 GB, macOS 27.2; memguard running; round 1)

| Gate | Command (log under `scratch/sp1/W4/ZS3/r1/logs/`) | Result |
|---|---|---|
| Shared table, unit | `cargo test -p zkminer-prover --lib sp1_metal_sizing` (`unit-sizing.log`) | **16/16 pass**. Covers:<br>- figures not below any measurement;<br>- this Mac over 0-36 GiB in 1/8 GiB steps (exact at both lines);<br>- D2 at every reading and in the best case;<br>- the 24 GB Mac: never 2^28, never-fits at 2.31 GiB wired, fits at 1.75, ceiling with the CPU prover;<br>- budget floor; 2^28 budget;<br>- RISC Zero against RAM (the reviewer's example);<br>- own server and worker terms incl. saturation;<br>- the whole-group ceiling; the margin;<br>- a sweep of 9 RAM × 2 budgets × 10 available × 3 RISC Zero × 2 worker states × 2 ceilings (chosen = largest that fits all three conditions; transient and permanent refusals both seen);<br>- best cases; operator parsing; budget rule; capability line; messages. |
| Worker, targeted | `gpu-run --light cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- metal_tier sp1_metal_sizing metal_device metal_capability threshold every_guest_command` (`unit-targeted.log`) | **37 pass**, 2 ignored. Includes `every_guest_command_confines_the_worker_first`: the new check sits between `get_prover!` and confinement. |
| Worker, full unit suite | `gpu-run cargo test -p zkminer-prove-sp1 --bin zkminer-prove-sp1 -- --test-threads=1` (`unit-sp1-full.log`) | **97 pass**, 0 fail, 3 ignored (243 s). |
| Host lib suite | `cargo test -p zkminer-prover --lib` (`unit-prover-lib.log`) | **332 pass**, 0 fail, 1 ignored. |
| KS1 handshake, real worker | `ZKMINER_SP1_WORKER=target/sp1/release/zkminer-prove-sp1 gpu-run --light cargo test -p zkminer-prover --test sp1_metal_kill_switch -- --ignored` (`ks1-real-worker.log`) | **pass**. The first run failed, correctly: the handshake declined `gpu-run --light`'s 2 GiB budget. The test now passes an explicit budget. |
| Kit build of the worker | `make -f Makefile.mac mac-build-sp1-worker` (`build-sp1-worker.log`) | **pass** (1 min 06 s, minos 26.0, SDK `bf7fa259a`). |
| Makefile check | The recipe's shell lines on 4 inputs | Indented line accepted; partial list and comment refused. |
| E2E proofs and refusals | `r1/tools/drive.py` (Hello, [Execute], Prove Groth16 fibonacci) under `gpu-run --huge --no-budget`, `GPU_RUN_SP1_CEILING=0` | See the table below. |
| clippy (macOS) | `cargo clippy -p zkminer-prove-sp1 -p zkminer-prover --all-targets --no-deps -- -D warnings` (`clippy-macos.log`, base `clippy-macos-base.log`) | **No finding in any file of this item**. The one found (`assertions_on_constants` in a test) was fixed with a `const` block. Both crates still fail on the base's own findings (`dispatcher.rs`, `memory.rs`, `discovery.rs`, `benchmark.rs`, `worker.rs`, `engine.rs`). |
| rustfmt | `rustfmt --check` on `sp1_metal_sizing.rs`, `metal_tier.rs`, `sp1_metal_kill_switch.rs`; `main.rs` checked by hunk | Clean. `cargo fmt -p` would reformat about 20 unrelated base files, whose diffs (including `main.rs` lines 2622, 2693 and others) are base lines, so `cargo fmt` was not applied to them. |
| Linux type-check | `scratch/sp1/W4/ZS3/tools/xcheck.sh x86_64-unknown-linux-gnu`: `-p zkminer-prover --lib --tests` and `-p zkminer-prove-sp1 --bins --tests` (`xcheck-linux-*.log`) | **rc 0** both. No warning in this item's files. Type-check only: nothing linked or run on Linux. |
| Windows type-check | `x86_64-pc-windows-msvc -p zkminer-prover -p zkminer-prove-sp1 --lib --bins` (`xcheck-win-bins.log`) | **rc 0**. Its warnings are in base files. |
| Not re-run | `executor_canary` / `gpu_confined` (0 tests / ignored on macOS); `server_faults` (fails at the KS1 switch on macOS since KS1, as round 0 recorded; not this item) | — |

E2E runs (`r1/runs/<run>.{err,events,samples}`; group = worker + server + helper):

| Run | Overrides | Worker's reading / decision | Server | Sampled peaks (GiB) | Prove |
|---|---|---|---|---|---|
| `e1-auto` | none | available 29.08, 2^28 needs 25.00 -> **2^28** | `2^28 -> "32-48 GB …" budget 28.08, cap 4.00` | worker 0.05, server+helper 20.40, group 20.46; available low 14.24 | proof, 28.71 s |
| `e2-exec-auto` | Execute first | **2^28**; Execute: **refused** `ResourceExhausted` "not building the SP1 CPU prover (7.25 GiB …) beside the running Metal server (2^28) … 31.02 GiB usable, 32.22 GiB needed" | 2^28 | worker 0.05, group 20.26 | proof, 28.55 s |
| `e3-avail23` | `AVAILABLE=23G` | 23.00 < 25.00, ≥ 22.75 -> **2^27** | `2^27 -> "24 GB …" budget 28.08` | group 19.51 | proof, 29.21 s |
| `e7-forced28-ws16` | `TIER=2^28`, budget 16G | forced; warning names the budget (finding 9) | `2^28 … budget 16.00` | group 18.20 | proof, 38.12 s |
| `e4-avail12` | `AVAILABLE=12G`, budget 22G | **transient refusal**: 12.00 usable, 22.75 needed for 2^27; no `WORKER_DECLINED` | none started | — | error |
| `e6-ram64-avail12` | `HOST_RAM=64G`, `AVAILABLE=12G` | RAM **36.00** (not raised); transient refusal | none | — | error |
| `e5-ram16` | `HOST_RAM=16G` | **declined at Hello** (D2) | none | — | — |
| `e8-24gb` | `HOST_RAM=24G`, budget 16G | **declined at Hello**: never fits, at most 21.93 GiB free (2.07 GiB macOS-wired), 22.25 needed | none | — | — |
| `e10-ceiling18` | ceiling 18 GiB | **declined at Hello**: ceiling below the 19.75 GiB whole-group peak | none | — | — |

Measurement runs with the round-0 release worker and a forced setting (same server):

| Run | Setting | Peaks (GiB) | Helper Go heap |
|---|---|---|---|
| `prove28` | 2^28 | worker 0.05, server+helper 20.31 | 14 GiB |
| `exec28` | 2^28 | worker **7.16**, server+helper **21.69**, group **28.85**; available low 8.93 | 15 GiB |
| `prove27` | 2^27, 28.08 GiB budget | server+helper **19.29** | 14 GiB |
| `prove27ws16` | 2^27, 16 GiB budget | server+helper **18.84** | 12 GiB; the fork warned "only 4 GiB of memory is available" at that moment |

Every Prove answered with a proof (response variant 4). No server was left behind (`leftover: []`).

## Numbers

- Figures: 2^28 21.75 GiB, 2^27 20.25 GiB (19.00 at a ≤16 GiB budget; 19.50 before round 3) for server + helper; worker 0.25
  GiB; CPU prover 7.25 GiB; reserve 3 GiB. Each is the largest measurement rounded up (table above),
  not a new estimate.
- This Mac during round 1:
  - free + inactive 28.8-31.7 GiB at the start of each run, while other agents worked;
  - `recommendedMaxWorkingSetSize` 28.08 GiB;
  - wired 2.07-2.31 GiB (`vm_stat` 144,873-151,505 pages of 16 KiB).
- The lines that follow on this Mac, with a fresh worker: 2^28 25.00 GiB, 2^27 23.50 GiB (22.75 before
  round 3). That is 2^28 on every quiet reading of round 1. With the CPU prover held or about to be
  built: 2^28 32.25 GiB, 2^27 30.75 GiB.
- Round 3: no new proof was run (the figures come from the reviewers' existing samples). Handshake
  readings: free + inactive 30.29 GiB (`h9`), budget 28.00 GiB (`SP1_METAL_MAX_WORKING_SET_BYTES=28G`).
- Prove times are listed above, but they are not a benchmark: fibonacci, a loaded machine, a single run
  each.
- Round 2 (this Mac, sampled every 0.25 s): wired by macOS 2.09 GiB at each handshake; free + inactive
  26.8-27.0 GiB at the start of the proof runs; `p2-24gb-forced27` group 18.12 GiB (server + helper
  18.06, worker 0.05), available low 11.96 GiB, proof 26.9 s; `p1b` worker 7.06-7.11 GiB with the CPU
  prover, 5.63 GiB 56 ms after dropping it.

## Owner steps (owner hardware)

1. **The 24 GB decision** (above): (a), (b) or (c). Its input, on a 24 GB Mac (ZS12), with the kit
   installed and `ZKMINER_SP1_METAL=1`:
   - run `RUST_LOG=info zkminer-prove-sp1 --benchmark 2>&1 | grep -E "SP1 Metal|Metal tier settings"`
     and record the "SP1 Metal memory:" line, whether the handshake declines ("can never have"), and
     `vm_stat`'s wired figure;
   - then the same with `SP1_METAL_TIER_SETTINGS=2^27` (the handshake now lets a forced setting
     through, with a warning), driving one Groth16 Prove (`r2/tools/drive.py <worker> <fibonacci ELF>
     <home> <out> prove SP1_METAL_TIER_SETTINGS=2^27`), and record the group peak from `<out>.samples`
     (the 19.00 GiB figure) and the helper's "limiting its Go heap to" line.
2. **16 GB Mac:** the handshake and `--benchmark` must refuse with the D2 message, and no server may start.
3. **32 GB and 48 GB+ Macs:** the same line. Then one run each with `SP1_METAL_TIER_SETTINGS=2^28` and
   `2^27`, recording the whole group's peak, to replace the figures assumed above 28.08 GiB. Since round
   3 the worker refuses a forced 2^28 below a 24 GiB budget (a 32 GB Mac's is about 21.3 GiB): measure
   2^28 there, if wanted, with the server alone as Z0 did, not through zk-miner.
4. **A heavy guest** (zkop-mix or a real job's) through the worker, sampled as in `r1/tools/drive.py`, to
   check the compressed phase against 21.75 / 20.25 GiB.

## Hand-offs

- **ZS3d (runtime adaptation).**
  - Reuse `sp1_metal_sizing::choose(&HostMemory, margin)` with `metal_tier::read_host_memory()`, which
    now fills `own_server_held` (the running server group's footprint, freed by a restart) and
    `worker_held` itself.
  - Upshift with `margin`. Downshift when `misfit(&m, running, 0, 0)` is `Some`. Restart between proofs:
    `retire_server` (ZS9; it calls `metal_tier::server_ended`), then `build_prover` (or the prewarm),
    which chooses again and records the setting.
  - The operator's value is cached at startup, and `set_var` only overwrites (finding 8).
  - The CPU prover beside a server is handled at the CPU command (round 2: `make_room_for_cpu_prover`
    ends a server that does not fit beside it; a start decided while one is coming counts it). Use
    `choose_with_growth` when ZS3d decides with a CPU prover to come.
  - `Refusal::NotEnoughAvailable` / `TooMuchCommitted` are the "pause" cases; use
    `Refusal::permanent_for(&m)` (not `permanent()`) to tell them from a decline: a ceiling misfit caused
    by this worker's CPU prover is transient.
  - A proving worker that holds its CPU prover (it was sent `Execute` before the measure pool existed)
    keeps about 5.6 GiB of it even after dropping it (`p1b`). Respawning that worker, rather than
    pausing, is what frees it.
- **ZS4 / ZS11 (dispatcher).**
  - The transient start refusal reaches the job as `ErrorKind::Internal` (`get_prover!`). The
    dispatcher should not claim SP1 work the worker cannot start: read `zkminer_prover::sp1_metal_sizing`
    before claiming, or map it to a retry. The round-1 CPU-prover refusal (`ResourceExhausted`) no
    longer exists.
  - The dispatcher's `Execute` path turns any `WorkerResponse::Error` into the untyped
    `cycle measurement failed: …` (`dispatcher.rs` ~6504), which `run.rs` treats as the
    permanent-blacklist path and `simulate`'s `classify_execute_error` as `Outcome::Failed`. A
    host-side shortage of an SP1 measure worker would be blacklisted the same way; mapping
    `ResourceExhausted` / `Internal` there to a retry is ZS4 / ZS11's.
  - On macOS a proving SP1 worker should never be sent `Execute` / `ProgramId` (the measure pool exists
    for that). Before provisioning it is; it then builds the CPU prover (7 GiB for its life), which on
    this Mac leaves it unable to start any server while about 27 GiB is free (`p1b`). Respawn it once
    the measure pool is up (see ZS3d above).
  - ZS2's SP1 measure workers (default 2, about 7 GiB each for their life) are other processes. Their
    active pages are outside free + inactive, which condition 1 sees, but they are not in condition 2.
    Charging them there (as RISC Zero is) or recycling them before an SP1 prove is ZS11's.
  - The dispatcher's macOS available figure (`memory::macos_mem_available_bytes`: free + external
    pageable + purgeable) is not Mach's free + inactive.
  - ZS2's SP1 floor at claim (`unmeasured_peak_for(sp1)`) can become `HostMemory::group_peak`.
- **ZS6 / ZS10 (kit).** `check-macos-release.sh` / `macos-smoke.sh` check only `backend=metal`. The same
  tier-settings check is additive there. User docs could say that the worker chooses 2^27 / 2^28 at
  start, declines a Mac that can never fit, and that `SP1_METAL_TIER_SETTINGS` forces one. The kit
  README now says that `RISC0_METAL_MAX_WORKING_SET_BYTES` also caps SP1 (round 2); `docs/macos-beta.md`
  could say the same.
- **High-end Macs (PAR8 / owner).** A budget of 40 GiB or more gets `2^28`, not the fork's unmeasured
  "64 GB+" row.
- **Merge.** Shared files are touched additively:
  - `crates/zkminer-prover/src/lib.rs`: one `pub mod` line (round 2: the moved `pub mod worker;` is
    back in place);
  - `crates/zkminer-prover/tests/sp1_metal_kill_switch.rs`: the stand-in line and the budget entry;
  - `Makefile.mac`: two lines in `mac-build-sp1-server`;
  - `packaging/macos/README.md`: one paragraph (round 2).

  Round 2 merged `sp1-metal-int` twice: ZS9 (`cfb91e4`, conflict in `main.rs` resolved by keeping both
  sides) and ZS7.

  `crates/zkminer-prove-sp1/src/main.rs` and `metal_device.rs` are ZS1/ZS2/KS1's files; every hunk is
  `cfg(target_os = "macos")` and listed above. No dispatcher change. No `Cargo.toml` / `Cargo.lock`
  change.
- **Disk.**
  - 28-40 GiB free on `/System/Volumes/Data` during round 1, from other agents' targets.
  - Deleted from this worktree's `target/`: the round-0 incremental dirs, the Linux/Windows type-check
    dirs (rebuilt), and the stale `sp1-native-bins` dirs.
  - The E2E server copy (86 MB) is in `scratch/sp1/W4/ZS3/r1/home/.sp1/bin` (reused by round 2).
  - Round 2: 40-44 GiB free; nothing needed deleting.
