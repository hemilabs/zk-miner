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
(`2bb0d27`), then made the changes below.

Logs and runs:
- round 0: `/Users/user/zkminer/scratch/sp1/W4/ZS3/{logs,runs,tools}`;
- round 1: `/Users/user/zkminer/scratch/sp1/W4/ZS3/r1/{logs,runs,tools}`;
- the reviewers': `review-perf-r1/`, `review-tests-r1/`.

## The rule (after fix round 1)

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
```

**At the handshake** (`sp1_usability` -> `metal_tier::static_refusal`) the same rule runs on the Mac's
*best case* (`HostMemory::best_case`). The best case is:
- free + inactive = installed RAM less the wired memory that is macOS's own (Mach's wired total, less
  the wired bytes of zk-miner's workers);
- no RISC Zero worker;
- a fresh worker.

If even that cannot fit 2^27 (`sizing::never_fits`), the worker declines SP1 there, permanently and
with the numbers. The same holds for D2, a budget below the floor, or a ceiling under every setting's
group peak. Free + inactive can never exceed RAM less the wired pages, so the refusal is never wrong
for as long as macOS's wired memory does not shrink.

**Before a proving worker builds its CPU prover** (`Execute` / `ProgramId` with a server up;
`metal_tier::cpu_executor_fits`), the running setting is checked again with the CPU prover's 7.25 GiB as
growth, against the server's own footprint now. A misfit answers that request `ResourceExhausted`
(transient) and builds nothing. The CPU prover is the only thing the worker can add after the server
has started. A worker that already holds it is charged its real footprint (condition 2 and 3) at its
next server start.

The pure functions are in `crates/zkminer-prover/src/sp1_metal_sizing.rs`: `choose(&HostMemory,
margin)`, `misfit(&HostMemory, setting, growth, margin)`, `never_fits`, `HostMemory::{need, committed,
group_peak, best_case}`. `margin` is ZS3d's hysteresis.

The figures (`Setting::peak_bytes`, `WORKER_BYTES`, `CPU_PROVER_BYTES`) are the largest measured,
rounded up to a quarter GiB:

| Term | Budget | Measured | Figure |
|---|---|---|---|
| server + helper, `2^28` | 28.08 GiB | **21.69 GiB** (r1 `exec28`, helper Go heap 15 GiB), 20.31 (`prove28`), 20.40 (`e1-auto`); Z0: server max 20.55, group 20.60 (zkop-mix) | **21.75 GiB** (was 20.75) |
| server + helper, `2^27` | 28.08 GiB | **19.29 GiB** (r1 `prove27`, heap 14 GiB), 19.45 (`e3-avail23`); Z0: server 16.10, group 19.04 | **19.50 GiB** (was 19.25) |
| server + helper, `2^27` | 16 GiB | **18.84 GiB** (r1 `prove27ws16`, heap 12 GiB); V8/W3b gate 18.2 | **19.00 GiB** (was 18.25) |
| worker, no CPU prover | any | **54-55 MiB** (release, Hello then Prove, 8 runs) | **0.25 GiB** |
| worker's CPU prover (Execute / ProgramId) | any | **7.16 GiB** (r1 `exec28`, release); 7.11 GiB (review run1) | **7.25 GiB** |

The lines that follow on this Mac (36 GiB RAM, 28.08 GiB budget, fresh worker) are:
- **2^28: 25.00 GiB free + inactive**, and 25.00 GiB committed;
- **2^27: 22.75 GiB**.

On the 24 GB tier (16 GiB budget) 2^27 needs **22.25 GiB**. Z0 reported **FIT** for 2^28, so both rows
are live.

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

A 24 GB Mac has never been measured (ZS12). Its wired figure and its typical free + inactive are owner
hardware.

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
| `crates/zkminer-prover/src/sp1_metal_sizing.rs` (**new**, std only) | The table (`Setting::{Pow27, Pow28}`, `peak_bytes`, `min_working_set`, `selector`). `WORKER_BYTES`, `CPU_PROVER_BYTES`. `HostMemory` (adds `worker_held`; `usable`, `worker_peak`, `group_peak`, `need`, `committed`, `best_case`). `Refusal` (adds `NeverFits`, `TooMuchCommitted`; the shortage variants name their setting). `misfit`, `choose`, `never_fits`. `Setting::from_operator`, `working_set_budget`, `parse_bytes`, `server_takes_tier_settings`. **16 unit tests.** Shared with the worker by `#[path]` (no dead-code allowance). | A pure module, compiled everywhere as `metal_sizing.rs` is; nothing outside macOS calls it. |
| `crates/zkminer-prover/src/lib.rs` (**shared, additive**) | `pub mod sp1_metal_sizing;` | — |
| `crates/zkminer-prove-sp1/src/metal_tier.rs` (**new**, `cfg(target_os = "macos")` via its `mod`) | Readers: `mach_vm_bytes` (free + inactive **and wired**, `host_statistics64`); `recommended_working_set`; `held_now` (RISC Zero groups' footprint, this worker's footprint, its server group's, and their wired bytes, via `proc_pid_rusage` V4); `read_host_memory` (overrides only lower). `static_refusal` (handshake). `prepare_environment` (startup). `decide` (no reading -> transient refusal unless forced). `forced_warning`. `choose_for_server_start`. `server_started` / `cpu_executor_fits` (the CPU prover check). **10 tests** (one is the ignored stand-in of another). | Not compiled. |
| `crates/zkminer-prove-sp1/src/main.rs` | All `#[cfg(target_os = "macos")]` hunks:<br>- `mod metal_tier` and `#[path] mod sp1_metal_sizing`;<br>- `main`: `metal_tier::prepare_environment()` before `start_guard`;<br>- `build_prover`: choose after the reaper, then `server_started(setting)` after the SDK built its client;<br>- `sp1_usability`: `static_refusal()` (was `host_ram_refusal()`);<br>- `Execute` and `ProgramId` arms: `cpu_executor_fits()` after `get_prover!`, before confinement, only when the CPU prover is not built (answers `ResourceExhausted`);<br>- `apply_sp1_worker_tuning`: on macOS returns at once (round 0, Z10);<br>- the test listing of the Metal server is Z0's. | The cfg hunks are compiled out; `cfg!(target_os = "macos")` is false there, so the tuning runs as before. |
| `crates/zkminer-prove-sp1/src/metal_device.rs` | `missing_capabilities` also wants `tier-settings=` with `2^27` and `2^28` (round 0). | Not compiled. |
| `crates/zkminer-prover/tests/sp1_metal_kill_switch.rs` (**shared, additive**) | The stand-in's `--capabilities` gains `tier-settings=…` (round 0). The spawned worker gets `SP1_METAL_MAX_WORKING_SET_BYTES=24G` (round 1), because the handshake now declines `gpu-run --light`'s 2 GiB budget. | The test is macOS-only and ignored by default. |
| `Makefile.mac` (**kit script, additive**) | `mac-build-sp1-server` refuses a server without `tier-settings` (2^27, 2^28); the line may be indented (round 1). | macOS kit only. |

Not changed:
- `Cargo.toml` / `Cargo.lock`: no new crate.
- `dispatcher.rs`.
- `.github/workflows`: the TEMPORARY CI skip lines are kept.

There is no clippy allow attribute.

**Operator override (unchanged):** `SP1_METAL_TIER_SETTINGS=2^27|2^28` forces that setting, with a warning
that names the reason it would not be chosen. D2 and the budget floor still refuse. `auto`, empty or
unset lets the worker choose. Any other value is a permanent refusal.

**Z10 (unchanged from round 0):** on macOS the worker does not apply its CUDA host/VRAM tuning
(`apply_sp1_worker_tuning`). Its scaled `SP1_WORKER_*` counts would override the measured rows.

## Verified vs assumed

**Verified on this Mac** (real release worker at `bf7fa259a`, real Z0 server, Groth16 circuit, Hello
then [Execute] then Prove fibonacci Groth16, scratch HOME, `phys_footprint` of each group member every
0.25 s through `proc_pid_rusage`):
- the figures in the table;
- the choice, the log lines, and the value arriving in the server (its own `Metal tier settings:` line);
- the CPU-prover refusal beside 2^28;
- the handshake declines for D2, the ceiling and never-fits;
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
  free would reach about 21.7 GiB like `exec28`'s 2^28 run, above the 19.50 figure. The helper takes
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

- Figures: 2^28 21.75 GiB, 2^27 19.50 GiB (19.00 at a ≤16 GiB budget) for server + helper; worker 0.25
  GiB; CPU prover 7.25 GiB; reserve 3 GiB. Each is the largest measurement rounded up (table above),
  not a new estimate.
- This Mac during round 1:
  - free + inactive 28.8-31.7 GiB at the start of each run, while other agents worked;
  - `recommendedMaxWorkingSetSize` 28.08 GiB;
  - wired 2.07-2.31 GiB (`vm_stat` 144,873-151,505 pages of 16 KiB).
- The lines that follow on this Mac, with a fresh worker: 2^28 25.00 GiB, 2^27 22.75 GiB. That is 2^28 on
  every quiet reading of this round.
- Prove times are listed above, but they are not a benchmark: fibonacci, a loaded machine, a single run
  each.

## Owner steps (owner hardware)

1. **The 24 GB decision** (above): (a), (b) or (c). Then, on a 24 GB Mac (ZS12), with the kit installed
   and `ZKMINER_SP1_METAL=1`, run `RUST_LOG=info zkminer-prove-sp1 --benchmark 2>&1 | grep -E "SP1
   Metal|Metal tier settings"` and record:
   - the "SP1 Metal memory:" line;
   - whether the handshake declines ("can never have");
   - `vm_stat`'s wired figure.

   If it runs, record the group peak of one Groth16 (the 19.00 GiB figure).
2. **16 GB Mac:** the handshake and `--benchmark` must refuse with the D2 message, and no server may start.
3. **32 GB and 48 GB+ Macs:** the same line. Then one run each with `SP1_METAL_TIER_SETTINGS=2^28` and
   `2^27`, recording the whole group's peak, to replace the figures assumed above 28.08 GiB.
4. **A heavy guest** (zkop-mix or a real job's) through the worker, sampled as in `r1/tools/drive.py`, to
   check the compressed phase against 21.75 / 19.50 GiB.

## Hand-offs

- **ZS3d (runtime adaptation).**
  - Reuse `sp1_metal_sizing::choose(&HostMemory, margin)` with `metal_tier::read_host_memory()`, which
    now fills `own_server_held` (the running server group's footprint, freed by a restart) and
    `worker_held` itself.
  - Upshift with `margin`. Downshift when `misfit(&m, running, 0, 0)` is `Some`. Restart between proofs:
    drop the prover, then `build_prover`, which chooses again and calls `server_started`.
  - The operator's value is cached at startup, and `set_var` only overwrites (finding 8).
  - The CPU-prover refusal (`cpu_executor_fits`) is the case ZS3d can resolve by restarting at 2^27,
    which leaves room for it (on this Mac 2^27 + CPU prover needs 30.0 GiB available).
  - `Refusal::NotEnoughAvailable` / `TooMuchCommitted` are the "pause" cases; `permanent()` tells them
    from a decline.
- **ZS4 / ZS11 (dispatcher).**
  - The transient start refusal reaches the job as `ErrorKind::Internal` (`get_prover!`). The
    CPU-prover refusal reaches it as `ResourceExhausted`. The dispatcher should not claim SP1 work the
    worker cannot start: read `zkminer_prover::sp1_metal_sizing` before claiming, or map these to a
    retry.
  - On macOS a proving SP1 worker should never be sent `Execute` / `ProgramId` (the measure pool exists
    for that). Before provisioning it is, and then the CPU prover's 7.25 GiB is refused beside a 2^28
    server on this Mac (`e2-exec-auto`).
  - ZS2's SP1 measure workers (default 2, about 7 GiB each for their life) are other processes. Their
    active pages are outside free + inactive, which condition 1 sees, but they are not in condition 2.
    Charging them there (as RISC Zero is) or recycling them before an SP1 prove is ZS11's.
  - The dispatcher's macOS available figure (`memory::macos_mem_available_bytes`: free + external
    pageable + purgeable) is not Mach's free + inactive.
  - ZS2's SP1 floor at claim (`unmeasured_peak_for(sp1)`) can become `HostMemory::group_peak`.
- **ZS6 / ZS10 (kit).** `check-macos-release.sh` / `macos-smoke.sh` check only `backend=metal`. The same
  tier-settings check is additive there. User docs could say that the worker chooses 2^27 / 2^28 at
  start, declines a Mac that can never fit, and that `SP1_METAL_TIER_SETTINGS` forces one.
- **High-end Macs (PAR8 / owner).** A budget of 40 GiB or more gets `2^28`, not the fork's unmeasured
  "64 GB+" row.
- **Merge.** Shared files are touched additively:
  - `crates/zkminer-prover/src/lib.rs`: one `pub mod` line;
  - `crates/zkminer-prover/tests/sp1_metal_kill_switch.rs`: the stand-in line and the budget entry;
  - `Makefile.mac`: two lines in `mac-build-sp1-server`.

  `crates/zkminer-prove-sp1/src/main.rs` and `metal_device.rs` are ZS1/ZS2/KS1's files; every hunk is
  `cfg(target_os = "macos")` and listed above. No dispatcher change. No `Cargo.toml` / `Cargo.lock`
  change.
- **Disk.**
  - 28-40 GiB free on `/System/Volumes/Data` during round 1, from other agents' targets.
  - Deleted from this worktree's `target/`: the round-0 incremental dirs, the Linux/Windows type-check
    dirs (rebuilt), and the stale `sp1-native-bins` dirs.
  - The E2E server copy (86 MB) is in `scratch/sp1/W4/ZS3/r1/home/.sp1/bin`.
